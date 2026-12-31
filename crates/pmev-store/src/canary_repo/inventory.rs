//! Source payloads and insertion of confirmed canaries.

use super::{
    assignment::{FORMAL_SOURCE_PRESENT, MEMBER_SAW_WORK},
    end_canary, NewCanary,
};
use crate::{
    convert::{check, int},
    db::{Durability, Store},
    error::{Result, StoreError},
    job_repo::{insert_job, prepare_job},
    payload::MAX_PAYLOAD_BYTES,
};
use pmev_contract::edge_v2::MemoryClass;
use pmev_contract::pm_v1::{is_valid_identifier, LeanPayload, DRAFT_CAPABILITY};
use pmev_contract::tier::HOME_LEAF_ESTIMATE_MB;
use rusqlite::{params, Connection, OptionalExtension};

/// The record repeats the source, so allow for it and some metadata.
const MAX_RECORD_BYTES: usize = 2 * MAX_PAYLOAD_BYTES;

/// Informational only. A valid grant and a fresh claim are still mandatory.
#[derive(Clone, Copy)]
pub enum StockPurpose {
    Business,
    Probation,
    PublicAudit,
}

#[derive(Clone)]
pub struct StockOffer {
    pub worker: String,
    pub cap: u32,
    pub purpose: StockPurpose,
    pub class: Option<MemoryClass>,
}

pub(crate) fn memory_predicate(class: Option<MemoryClass>) -> String {
    let split = format!(
        "j.min_memory_tier=1 AND j.est_peak_ram_mb <= {HOME_LEAF_ESTIMATE_MB}
                         AND j.infra_oom_escalations=0"
    );
    match class {
        Some(MemoryClass::Split) => split,
        Some(MemoryClass::Whole) => format!("NOT ({split})"),
        None => "1".into(),
    }
}

const SIGNED_PASS: &str = "j.state IN ('completed', 'exhausted') AND j.state = 'completed'
     AND j.outcome = 'passed' AND j.canary_kind IS NULL AND j.trusted
     AND j.submitter_member_id IS NOT NULL
     AND j.signed_payload IS NOT NULL AND j.signed_mac IS NOT NULL";

impl Store {
    /// A stock snapshot can race a first assignment. Never cancel a lease
    /// just because an earlier snapshot had this sample in the free pool.
    pub fn withdraw_unused_canary(&self, canary_id: &str, now_ms: u64) -> Result<()> {
        let now = int(now_ms)?;
        let id = canary_id.to_owned();
        self.write(Durability::Normal, move |conn, _| {
            let unused = conn
                .prepare_cached(
                    "SELECT j.job_id FROM canaries c JOIN jobs j USING (job_id)
                 WHERE c.canary_id = ?1 AND c.worker_id IS NULL AND j.state = 'queued'",
                )?
                .query_row([id], |row| row.get(0))
                .optional()?;
            if let Some(job_id) = unused {
                end_canary(conn, job_id, now)?;
            }
            Ok(())
        })
    }

    /// A retired origin no longer carries the exposure history needed for
    /// an independent first assignment. Count only live origins as stock.
    pub fn formal_canary_source_present(&self, canary_id: &str) -> Result<bool> {
        self.read_single(|conn| {
            Ok(conn
                .prepare_cached(&format!(
                    "SELECT EXISTS (SELECT 1 FROM canaries JOIN jobs j USING (job_id)
                 WHERE canaries.canary_id = ?1 AND {FORMAL_SOURCE_PRESENT})"
                ))?
                .query_row([canary_id], |row| row.get(0))?)
        })
    }

    /// Skip an already known mutation before launching the expensive central checker.
    /// This is a hint only. `insert_canary` still enforces uniqueness in the transaction.
    pub fn canary_content_in_use(&self, content_sha256: &str) -> Result<bool> {
        self.read(|conn| {
            Ok(conn
                .prepare_cached(
                    "SELECT EXISTS (SELECT 1 FROM jobs
                       WHERE SUBSTR(content_sha256, 1, 16) = SUBSTR(?1, 1, 16)
                         AND content_sha256 = ?1)",
                )?
                .query_row([content_sha256], |r| r.get(0))?)
        })
    }

    /// Add a confirmed canary. Returns false, storing nothing, if its canary ID or
    /// content digest is in use anywhere, or its request ID in its lane.
    pub fn insert_canary(&self, new: NewCanary, now_ms: u64) -> Result<bool> {
        self.save_canary(new, now_ms, None, &[])
    }

    /// Save a freshly confirmed formal sample. If the lane is full, replace
    /// only the nominated unused sample, atomically with the new insertion.
    /// A concurrent assignment, duplicate, or pruned origin leaves it intact.
    pub fn stock_formal_canary(
        &self,
        new: NewCanary,
        origin_request_id: &str,
        replace: Option<&str>,
        now_ms: u64,
    ) -> Result<bool> {
        self.stock_formal_canary_for(new, origin_request_id, replace, &[], now_ms)
    }

    /// Forging can take long enough for another assignment to change
    /// coverage. Re-evaluate the latest waiting snapshot in the writer.
    pub fn stock_formal_canary_for(
        &self,
        new: NewCanary,
        origin_request_id: &str,
        replace: Option<&str>,
        waiting: &[StockOffer],
        now_ms: u64,
    ) -> Result<bool> {
        check(
            new.job.payload.request.capability != DRAFT_CAPABILITY,
            "not a formal canary",
        )?;
        self.save_canary(new, now_ms, Some((origin_request_id, replace)), waiting)
    }

    fn save_canary(
        &self,
        new: NewCanary,
        now_ms: u64,
        formal: Option<(&str, Option<&str>)>,
        waiting: &[StockOffer],
    ) -> Result<bool> {
        let waiting = waiting.to_vec();
        let formal = formal.map(|(source, old)| (source.to_owned(), old.map(str::to_owned)));
        let NewCanary {
            canary_id,
            record,
            job,
        } = new;
        check(is_valid_identifier(&canary_id), "invalid canary_id")?;
        check(
            (1..=MAX_RECORD_BYTES).contains(&record.len()),
            "invalid canary record",
        )?;
        check(job.schedule.canary_kind.is_some(), "canary_kind is missing")?;
        let now = int(now_ms)?;
        let submitter = job.payload.submitter_member_id.clone();
        let (job, bytes) = prepare_job(job)?;
        let _held = self.inner.payloads.hold_one(&job.sha256);
        self.inner.payloads.put(&job.sha256, &bytes)?;
        self.write(Durability::Normal, move |conn, ctx| {
            let taken: bool = conn
                .prepare_cached(
                    "SELECT EXISTS (SELECT 1 FROM canaries WHERE canary_id = ?1)
                         OR EXISTS (SELECT 1 FROM jobs
                                    WHERE SUBSTR(content_sha256, 1, 16) = SUBSTR(?2, 1, 16)
                                      AND content_sha256 = ?2)
                         OR EXISTS (SELECT 1 FROM jobs WHERE lane_id = ?3 AND request_id = ?4)",
                )?
                .query_row(
                    params![
                        canary_id,
                        job.request.content_sha256,
                        job.lane_id,
                        job.request.request_id
                    ],
                    |r| r.get(0),
                )?;
            if taken {
                return Ok(false);
            }
            if let Some((source, replace)) = formal {
                let request = &job.request;
                let eligible: bool = conn
                    .prepare_cached(&format!(
                        "SELECT EXISTS (SELECT 1 FROM jobs j WHERE {SIGNED_PASS}
                     AND j.lane_id = ?1 AND j.capability = ?2 AND j.environment_id = ?3
                     AND j.request_id = ?4 AND j.project_id = ?5 AND j.work_id = ?6
                     AND j.submitter_member_id IS ?7)"
                    ))?
                    .query_row(
                        params![
                            job.lane_id,
                            request.capability,
                            request.environment_id,
                            source,
                            request.project_id,
                            request.work_id,
                            submitter
                        ],
                        |row| row.get(0),
                    )?;
                if !eligible {
                    return Ok(false);
                }
                if let Some(old) = replace {
                    if !waiting.is_empty()
                        && Self::replacement_on(
                            conn,
                            &job.lane_id,
                            &request.capability,
                            &request.environment_id,
                            &waiting,
                        )?
                        .as_deref()
                            != Some(old.as_str())
                    {
                        return Ok(false);
                    }
                    let unused = conn
                        .prepare_cached(
                            "SELECT j.job_id FROM canaries c JOIN jobs j USING (job_id)
                         WHERE c.canary_id = ?1 AND c.worker_id IS NULL AND j.state = 'queued'
                           AND j.canary_kind <> 'formal_probe'
                           AND j.lane_id = ?2 AND j.capability = ?3 AND j.environment_id = ?4",
                        )?
                        .query_row(
                            params![old, job.lane_id, request.capability, request.environment_id],
                            |row| row.get(0),
                        )
                        .optional()?;
                    let Some(job_id) = unused else {
                        return Ok(false);
                    };
                    end_canary(conn, job_id, now)?;
                }
            }
            let job_id = insert_job(conn, ctx, &job, now)?;
            conn.prepare_cached(
                "INSERT INTO canaries (canary_id, job_id, record) VALUES (?1, ?2, ?3)",
            )?
            .execute(params![canary_id, job_id, record])?;
            Ok(true)
        })
    }

    /// Payloads of signed real jobs that passed most recently, submitter included, to forge
    /// canaries from. Unreadable ones are skipped. Center only, in the background: it
    /// may walk through many settled jobs.
    pub fn canary_origins(
        &self,
        lane_id: &str,
        capability: &str,
        environment_id: &str,
        limit: u32,
    ) -> Result<Vec<LeanPayload>> {
        self.canary_origin_batch(lane_id, capability, environment_id, limit)
            .map(|(origins, _)| origins)
    }

    /// Return the formal origins and the number of unreadable payloads in the bounded
    /// sample. This distinguishes an empty draft pilot from damaged local storage.
    pub fn canary_origin_batch(
        &self,
        lane_id: &str,
        capability: &str,
        environment_id: &str,
        limit: u32,
    ) -> Result<(Vec<LeanPayload>, usize)> {
        self.formal_sources(lane_id, capability, environment_id, limit, None, &mut None)
    }

    /// When a full lane blocks a member, rotate unused stock that covers
    /// no other waiting member first. Protect each member's last eligible
    /// sample, then minimize lost coverage. Prefer the oldest on equal coverage.
    /// Selection is only a hint; stock_formal_canary rechecks ownership.
    pub fn formal_canary_to_rotate(
        &self,
        lane_id: &str,
        capability: &str,
        environment_id: &str,
        waiting: &[(String, u32)],
    ) -> Result<Option<String>> {
        let offers: Vec<_> = waiting
            .iter()
            .map(|(worker, cap)| StockOffer {
                worker: worker.clone(),
                cap: *cap,
                class: None,
                purpose: StockPurpose::Business,
            })
            .collect();
        self.formal_replacement(lane_id, capability, environment_id, &offers)
    }

    /// A probationer needs independent work even between business draws.
    /// Do not remove the only usable sample of another waiting member.
    pub fn formal_replacement(
        &self,
        lane_id: &str,
        capability: &str,
        environment_id: &str,
        waiting: &[StockOffer],
    ) -> Result<Option<String>> {
        self.read(|conn| Self::replacement_on(conn, lane_id, capability, environment_id, waiting))
    }

    fn replacement_on(
        conn: &Connection,
        lane_id: &str,
        capability: &str,
        environment_id: &str,
        waiting: &[StockOffer],
    ) -> Result<Option<String>> {
        if capability == DRAFT_CAPABILITY {
            return Ok(None);
        }
        let offers: Vec<_> = waiting
            .iter()
            .map(|o| {
                let purpose = match o.purpose {
                    StockPurpose::Business => "business",
                    StockPurpose::Probation => "probation",
                    StockPurpose::PublicAudit => "public",
                };
                (&o.worker, o.cap, o.class.map(MemoryClass::header), purpose)
            })
            .collect();
        let waiting = serde_json::to_string(&offers)
            .map_err(|_| StoreError::Invalid("invalid canary demand"))?;
        let public = if offers.iter().any(|o| o.3 == "public")
            && conn.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='admission_orders' AND type='table')",
                [], |r| r.get::<_,bool>(0))? {
            "EXISTS(SELECT 1 FROM admission_orders a WHERE a.lane_id=?1
               AND a.request_id=j.origin AND a.public_l1=1)"
        } else { "0" };
        let split = memory_predicate(Some(MemoryClass::Split));
        let mut stmt = conn.prepare_cached(&format!(
            "WITH stock AS MATERIALIZED (
                 SELECT canaries.canary_id, j.job_id, j.project_id, j.work_id,
                        j.min_memory_tier, j.est_peak_ram_mb, ({split}) AS split,
                        (NOT j.trusted_only AND NOT j.center_only AND NOT j.isolated
                         AND j.authoritative_attempts < j.max_attempts AND {FORMAL_SOURCE_PRESENT}) AS idle_ok,
                        CASE WHEN json_valid(canaries.record) THEN json_extract(canaries.record,'$.origin_request_id') END AS origin
                 FROM canaries INDEXED BY idx_canaries_worker
                 CROSS JOIN jobs j USING (job_id)
                 WHERE canaries.worker_id IS NULL AND j.state = 'queued' AND j.lane_id = ?1
                   AND j.canary_kind NOT IN ('formal_probe','draft_probe')
                   AND j.capability = ?2 AND j.environment_id = ?3
             ), offers AS MATERIALIZED (
                 SELECT json_extract(value, '$[0]') AS worker, json_extract(value, '$[1]') AS cap,
                        json_extract(value, '$[2]') AS class, json_extract(value, '$[3]') AS purpose
                 FROM json_each(?4)
             ), coverage AS (
                 SELECT j.job_id, count(*) OVER (PARTITION BY w.member_id COLLATE NOCASE) AS choices
                 FROM stock j CROSS JOIN offers o JOIN workers w ON w.worker_id=o.worker
                 WHERE w.trust_state <> 'quarantined'
                   AND CASE o.purpose WHEN 'probation' THEN w.trust_state='probation' AND j.idle_ok
                       WHEN 'public' THEN j.min_memory_tier=1 AND {public}
                       ELSE w.canary_due END
                   AND j.min_memory_tier <= w.memory_tier
                   AND j.est_peak_ram_mb <= min(o.cap, w.sandbox_cap_ram_mb)
                   AND (o.class IS NULL OR (o.class='split')=j.split)
                   AND NOT {MEMBER_SAW_WORK}
                   GROUP BY j.job_id, w.member_id COLLATE NOCASE
             )
             SELECT s.canary_id FROM stock s LEFT JOIN coverage USING (job_id)
             GROUP BY s.job_id
             HAVING count(*) FILTER (WHERE choices = 1) = 0
             ORDER BY count(choices), s.job_id LIMIT 1"
        ))?;
        Ok(stmt
            .query_row(
                params![lane_id, capability, environment_id, waiting],
                |row| row.get(0),
            )
            .optional()?)
    }

    /// Only for a worker still due, with no pending assignment or suitable
    /// ready sample. Filter exposure and resources *before* LIMIT, since
    /// the newest signed jobs may all have been handled by the same member.
    /// Keep the returned (update time, job ID) cursor for the next round:
    /// a page of unreadable or unforgeable jobs must not hide older sources.
    pub fn canary_origins_for_worker(
        &self,
        lane_id: &str,
        capability: &str,
        environment_id: &str,
        limit: u32,
        worker_and_cap_mb: (&str, u32),
        cursor: &mut Option<(i64, i64)>,
    ) -> Result<(Vec<LeanPayload>, usize)> {
        self.formal_sources(
            lane_id,
            capability,
            environment_id,
            limit,
            Some(StockOffer {
                worker: worker_and_cap_mb.0.into(),
                cap: worker_and_cap_mb.1,
                purpose: StockPurpose::Business,
                class: None,
            }),
            cursor,
        )
    }

    /// A probation exam can be due independently of the random business
    /// audit draw. Never change that draw just to request a replacement.
    pub fn idle_canary_origins(
        &self,
        lane_id: &str,
        capability: &str,
        environment_id: &str,
        limit: u32,
        offer: (&str, u32, Option<pmev_contract::edge_v2::MemoryClass>),
        cursor: &mut Option<(i64, i64)>,
    ) -> Result<(Vec<LeanPayload>, usize)> {
        self.formal_sources(
            lane_id,
            capability,
            environment_id,
            limit,
            Some(StockOffer {
                worker: offer.0.into(),
                cap: offer.1,
                purpose: StockPurpose::Probation,
                class: offer.2,
            }),
            cursor,
        )
    }

    /// Same rotation and cursor as ordinary audits. Restricted demand is
    /// charged to its active permit and only public L1 origins can fill it.
    pub fn restricted_canary_origins(
        &self,
        permit: &crate::FormalPermit,
        cap: u32,
        class: Option<pmev_contract::edge_v2::MemoryClass>,
        limit: u32,
        cursor: &mut Option<(i64, i64)>,
        now_ms: u64,
    ) -> Result<(Vec<LeanPayload>, usize)> {
        if !self
            .formal_permit(&permit.worker_id, now_ms)?
            .is_some_and(|p| p.same_grant(permit))
            || !self.formal_progress(permit)?.audit_due
        {
            return Ok((Vec::new(), 0));
        }
        self.formal_sources(
            "L1",
            "lean4:l1",
            &permit.environment_id,
            limit,
            Some(StockOffer {
                worker: permit.worker_id.clone(),
                cap,
                purpose: StockPurpose::PublicAudit,
                class,
            }),
            cursor,
        )
    }

    fn formal_sources(
        &self,
        lane_id: &str,
        capability: &str,
        environment_id: &str,
        limit: u32,
        target: Option<StockOffer>,
        cursor: &mut Option<(i64, i64)>,
    ) -> Result<(Vec<LeanPayload>, usize)> {
        let before = cursor.take().unwrap_or((i64::MAX, i64::MAX));
        if capability == DRAFT_CAPABILITY || limit == 0 {
            return Ok((Vec::new(), 0));
        }
        let limit = limit.min(256);
        // Keeps `prune_settled` from removing the files in between.
        let _held = self.inner.payloads.hold_all();
        let digests: Vec<String> = self.read(|conn| {
            let target = target.as_ref();
            let restricted = target.is_some_and(|t| matches!(t.purpose,StockPurpose::PublicAudit));
            let idle = target.is_some_and(|t| matches!(t.purpose,StockPurpose::Probation));
            let class = memory_predicate(target.and_then(|t|t.class));
            let tier=if restricted {"j.min_memory_tier=1"} else {"j.min_memory_tier <= w.memory_tier"};
            let fits = format!(
                "{tier} AND {class} AND j.est_peak_ram_mb <= min(?5,w.sandbox_cap_ram_mb)
                 AND j.submitter_member_id IS NOT NULL AND NOT {MEMBER_SAW_WORK}"
            );
            let (due, public_origin, public_sample) = if restricted {
                if !conn.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='admission_orders' AND type='table')",
                    [], |r| r.get::<_,bool>(0))? {return Ok(Vec::new())}
                ("1",
                 "EXISTS (SELECT 1 FROM admission_orders a WHERE a.job_id=j.job_id AND a.public_l1=1)",
                 "EXISTS (SELECT 1 FROM admission_orders a WHERE a.public_l1=1 AND a.lane_id=j.lane_id
                    AND a.request_id=CASE WHEN json_valid(c.record) THEN json_extract(c.record,'$.origin_request_id') END)")
            } else if idle {
                ("w.trust_state='probation'", "1", "NOT j.trusted_only AND NOT j.center_only AND NOT j.isolated AND j.authoritative_attempts<j.max_attempts")
            } else { ("w.canary_due","1","1") };
            if let Some(StockOffer{worker:worker_id,cap,..}) = target {
                let needs: bool = conn.prepare_cached(&format!(
                    "SELECT EXISTS (SELECT 1 FROM workers w
                     WHERE w.worker_id = ?4 AND {due} AND w.trust_state <> 'quarantined'
                       AND NOT EXISTS (
                         SELECT 1 FROM canaries c INDEXED BY idx_canaries_worker
                         CROSS JOIN jobs j USING (job_id)
                         WHERE (c.worker_id IS NULL OR c.worker_id = w.worker_id)
                           AND j.lane_id = ?1 AND j.capability = ?2 AND j.environment_id = ?3
                           AND j.canary_kind <> 'formal_probe'
                           AND {public_sample}
                           AND ((c.worker_id = w.worker_id AND j.state NOT IN ('completed', 'exhausted'))
                             OR (c.worker_id IS NULL AND j.state = 'queued' AND {fits}))))"
                ))?.query_row(params![lane_id, capability, environment_id, worker_id, cap],
                    |row| row.get(0))?;
                if !needs {
                    return Ok(Vec::new());
                }
            }
            let mut stmt = conn.prepare_cached(&format!(
                "SELECT j.payload_sha256, j.updated_at_ms, j.job_id FROM jobs j INDEXED BY idx_jobs_settled WHERE {SIGNED_PASS}
                   AND {public_origin}
                   AND j.lane_id = ?1 AND j.capability = ?2 AND j.environment_id = ?3
                   AND (j.updated_at_ms, j.job_id) < (?7, ?8)
                   AND (?4 IS NULL OR EXISTS (
                     SELECT 1 FROM workers w WHERE w.worker_id = ?4 AND {fits}))
                 ORDER BY j.updated_at_ms DESC, j.job_id DESC LIMIT ?6"
            ))?;
            let mut rows = stmt.query(params![
                lane_id, capability, environment_id, target.map(|t| &t.worker),
                target.map(|t| t.cap), limit + 1, before.0, before.1,
            ])?;
            let mut page = Vec::new();
            while let Some(row) = rows.next()? {
                page.push(row.get(0)?);
                if page.len() == limit as usize {
                    let last = (row.get(1)?, row.get(2)?);
                    *cursor = rows.next()?.map(|_| last);
                    break;
                }
            }
            Ok(page)
        })?;
        let origins: Vec<_> = digests
            .iter()
            .filter_map(|sha256| self.parse_payload(sha256).ok())
            .collect();
        let unreadable = digests.len() - origins.len();
        Ok((origins, unreadable))
    }
}
