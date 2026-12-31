//! Read-side ranking and write-side last-choice protection share the
//! exact same eligibility predicates. Stock and offers are bounded.
use super::{
    memory_predicate, MemoryClass, Result, StockOffer, StockPurpose, StoreError,
    FORMAL_SOURCE_PRESENT, MEMBER_SAW_WORK,
};
use rusqlite::{params, Connection, OptionalExtension};

pub(super) struct Coverage {
    tables: String,
    fits: String,
    offers: String,
}

impl Coverage {
    pub(super) fn new(conn: &Connection, waiting: &[StockOffer]) -> Result<Self> {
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
        let public = if offers.iter().any(|o| o.3 == "public")
            && conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='admission_orders' AND type='table')",
                [], |r| r.get::<_,bool>(0))? {
            "EXISTS(SELECT 1 FROM admission_orders a WHERE a.lane_id=?1
               AND a.request_id=j.origin AND a.public_l1=1)"
        } else { "0" };
        let offers = serde_json::to_string(&offers)
            .map_err(|_| StoreError::Invalid("invalid canary demand"))?;
        let split = memory_predicate(Some(MemoryClass::Split));
        let tables = format!(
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
                 SELECT o.key AS offer_id, w.member_id, w.trust_state, w.canary_due, w.memory_tier,
                        min(json_extract(o.value, '$[1]'), w.sandbox_cap_ram_mb) AS cap,
                        json_extract(o.value, '$[2]') AS class, json_extract(o.value, '$[3]') AS purpose
                 FROM json_each(?4) o JOIN workers w ON w.worker_id=json_extract(o.value, '$[0]')
                 WHERE w.trust_state <> 'quarantined'
             )"
        );
        let fits = format!(
            "CASE w.purpose WHEN 'probation' THEN w.trust_state='probation' AND j.idle_ok
               WHEN 'public' THEN j.min_memory_tier=1 AND {public}
               ELSE w.canary_due END
             AND j.min_memory_tier <= w.memory_tier
             AND j.est_peak_ram_mb <= w.cap
             AND (w.class IS NULL OR (w.class='split')=j.split)
             AND NOT {MEMBER_SAW_WORK}"
        );
        Ok(Self {
            tables,
            fits,
            offers,
        })
    }

    /// Protect each offer's last usable question, even if another device
    /// or purpose of that member has more choices. Rank by distinct members.
    pub(super) fn nominate(
        &self,
        conn: &Connection,
        lane: &str,
        capability: &str,
        environment: &str,
    ) -> Result<Option<String>> {
        let mut stmt = conn.prepare_cached(&format!(
            "{tables}, coverage AS (
                 SELECT j.job_id, w.member_id, count(*) OVER (PARTITION BY w.offer_id) AS choices
                 FROM offers w CROSS JOIN stock j WHERE {fits}
             )
             SELECT s.canary_id FROM stock s LEFT JOIN coverage USING (job_id)
             GROUP BY s.job_id
             HAVING count(*) FILTER (WHERE choices = 1) = 0
             ORDER BY count(DISTINCT member_id COLLATE NOCASE), s.job_id LIMIT 1",
            tables = self.tables,
            fits = self.fits
        ))?;
        Ok(stmt
            .query_row(params![lane, capability, environment, self.offers], |row| {
                row.get(0)
            })
            .optional()?)
    }

    /// The writer already checked ownership and scope of this exact job.
    /// Stop at the first offer losing its last choice, or the first usable
    /// alternative for each affected offer. Never rerank the whole lane.
    pub(super) fn last_choice(
        &self,
        conn: &Connection,
        lane: &str,
        capability: &str,
        environment: &str,
        old_job: i64,
    ) -> Result<bool> {
        let mut stmt = conn.prepare_cached(&format!(
            "{tables}
             SELECT EXISTS (
                 SELECT 1 FROM stock j CROSS JOIN offers w
                 WHERE j.job_id=?5 AND {fits}
                   AND NOT EXISTS (
                       SELECT 1 FROM stock j WHERE j.job_id<>?5 AND {fits}
                   )
             )",
            tables = self.tables,
            fits = self.fits
        ))?;
        Ok(stmt.query_row(
            params![lane, capability, environment, self.offers, old_job],
            |row| row.get(0),
        )?)
    }
}
