use super::comparison::{
    compare_replies, compare_verdicts, effective_category, Class, EffectiveCategory, Finding,
    Mirrored, Reply,
};
use super::relay::Endpoint;
use crate::now_ms;
use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

pub(super) const POLL_BATCH: u32 = 16;
const MAX_POLL_DELAY_MS: u64 = 60_000;
/// A full journal stops recording. Old records are never dropped silently.
const MAX_RECORDS: i64 = 1_000_000;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS submissions (
    id INTEGER PRIMARY KEY,
    lane TEXT NOT NULL,
    request_id TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    primary_status INTEGER NOT NULL,
    primary_code TEXT NOT NULL,
    candidate_status INTEGER,
    candidate_code TEXT,
    class TEXT,
    kind TEXT,
    at_ms INTEGER NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS jobs (
    lane TEXT NOT NULL,
    request_id TEXT NOT NULL,
    request_sha256 TEXT NOT NULL,
    capability TEXT NOT NULL,
    followed INTEGER NOT NULL DEFAULT 0,
    primary_verdict TEXT,
    candidate_verdict TEXT,
    class TEXT,
    kind TEXT,
    effective_category TEXT,
    polls INTEGER NOT NULL DEFAULT 0,
    next_poll_ms INTEGER NOT NULL DEFAULT 0,
    deadline_ms INTEGER NOT NULL,
    at_ms INTEGER NOT NULL,
    PRIMARY KEY (lane, request_id)
) STRICT;
CREATE INDEX IF NOT EXISTS jobs_open ON jobs (lane, next_poll_ms) WHERE class IS NULL;
CREATE TABLE IF NOT EXISTS lost (id INTEGER PRIMARY KEY CHECK (id = 1), count INTEGER NOT NULL) STRICT;
INSERT OR IGNORE INTO lost VALUES (1, 0);
";

pub(super) type Sql<T> = Result<T, rusqlite::Error>;

pub(super) fn has_effective_category(conn: &Connection) -> Sql<bool> {
    let mut rows = conn.prepare("PRAGMA table_info(jobs)")?;
    let names = rows
        .query_map([], |row| row.get::<_, String>(1))?
        .collect::<Sql<Vec<_>>>()?;
    Ok(names.iter().any(|name| name == "effective_category"))
}

fn to_i64(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

/// Blocking. One process writes; the report may read at the same time.
pub(super) struct Journal(Mutex<Connection>);

pub(super) struct DueJob {
    pub(super) request_id: String,
    pub(super) sha256: String,
    polls: u32,
}

impl Journal {
    pub(super) fn open(dir: &Path) -> Sql<Self> {
        let conn = Connection::open(dir.join("shadow.db"))?;
        conn.busy_timeout(Duration::from_secs(2))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.execute_batch(SCHEMA)?;
        if !has_effective_category(&conn)? {
            conn.execute("ALTER TABLE jobs ADD COLUMN effective_category TEXT", [])?;
        }
        // Bodies are kept in memory only, so a queue does not survive a restart.
        conn.execute_batch(
            "UPDATE submissions SET class = 'inconclusive', kind = 'interrupted' WHERE class IS NULL;
             UPDATE jobs SET class = 'inconclusive', kind = 'not_mirrored', effective_category = 'incomplete'
             WHERE class IS NULL AND followed = 0;",
        )?;
        Ok(Self(Mutex::new(conn)))
    }

    pub(super) fn with<T>(
        &self,
        work: impl FnOnce(&rusqlite::Transaction<'_>) -> Sql<T>,
    ) -> Sql<T> {
        let mut conn = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let tx = conn.transaction()?;
        let value = work(&tx)?;
        tx.commit()?;
        Ok(value)
    }

    /// Record what the previous verifier answered. `None` when the journal is full.
    pub(super) fn submitted(
        &self,
        lane: &str,
        endpoint: Endpoint,
        request_id: &str,
        job: Option<&Mirrored>,
        primary: &Reply,
        deadline_ms: u64,
    ) -> Sql<Option<i64>> {
        self.with(|tx| {
            let last: Option<i64> =
                tx.query_row("SELECT max(id) FROM submissions", [], |row| row.get(0))?;
            if last.unwrap_or(0) >= MAX_RECORDS {
                return Ok(None);
            }
            let now = to_i64(now_ms());
            tx.execute(
                "INSERT INTO submissions
                 (lane, request_id, endpoint, primary_status, primary_code, at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    lane,
                    request_id,
                    endpoint.path(),
                    primary.status,
                    primary.code,
                    now
                ],
            )?;
            let id = tx.last_insert_rowid();
            if let Some(job) = job.filter(|_| primary.accepted) {
                tx.execute(
                    "INSERT OR IGNORE INTO jobs
                     (lane, request_id, request_sha256, capability, deadline_ms, at_ms)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        lane,
                        job.request_id,
                        job.sha256,
                        job.capability,
                        to_i64(deadline_ms),
                        now
                    ],
                )?;
            }
            Ok(Some(id))
        })
    }

    /// Record the end of a mirrored submission. A job starts to be followed once both
    /// sides accepted it, also when an earlier attempt to mirror it had failed.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn mirrored(
        &self,
        id: i64,
        lane: &str,
        endpoint: Endpoint,
        request_id: &str,
        primary: &Reply,
        candidate: Option<&Reply>,
        skipped: Option<&'static str>,
        next_poll_ms: u64,
    ) -> Sql<Finding> {
        self.with(|tx| {
            let known = tx
                .query_row(
                    "SELECT followed FROM jobs WHERE lane = ?1 AND request_id = ?2",
                    params![lane, request_id],
                    |row| row.get::<_, bool>(0),
                )
                .optional()?
                .unwrap_or(false);
            let finding = match skipped {
                Some(kind) => (Class::Inconclusive, kind),
                None => compare_replies(endpoint, primary, candidate, known),
            };
            tx.execute(
                "UPDATE submissions SET candidate_status = ?2, candidate_code = ?3,
                 class = ?4, kind = ?5 WHERE id = ?1",
                params![
                    id,
                    candidate.map(|reply| reply.status),
                    candidate.map(|reply| &reply.code),
                    finding.0.as_str(),
                    finding.1
                ],
            )?;
            if primary.accepted && candidate.is_some_and(|reply| reply.accepted) {
                tx.execute(
                    "UPDATE jobs SET followed = 1, class = NULL, kind = NULL, next_poll_ms = ?3
                     WHERE lane = ?1 AND request_id = ?2 AND followed = 0",
                    params![lane, request_id, to_i64(next_poll_ms)],
                )?;
            } else if primary.accepted {
                tx.execute(
                    "UPDATE jobs SET class = 'inconclusive', kind = 'not_mirrored',
                     effective_category = 'incomplete'
                     WHERE lane = ?1 AND request_id = ?2 AND followed = 0",
                    params![lane, request_id],
                )?;
            }
            Ok(finding)
        })
    }

    pub(super) fn request_sha256(&self, lane: &str, request_id: &str) -> Sql<Option<String>> {
        self.with(|tx| {
            tx.query_row(
                "SELECT request_sha256 FROM jobs WHERE lane = ?1 AND request_id = ?2",
                params![lane, request_id],
                |row| row.get(0),
            )
            .optional()
        })
    }

    /// Store one side's verdict and compare once both are there. The first verdict of
    /// a side stays, because the Host acts on the first one too.
    pub(super) fn settled(
        &self,
        lane: &str,
        request_id: &str,
        side: Side,
        verdict: &str,
    ) -> Sql<Option<Finding>> {
        let column = side.column();
        self.with(|tx| {
            tx.execute(
                &format!(
                    "UPDATE jobs SET {column} = coalesce({column}, ?3)
                     WHERE lane = ?1 AND request_id = ?2"
                ),
                params![lane, request_id, verdict],
            )?;
            let both: Option<(String, String)> = tx
                .query_row(
                    "SELECT primary_verdict, candidate_verdict FROM jobs
                     WHERE lane = ?1 AND request_id = ?2
                     AND primary_verdict IS NOT NULL AND candidate_verdict IS NOT NULL
                     AND (class IS NULL OR class = 'inconclusive')",
                    params![lane, request_id],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            let Some((primary, candidate)) = both else {
                return Ok(None);
            };
            let finding = compare_verdicts(&primary, &candidate);
            close(
                tx,
                lane,
                request_id,
                finding.0,
                finding.1,
                effective_category(&primary, &candidate),
            )?;
            Ok(Some(finding))
        })
    }

    /// An answer that breaks the contract ends the comparison of a job.
    pub(super) fn broken(&self, lane: &str, request_id: &str, kind: &str) -> Sql<()> {
        self.with(|tx| {
            close(
                tx,
                lane,
                request_id,
                Class::Divergence,
                kind,
                EffectiveCategory::Divergence,
            )
        })
    }

    /// Due jobs, moved to their next poll. Jobs past the deadline are closed.
    pub(super) fn due(&self, lane: &str, first_poll_ms: u64) -> Sql<Vec<DueJob>> {
        self.with(|tx| {
            let now = now_ms();
            tx.execute(
                "UPDATE jobs SET class = 'inconclusive', kind = CASE
                     WHEN candidate_verdict IS NULL THEN 'candidate_unsettled'
                     ELSE 'primary_unobserved' END,
                     effective_category = 'incomplete'
                 WHERE lane = ?1 AND class IS NULL AND followed = 1 AND deadline_ms <= ?2",
                params![lane, to_i64(now)],
            )?;
            let jobs = tx
                .prepare_cached(
                    "SELECT request_id, request_sha256, polls FROM jobs
                     WHERE lane = ?1 AND class IS NULL AND followed = 1
                     AND candidate_verdict IS NULL AND next_poll_ms <= ?2
                     ORDER BY next_poll_ms LIMIT ?3",
                )?
                .query_map(params![lane, to_i64(now), POLL_BATCH], |row| {
                    Ok(DueJob {
                        request_id: row.get(0)?,
                        sha256: row.get(1)?,
                        polls: row.get(2)?,
                    })
                })?
                .collect::<Sql<Vec<_>>>()?;
            for job in &jobs {
                let delay = first_poll_ms
                    .saturating_mul(2 << job.polls.min(16))
                    .min(MAX_POLL_DELAY_MS);
                tx.execute(
                    "UPDATE jobs SET polls = polls + 1, next_poll_ms = ?3
                     WHERE lane = ?1 AND request_id = ?2",
                    params![lane, job.request_id, to_i64(now.saturating_add(delay))],
                )?;
            }
            Ok(jobs)
        })
    }

    pub(super) fn add_lost(&self, count: u64) -> Sql<()> {
        self.with(|tx| {
            tx.execute("UPDATE lost SET count = count + ?1", [to_i64(count)])?;
            Ok(())
        })
    }
}

fn close(
    tx: &rusqlite::Transaction<'_>,
    lane: &str,
    request_id: &str,
    class: Class,
    kind: &str,
    effective: EffectiveCategory,
) -> Sql<()> {
    tx.execute(
        "UPDATE jobs SET class = ?3, kind = ?4, effective_category = ?5
         WHERE lane = ?1 AND request_id = ?2",
        params![lane, request_id, class.as_str(), kind, effective.as_str()],
    )?;
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Side {
    Primary,
    Candidate,
}

impl Side {
    fn column(self) -> &'static str {
        match self {
            Self::Primary => "primary_verdict",
            Self::Candidate => "candidate_verdict",
        }
    }
}
