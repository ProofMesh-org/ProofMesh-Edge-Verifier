//! Draft qualification is local to a worker and a center environment. A
//! confirmed block applies to the member without changing formal trust.

use super::settlement::{finish_report, Assessment};
use crate::{
    convert::{int, uint},
    db::Durability,
    job_repo::Held,
    Result, Store, StoreError, WorkerTrust,
};
use pmev_contract::edge_v2::TrustState;
use rusqlite::{params, Connection, OptionalExtension, Row};
use std::collections::HashMap;
use std::collections::HashSet;

/// Versioned independently of the optional extensions on schema 7. Install
/// inside the first settlement (or migration) transaction only. A quarantine
/// invalidates the worker's evidence, never a block, delay or outstanding test.
pub(crate) fn ensure_draft_storage(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS draft_restrictions (
            worker_id TEXT PRIMARY KEY REFERENCES workers(worker_id),
            blocked INTEGER NOT NULL CHECK(blocked IN (0, 1)),
            blocked_by TEXT,
            failed INTEGER NOT NULL CHECK(failed BETWEEN 0 AND 4294967295),
            missed INTEGER NOT NULL CHECK(missed BETWEEN 0 AND 4294967295),
            consecutive_failures INTEGER NOT NULL CHECK(consecutive_failures BETWEEN 0 AND 4294967295),
            cooldown_until_ms INTEGER NOT NULL CHECK(cooldown_until_ms >= 0),
            retest_due_ms INTEGER NOT NULL CHECK(retest_due_ms >= 0),
            retest_positive_pending INTEGER NOT NULL CHECK(retest_positive_pending IN (0, 1)),
            retest_negative_pending INTEGER NOT NULL CHECK(retest_negative_pending IN (0, 1)),
            jobs_remaining INTEGER NOT NULL CHECK(jobs_remaining BETWEEN 0 AND 4294967295)
         ) STRICT, WITHOUT ROWID;
         CREATE INDEX IF NOT EXISTS idx_draft_blocked ON draft_restrictions(worker_id) WHERE blocked = 1;
         CREATE TABLE IF NOT EXISTS draft_progress (
            worker_id TEXT PRIMARY KEY REFERENCES draft_restrictions(worker_id),
            scope TEXT NOT NULL,
            passed INTEGER NOT NULL CHECK(passed BETWEEN 0 AND 4294967295),
            positive INTEGER NOT NULL CHECK(positive BETWEEN 0 AND 4294967295),
            updated_ms INTEGER NOT NULL CHECK(updated_ms >= 0),
            ready INTEGER NOT NULL CHECK(ready IN (0, 1))
         ) STRICT, WITHOUT ROWID;
         CREATE TRIGGER IF NOT EXISTS clear_quarantined_draft_progress
         AFTER UPDATE OF trust_state ON workers WHEN NEW.trust_state = 'quarantined'
         BEGIN
            DELETE FROM draft_progress WHERE worker_id = NEW.worker_id;
         END;
         CREATE TRIGGER IF NOT EXISTS count_completed_business_drafts
         AFTER UPDATE OF state ON jobs WHEN OLD.state <> 'completed' AND NEW.state = 'completed'
           AND NEW.canary_kind IS NULL AND NEW.capability = 'lean4:l1-draft'
           AND NEW.outcome IN ('passed', 'failed')
         BEGIN
            UPDATE draft_restrictions SET jobs_remaining = jobs_remaining - 1,
                retest_due_ms = CASE WHEN jobs_remaining = 1
                    THEN MIN(retest_due_ms, MAX(1, NEW.updated_at_ms)) ELSE retest_due_ms END
            WHERE worker_id = NEW.winner_worker_id AND jobs_remaining > 0 AND retest_due_ms > 0;
         END;
         INSERT OR IGNORE INTO meta(key, value) VALUES ('draft_extension_version', 2);",
    )?;
    Ok(())
}

const PROGRESS: &str =
    "SELECT COALESCE(d.scope, ''), COALESCE(d.passed, 0), r.failed, COALESCE(d.positive, 0),
            r.missed, COALESCE(d.updated_ms, 0), COALESCE(d.ready, 0) AND NOT r.blocked,
            r.blocked, r.consecutive_failures, r.cooldown_until_ms, r.retest_due_ms,
            r.retest_positive_pending, r.retest_negative_pending, r.jobs_remaining, r.worker_id
     FROM draft_restrictions r LEFT JOIN draft_progress d USING(worker_id)";

// Keep the sparse block index on the outside, including offline workers
// whose positive evidence has been cleared or whose block predates blocked_by.
const BLOCKED_MEMBERS: &str =
    "SELECT owner.member_id FROM draft_restrictions b INDEXED BY idx_draft_blocked
     CROSS JOIN workers owner ON owner.worker_id = b.worker_id WHERE b.blocked = 1";

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DraftProgress {
    pub scope: String,
    pub passed: u32,
    pub failed: u32,
    pub positive: u32,
    pub missed: u32,
    pub updated_ms: u64,
    /// Snapshot of the last assessment. Check current trust, scope, deadlines
    /// and restrictions separately before dispatching or counting capacity.
    pub ready: bool,
    pub blocked: bool,
    pub consecutive_failures: u32,
    pub cooldown_until_ms: u64,
    /// Zero until the judge schedules the next periodic test.
    pub retest_due_ms: u64,
    pub retest_positive_pending: bool,
    pub retest_negative_pending: bool,
    /// Completing this many more business drafts brings the test forward.
    pub jobs_remaining: u32,
}

impl DraftProgress {
    /// Begin at 30 seconds and double consecutive delays up to 15 minutes.
    pub fn defer(&mut self, now_ms: u64) {
        let delay = (30_000_u64 << self.consecutive_failures.min(5)).min(900_000);
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        self.cooldown_until_ms = now_ms.saturating_add(delay).min(i64::MAX as u64);
    }

    pub fn clear_cooldown(&mut self) {
        self.consecutive_failures = 0;
        self.cooldown_until_ms = 0;
    }

    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            scope: row.get(0)?,
            passed: row.get(1)?,
            failed: row.get(2)?,
            positive: row.get(3)?,
            missed: row.get(4)?,
            updated_ms: uint(row.get(5)?),
            ready: row.get(6)?,
            blocked: row.get(7)?,
            consecutive_failures: row.get(8)?,
            cooldown_until_ms: uint(row.get(9)?),
            retest_due_ms: uint(row.get(10)?),
            retest_positive_pending: row.get(11)?,
            retest_negative_pending: row.get(12)?,
            jobs_remaining: row.get(13)?,
        })
    }

    fn load_raw(conn: &Connection, worker: &str) -> Result<Self> {
        Ok(conn
            .prepare_cached(&format!("{PROGRESS} WHERE r.worker_id = ?1"))?
            .query_row([worker], Self::from_row)
            .optional()?
            .unwrap_or_default())
    }

    // Only the worker's own evidence may be written back.
    fn for_update(conn: &Connection, worker: &str) -> Result<Self> {
        if !has_progress(conn)? {
            ensure_draft_storage(conn)?;
            return Ok(Self::default());
        }
        Self::load_raw(conn, worker)
    }

    pub(crate) fn member_blocked(conn: &Connection, member: &str) -> Result<bool> {
        if !has_progress(conn)? {
            return Ok(false);
        }
        Ok(conn
            .prepare_cached(&format!(
                "SELECT EXISTS({BLOCKED_MEMBERS} AND owner.member_id = ?1 COLLATE NOCASE)"
            ))?
            .query_row([member], |row| row.get(0))?)
    }

    fn apply_block(&mut self) {
        self.blocked = true;
        self.ready = false;
    }

    pub(crate) fn load(conn: &Connection, worker: &str) -> Result<Self> {
        if !has_progress(conn)? {
            return Ok(Self::default());
        }
        let mut progress = Self::load_raw(conn, worker)?;
        let blocked = conn
            .prepare_cached(&format!(
                "SELECT EXISTS({BLOCKED_MEMBERS} AND owner.member_id COLLATE NOCASE =
                    (SELECT member_id FROM workers WHERE worker_id = ?1))"
            ))?
            .query_row([worker], |row| row.get::<_, bool>(0))?;
        if blocked {
            progress.apply_block();
        }
        Ok(progress)
    }

    /// Add member blocks in one pass over the caller's stats snapshot,
    /// including recent workers with no local assessment at all.
    pub(crate) fn load_recent(conn: &Connection, since: i64) -> Result<HashMap<String, Self>> {
        if !has_progress(conn)? {
            return Ok(HashMap::new());
        }
        let mut stmt = conn.prepare_cached(&format!(
            "{PROGRESS} JOIN workers w ON w.worker_id = r.worker_id WHERE w.last_seen_at_ms >= ?1"
        ))?;
        let rows = stmt.query_map([since], |row| Ok((row.get(14)?, Self::from_row(row)?)))?;
        let mut recent = rows.collect::<rusqlite::Result<HashMap<String, Self>>>()?;
        let mut blocked = conn.prepare_cached(&format!(
            "SELECT worker_id FROM workers WHERE last_seen_at_ms >= ?1
             AND member_id COLLATE NOCASE IN ({BLOCKED_MEMBERS})"
        ))?;
        for worker in blocked.query_map([since], |row| row.get::<_, String>(0))? {
            recent.entry(worker?).or_default().apply_block();
        }
        Ok(recent)
    }

    fn save(
        &self,
        conn: &Connection,
        worker: &str,
        now: i64,
        canary_id: Option<&str>,
    ) -> Result<()> {
        // Keep the original block and its evidence even if a stale judgement
        // or a new scope replaces the rest of the progress.
        let changed = conn
            .prepare_cached(
                "INSERT INTO draft_restrictions
             (worker_id, blocked, blocked_by, failed, missed, consecutive_failures,
              cooldown_until_ms, retest_due_ms, retest_positive_pending,
              retest_negative_pending, jobs_remaining)
             VALUES (?1, ?2, CASE WHEN ?2 THEN ?3 END, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(worker_id) DO UPDATE SET
                blocked = excluded.blocked, blocked_by = excluded.blocked_by,
                failed = excluded.failed, missed = excluded.missed,
                consecutive_failures = excluded.consecutive_failures,
                cooldown_until_ms = excluded.cooldown_until_ms,
                retest_due_ms = excluded.retest_due_ms,
                retest_positive_pending = excluded.retest_positive_pending,
                retest_negative_pending = excluded.retest_negative_pending,
                jobs_remaining = excluded.jobs_remaining
             WHERE NOT draft_restrictions.blocked",
            )?
            .execute(params![
                worker,
                self.blocked,
                canary_id,
                self.failed,
                self.missed,
                self.consecutive_failures,
                int(self.cooldown_until_ms)?,
                int(self.retest_due_ms)?,
                self.retest_positive_pending,
                self.retest_negative_pending,
                self.jobs_remaining,
            ])?;
        if changed == 0 {
            return Ok(());
        }
        conn.prepare_cached(
            "INSERT INTO draft_progress
             (worker_id, scope, passed, positive, updated_ms, ready)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(worker_id) DO UPDATE SET
                scope = excluded.scope, passed = excluded.passed, positive = excluded.positive,
                updated_ms = excluded.updated_ms, ready = excluded.ready",
        )?
        .execute(params![
            worker,
            self.scope,
            self.passed,
            self.positive,
            now,
            self.ready && !self.blocked,
        ])?;
        Ok(())
    }
}

// The first settlement creates the table after pooled readers have cached
// the schema. Run an actual query so SQLite checks the schema cookie. The
// metadata-only table_exists API can return a stale negative indefinitely.
fn has_progress(conn: &Connection) -> Result<bool> {
    let (tables, version): (i64, Option<i64>) = conn
        .prepare_cached(
            "SELECT (SELECT COUNT(*) FROM sqlite_schema WHERE type = 'table'
                       AND name IN ('draft_progress', 'draft_restrictions')),
                (SELECT value FROM meta WHERE key = 'draft_extension_version')",
        )?
        .query_row([], |row| Ok((row.get(0)?, row.get(1)?)))?;
    match (tables, version) {
        (0, None) => Ok(false),
        (2, Some(2)) => Ok(true),
        _ => Err(StoreError::DatabaseCorrupt(
            "invalid draft extension".into(),
        )),
    }
}

/// Infrastructure failures, expiries and worker declines have no verdict to
/// judge. Persist the delay when releasing that lease, including when there is
/// no qualifying evidence yet. A center-side give-back does not blame a worker.
pub(crate) fn defer_probe(conn: &Connection, held: &Held, now: i64) -> Result<i64> {
    let eligible = conn
        .prepare_cached(
            "SELECT EXISTS (
            SELECT 1 FROM job_leases l JOIN jobs j USING(job_id) JOIN workers w USING(worker_id)
            WHERE l.lease_id = ?1 AND NOT l.given_back AND j.canary_kind = 'draft_probe'
              AND j.capability = 'lean4:l1-draft' AND w.trust_state = 'probation'
         )",
        )?
        .query_row([&held.lease.lease_id], |row| row.get::<_, bool>(0))?;
    if !eligible {
        return Ok(0);
    }
    let mut progress = DraftProgress::for_update(conn, &held.worker_id)?;
    progress.defer(uint(now));
    progress.save(conn, &held.worker_id, now, None)?;
    int(progress.cooldown_until_ms)
}

impl Store {
    /// Return local evidence with the member's block applied. Reads do not
    /// install the extension on centers where probes have never run.
    pub fn draft_progress(&self, worker_id: &str) -> Result<DraftProgress> {
        self.read(|conn| DraftProgress::load(conn, worker_id))
    }

    /// A newly authenticated token may not have registered a worker yet.
    pub fn draft_member_blocked(&self, member_id: &str) -> Result<bool> {
        self.read(|conn| DraftProgress::member_blocked(conn, member_id))
    }

    /// Refresh long-poll offers in a single snapshot before planning.
    /// Claim and delivery still recheck the effective block independently.
    pub fn draft_blocked_workers(&self, workers: &[&str]) -> Result<HashSet<String>> {
        if workers.is_empty() {
            return Ok(HashSet::new());
        }
        self.read(|conn| {
            if !has_progress(conn)? {
                return Ok(HashSet::new());
            }
            let ids = serde_json::to_string(workers)
                .map_err(|_| StoreError::Invalid("invalid worker list"))?;
            let mut stmt = conn.prepare_cached(&format!(
                "SELECT w.worker_id FROM json_each(?1) q
                 CROSS JOIN workers w ON w.worker_id = q.value
                 WHERE w.member_id COLLATE NOCASE IN ({BLOCKED_MEMBERS})"
            ))?;
            let rows = stmt.query_map([ids], |row| row.get(0))?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
    }

    /// Apply the center's judgement exactly once. The callback runs on the
    /// writer and must not call the store. Only draft progress is mutable.
    /// The store supplies the judgement timestamp and checks formal quarantine
    /// in the same transaction as the lease release and progress update.
    pub fn settle_draft_probe<F>(&self, canary_id: &str, now_ms: u64, judge: F) -> Result<bool>
    where
        F: FnOnce(&mut DraftProgress, &WorkerTrust) + Send + 'static,
    {
        Ok(self
            .settle_draft_probe_status(canary_id, now_ms, judge)?
            .is_some())
    }

    /// Return the committed effective result so the judge can publish a
    /// promotion only if it survived the member check in this transaction.
    pub fn settle_draft_probe_status<F>(
        &self,
        canary_id: &str,
        now_ms: u64,
        judge: F,
    ) -> Result<Option<DraftProgress>>
    where
        F: FnOnce(&mut DraftProgress, &WorkerTrust) + Send + 'static,
    {
        let now = int(now_ms)?;
        let id = canary_id.to_owned();
        self.write(Durability::Full, move |conn, ctx| {
            let Some(held) = finish_report(conn, ctx, &id, now, Assessment::DraftProbe)? else {
                return Ok(None);
            };
            let worker = &held.worker_id;
            let trust = WorkerTrust::load(conn, worker)?;
            if trust.state == TrustState::Quarantined {
                return Ok(None);
            }
            // Match the owner used by all reads, even if an old lease
            // contains an inconsistent cached member ID.
            let owner: String = conn
                .prepare_cached("SELECT member_id FROM workers WHERE worker_id=?1")?
                .query_row([worker], |row| row.get(0))?;
            let mut progress = DraftProgress::for_update(conn, worker)?;
            let was_blocked = progress.blocked;
            let member_blocked = was_blocked || DraftProgress::member_blocked(conn, &owner)?;
            let ready_scope = progress.ready.then(|| progress.scope.clone());
            judge(&mut progress, &trust);
            // A submitted sibling report can still supply evidence, but
            // cannot create a new qualification after the member was blocked.
            if progress.ready && ready_scope.as_ref() != Some(&progress.scope) && member_blocked {
                progress.ready = false;
            }
            progress.save(conn, worker, now, Some(&id))?;
            if progress.blocked && !was_blocked {
                crate::job_repo::reclaim_blocked_drafts(conn, Some(&owner), now)?;
            }
            // The store owns the timestamp and may have kept an earlier
            // local block instead of writing the callback's tentative state.
            let mut saved = DraftProgress::load_raw(conn, worker)?;
            if member_blocked {
                saved.apply_block();
            }
            Ok(Some(saved))
        })
    }
}
