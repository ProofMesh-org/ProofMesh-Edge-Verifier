//! Registered workers, their reputation counters and quarantine.

mod host_stats;
mod registration;
mod trust;

pub(crate) use host_stats::capacity_workers;
pub(crate) use trust::{check_order, quarantine};

use crate::{
    canary_repo,
    convert::{int, parse_enum, small, uint},
    db::Store,
    error::{Result, StoreError},
    formal_repo,
    job_repo::{active_lease_count, QueueCounts},
    DraftProgress, FormalPermit, FormalProgress,
};
use pmev_contract::{
    edge_v2::{NatType, TrustState},
    tier::MemoryTier,
};
use rusqlite::{params, Connection, OptionalExtension, Row};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerProfile {
    pub worker_id: String,
    /// Authenticated member. Fixed for the life of the worker ID.
    pub member_id: String,
    pub display_name: Option<String>,
    pub memory_tier: MemoryTier,
    pub total_ram_mb: u32,
    pub sandbox_cap_ram_mb: u32,
    pub zram_cap_mb: u32,
    pub cpu_logical_cores: u16,
    pub nat_type: NatType,
    pub uplink_kbps: u32,
    pub isp_region_tag: String,
    pub iroh_node_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerRecord {
    pub profile: WorkerProfile,
    pub trust_state: TrustState,
    pub canary_passed: u32,
    pub canary_failed: u32,
    pub custody_passed: u32,
    pub custody_failed: u32,
    pub spot_audit_passed: u32,
    pub spot_audit_failed: u32,
    /// Claims that ran out without a `start`.
    pub unstarted_leases: u32,
    pub canary_due: bool,
    pub quarantined_by: Option<String>,
    pub last_seen_at_ms: u64,
    /// Last self-reported worker binary version from `/edge/v2/heartbeat` (e.g. `"0.2.0"`).
    pub client_version: Option<String>,
}

/// Stored evidence only. Callers still check current scope, restrictions and
/// live capacity before reporting readiness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QualificationSnapshot {
    pub record: Option<WorkerRecord>,
    pub pending: bool,
    pub active_leases: u32,
    /// Unexpired reservations on this worker, separate from active leases.
    pub reserved_slots: u64,
    /// A public L1 reservation on any device of the registered member.
    pub member_formal_reserved: bool,
    /// An unreleased formal lease blocks eligibility. A reservation alone
    /// does not, so the worker can still claim its reserved job.
    pub formal_eligible: bool,
    pub draft: DraftProgress,
    pub formal: Option<(FormalPermit, FormalProgress)>,
}

/// Full-window totals for one lane, with a bounded sample of its workers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostStats {
    pub formal: QueueCounts,
    pub draft: QueueCounts,
    pub total_workers: u64,
    pub online_workers: u64,
    pub quarantined_workers: u64,
    pub busy_slots: u64,
    pub total_slots: u64,
    pub workers: Vec<HostWorker>,
    /// Complete online-worker load used to aggregate leased capacity before
    /// the bounded worker-detail sample is truncated.
    pub capacity_workers: Vec<HostCapacityWorker>,
    /// In the same read snapshot as the leases, so conversion is counted once.
    pub reservations: crate::admission::Reservations,
}

/// Only the owner lane reports the worker's identity and global load.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostWorker {
    pub record: WorkerRecord,
    /// All active leases, including canary and DAG work that stays out of the
    /// public busy-slot total but still consumes a node slot.
    pub active_lease_count: u64,
    pub active_jobs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostCapacityWorker {
    pub worker_id: String,
    pub member_id: String,
    pub trust_state: TrustState,
    pub custody_failed: u32,
    pub spot_audit_failed: u32,
    pub draft_progress: crate::DraftProgress,
    pub pending_draft_probe: bool,
    /// At least one pending certificate or recent negative event. The
    /// server must apply the actual member limits, including donor caps.
    pub check_formal_limits: bool,
    pub memory_tier: MemoryTier,
    pub total_ram_mb: u32,
    pub sandbox_cap_ram_mb: u32,
    pub cpu_logical_cores: u16,
    pub active_lease_count: u64,
    pub active_jobs: u64,
    pub ready: bool,
    pub owned: bool,
}

/// Reputation of a worker, as the scheduler sees and changes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerTrust {
    pub state: TrustState,
    pub canary_passed: u32,
    pub canary_failed: u32,
    pub custody_passed: u32,
    pub custody_failed: u32,
    pub spot_audit_passed: u32,
    pub spot_audit_failed: u32,
    /// Chosen for a canary and no result yet. True for a new worker.
    pub canary_due: bool,
    /// Canary behind the quarantine in force. Changes to it are ignored.
    pub quarantined_by: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineOrder {
    pub worker_id: String,
    pub reason: String,
    pub canary_kind: Option<String>,
    pub sample_request_id: Option<String>,
}

/// A quarantine the host has not acknowledged yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineReport {
    pub report_id: i64,
    pub worker_id: String,
    pub member_id: String,
    pub reason: String,
    pub canary_kind: Option<String>,
    pub sample_request_id: Option<String>,
    pub detected_at_ms: u64,
    /// Failed deliveries so far.
    pub attempts: u32,
}

const WORKER_COLUMNS: &str = "worker_id, member_id, display_name, memory_tier, total_ram_mb,
    sandbox_cap_ram_mb, zram_cap_mb, cpu_logical_cores, nat_type, uplink_kbps, isp_region_tag,
    iroh_node_id, trust_state, canary_passed, canary_failed, custody_passed, custody_failed,
    spot_audit_passed, spot_audit_failed, unstarted_leases, last_seen_at_ms, canary_due,
    quarantined_by, client_version";

fn worker_record(r: &Row<'_>) -> Result<WorkerRecord> {
    let count = |index| -> Result<u32> { Ok(small(r.get(index)?)) };
    Ok(WorkerRecord {
        profile: WorkerProfile {
            worker_id: r.get(0)?,
            member_id: r.get(1)?,
            display_name: r.get(2)?,
            memory_tier: MemoryTier::try_from(r.get::<_, u8>(3)?)
                .map_err(|_| StoreError::BadRecord("invalid memory tier".into()))?,
            total_ram_mb: count(4)?,
            sandbox_cap_ram_mb: count(5)?,
            zram_cap_mb: count(6)?,
            cpu_logical_cores: r.get(7)?,
            nat_type: parse_enum(r.get(8)?)?,
            uplink_kbps: count(9)?,
            isp_region_tag: r.get(10)?,
            iroh_node_id: r.get(11)?,
        },
        trust_state: parse_enum(r.get(12)?)?,
        canary_passed: count(13)?,
        canary_failed: count(14)?,
        custody_passed: count(15)?,
        custody_failed: count(16)?,
        spot_audit_passed: count(17)?,
        spot_audit_failed: count(18)?,
        unstarted_leases: count(19)?,
        last_seen_at_ms: uint(r.get(20)?),
        canary_due: r.get(21)?,
        quarantined_by: r.get(22)?,
        client_version: r.get(23)?,
    })
}

fn find_worker(conn: &Connection, worker_id: &str) -> Result<Option<WorkerRecord>> {
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT {WORKER_COLUMNS} FROM workers WHERE worker_id = ?1"
    ))?;
    let mut rows = stmt.query([worker_id])?;
    rows.next()?.map(worker_record).transpose()
}

fn has_submitted_lease(conn: &Connection, worker_id: &str) -> Result<bool> {
    // A submitted lease awaits release even past its execution deadline.
    Ok(conn
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM job_leases INDEXED BY idx_leases_worker_active
             WHERE worker_id = ?1 AND released_at_ms IS NULL AND lease_state = 'submitted')",
        )?
        .query_row([worker_id], |r| r.get(0))?)
}

fn confirms_no_submission(lookup: Result<bool>) -> Result<bool> {
    match lookup {
        // Store::read must see corruption to mark the database damaged.
        Err(e @ StoreError::DatabaseCorrupt(_)) => Err(e),
        Ok(false) => Ok(true),
        Ok(true) | Err(_) => Ok(false),
    }
}

fn trust_state(conn: &Connection, worker_id: &str) -> Result<TrustState> {
    let text: Option<String> = conn
        .prepare_cached("SELECT trust_state FROM workers WHERE worker_id = ?1")?
        .query_row([worker_id], |r| r.get(0))
        .optional()?;
    parse_enum(text.ok_or(StoreError::UnknownWorker)?)
}

impl Store {
    pub fn worker(&self, worker_id: &str) -> Result<Option<WorkerRecord>> {
        self.read(|conn| find_worker(conn, worker_id))
    }

    /// Read registration, exams, leases and reservations in one transaction.
    pub fn qualification_snapshot(
        &self,
        worker_id: &str,
        now_ms: u64,
    ) -> Result<QualificationSnapshot> {
        self.qualification_with_idle_slot(worker_id, now_ms)
            .map(|(snapshot, _)| snapshot)
    }

    /// The extra flag is for diagnostics only. A reservation or a submitted
    /// lease can still be outstanding when the normal active count is zero.
    /// A failed submission lookup suppresses the hint unless it reports
    /// database corruption, which must propagate to the store.
    pub fn qualification_with_idle_slot(
        &self,
        worker_id: &str,
        now_ms: u64,
    ) -> Result<(QualificationSnapshot, bool)> {
        let now = int(now_ms)?;
        self.read(|conn| {
            // A reservation converted to a lease must be counted only once.
            let record = find_worker(conn, worker_id)?;
            let member_id = record.as_ref().map(|w| w.profile.member_id.as_str());
            let (reserved_slots, member_formal_reserved) =
                crate::admission::reservation_usage(conn, worker_id, member_id, now)?;
            let formal = formal_repo::current_progress(conn, worker_id, now)?;
            let formal_eligible = match formal.as_ref() {
                Some((permit, exam)) if exam.negative > 0 => {
                    formal_repo::eligible(conn, permit, now)?
                }
                _ => false,
            };
            let snapshot = QualificationSnapshot {
                record,
                pending: canary_repo::pending_draft_probe(conn, worker_id)?,
                draft: DraftProgress::load(conn, worker_id)?,
                active_leases: active_lease_count(conn, worker_id, now)?,
                reserved_slots,
                member_formal_reserved,
                formal_eligible,
                formal,
            };
            let idle = snapshot.record.is_some()
                && !snapshot.pending
                && snapshot.active_leases == 0
                && snapshot.reserved_slots == 0
                && confirms_no_submission(has_submitted_lease(conn, worker_id))?;
            Ok((snapshot, idle))
        })
    }

    /// Workers seen at or after `seen_since_ms`, most recent first.
    pub fn list_workers(&self, seen_since_ms: u64, limit: u32) -> Result<Vec<WorkerRecord>> {
        let since = int(seen_since_ms)?;
        self.read(|conn| {
            let mut stmt = conn.prepare_cached(&format!(
                "SELECT {WORKER_COLUMNS} FROM workers WHERE last_seen_at_ms >= ?1
                 ORDER BY last_seen_at_ms DESC LIMIT ?2"
            ))?;
            let mut rows = stmt.query(params![since, limit])?;
            let mut out = Vec::new();
            while let Some(r) = rows.next()? {
                out.push(worker_record(r)?);
            }
            Ok(out)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{confirms_no_submission, host_stats::HOST_WORKER_LOAD, StoreError};
    use rusqlite::Connection;

    #[test]
    fn idle_hint_requires_confirmed_absence_and_propagates_database_corruption() {
        assert_eq!(confirms_no_submission(Ok(false)), Ok(true));
        assert_eq!(confirms_no_submission(Ok(true)), Ok(false));
        for err in [StoreError::ReadTimeout, StoreError::Sqlite("query".into())] {
            assert_eq!(confirms_no_submission(Err(err)), Ok(false));
        }
        let corrupt = StoreError::DatabaseCorrupt("damaged".into());
        assert_eq!(confirms_no_submission(Err(corrupt.clone())), Err(corrupt));
    }

    #[test]
    fn host_worker_load_streams_the_window_without_a_group_sort() {
        let conn = Connection::open_in_memory().unwrap();
        crate::db::configure(&conn).unwrap();
        conn.execute_batch(include_str!("schema.sql")).unwrap();
        let mut stmt = conn
            .prepare(&format!("EXPLAIN QUERY PLAN {HOST_WORKER_LOAD}"))
            .unwrap();
        let mut plan = String::new();
        let mut rows = stmt.raw_query();
        while let Some(row) = rows.next().unwrap() {
            plan += &row.get::<_, String>(3).unwrap();
            plan.push('\n');
        }
        assert!(plan.contains("idx_workers_last_seen"), "{plan}");
        assert!(plan.contains("idx_leases_worker_active"), "{plan}");
        assert!(!plan.contains("TEMP B-TREE"), "{plan}");
    }
}
