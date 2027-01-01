use super::{worker_record, HostCapacityWorker, HostStats, HostWorker, WORKER_COLUMNS};
use crate::{
    convert::{int, parse_enum, small, uint},
    dag_repo::DAG_MODULE_CAPABILITY,
    db::Store,
    error::{Result, StoreError},
    job_repo::LaneStats,
};
use rusqlite::params;

// Group in idx_workers_last_seen order, including rowid to separate ties.
// Both queries can stream the same indexed joins without materializing a
// pool-wide table. Only jobs visible to the Host count towards load/ownership.
pub(super) const HOST_WORKER_LOAD: &str = "
    SELECT w.rowid AS worker_rowid, w.last_seen_at_ms AS seen_at,
           COALESCE(MIN(j.lane_id), ?4) = ?1 AS owned,
           w.last_seen_at_ms >= ?6 AND w.trust_state IN ('active', 'high_trust') AS ready,
           w.trust_state = 'quarantined' AS quarantined,
           COUNT(l.job_id) AS active_lease_count,
           COUNT(j.job_id) AS active_jobs, COUNT(*) FILTER (WHERE j.lane_id = ?1) AS active_here
    FROM workers w
    LEFT JOIN job_leases l ON l.worker_id = w.worker_id AND l.released_at_ms IS NULL
         AND l.lease_state <> 'submitted' AND l.expires_at_ms > ?2
    LEFT JOIN jobs j ON j.job_id = l.job_id AND j.canary_kind IS NULL AND j.capability <> ?3
    WHERE w.last_seen_at_ms >= ?5
    GROUP BY w.last_seen_at_ms, w.rowid";

impl Store {
    /// Queue and shared worker load from one read snapshot. The first active
    /// lane by id owns the worker row, falling back to `idle_lane` when idle.
    /// The limit applies only to owned details, never to the totals. Slot
    /// totals here are lease-backed busy slots. Idle capacity belongs to the
    /// negotiated worker report in the server and must not be guessed as one
    /// slot per row.
    pub fn host_stats(
        &self,
        lane_id: &str,
        idle_lane: &str,
        now_ms: u64,
        seen_since_ms: u64,
        online_since_ms: u64,
        limit: u32,
    ) -> Result<HostStats> {
        let now = int(now_ms)?;
        let since = int(seen_since_ms)?;
        let online = int(online_since_ms)?;
        self.read(|conn| {
            let queues = LaneStats::load(conn, lane_id, now, false)?;
            // Busy slots follow their job even if another lane owns the worker
            // row. The server adds negotiated idle headroom after de-duplicating
            // workers by worker_id.
            let mut totals = conn.prepare_cached(&format!(
                "WITH pool AS ({HOST_WORKER_LOAD})
                 SELECT COUNT(*) FILTER (WHERE owned),
                        COUNT(*) FILTER (WHERE owned AND ready),
                        COUNT(*) FILTER (WHERE owned AND quarantined),
                        COALESCE(SUM(active_lease_count) FILTER (WHERE ready), 0)
                 FROM pool"
            ))?;
            let mut stats = totals.query_row(
                params![
                    lane_id,
                    now,
                    DAG_MODULE_CAPABILITY,
                    idle_lane,
                    since,
                    online
                ],
                |r| {
                    let busy_slots = uint(r.get(3)?);
                    Ok(HostStats {
                        formal: queues.formal,
                        draft: queues.draft,
                        total_workers: uint(r.get(0)?),
                        online_workers: uint(r.get(1)?),
                        quarantined_workers: uint(r.get(2)?),
                        busy_slots,
                        total_slots: busy_slots,
                        workers: Vec::new(),
                        capacity_workers: Vec::new(),
                        eligible_formal: Default::default(),
                        reservations: Default::default(),
                    })
                },
            )?;
            let mut stmt = conn.prepare_cached(&format!(
                "WITH recent AS (
                     {HOST_WORKER_LOAD}
                     HAVING owned ORDER BY seen_at DESC, worker_rowid DESC LIMIT ?7
                 )
                 SELECT {WORKER_COLUMNS}, active_lease_count, active_jobs
                 FROM recent JOIN workers ON workers.rowid = recent.worker_rowid
                 ORDER BY seen_at DESC, worker_rowid DESC"
            ))?;
            let mut rows = stmt.query(params![
                lane_id,
                now,
                DAG_MODULE_CAPABILITY,
                idle_lane,
                since,
                online,
                limit
            ])?;
            while let Some(r) = rows.next()? {
                stats.workers.push(HostWorker {
                    record: worker_record(r)?,
                    draft_blocked: false,
                    active_lease_count: uint(r.get("active_lease_count")?),
                    active_jobs: uint(r.get("active_jobs")?),
                });
            }
            stats.capacity_workers = capacity_workers(
                conn,
                lane_id,
                idle_lane,
                now,
                since,
                online,
                &mut stats.workers,
            )?;
            stats.reservations = crate::admission::reservations(conn, now)?;
            stats.eligible_formal =
                crate::formal_repo::eligible_offers(conn, &stats.capacity_workers, now, online)?;
            Ok(stats)
        })
    }
}

pub(crate) fn capacity_workers(
    conn: &rusqlite::Connection,
    lane_id: &str,
    idle_lane: &str,
    now: i64,
    since: i64,
    online: i64,
    details: &mut [HostWorker],
) -> Result<Vec<HostCapacityWorker>> {
    let mut workers = Vec::new();
    // Read evidence and penalties with the same snapshot as worker
    // trust and leases. Do not issue a separate query for each row.
    // Include offline siblings in the bounded detail view, newest first.
    let progress_since = details
        .last()
        .map_or(online, |w| online.min(w.record.last_seen_at_ms as i64));
    let mut progress = crate::DraftProgress::load_recent(conn, progress_since)?;
    for worker in details {
        worker.draft_blocked = progress
            .get(&worker.record.profile.worker_id)
            .is_some_and(|p| p.blocked);
    }
    let mut stmt = conn.prepare_cached(&format!(
        "WITH pool AS ({HOST_WORKER_LOAD})
                 SELECT w.worker_id, w.member_id, w.cpu_logical_cores, pool.active_lease_count,
                        w.trust_state, w.custody_failed, w.spot_audit_failed,
                        w.memory_tier, w.total_ram_mb, w.sandbox_cap_ram_mb,
                        EXISTS (
                            SELECT 1 FROM job_leases l INDEXED BY idx_leases_worker_active
                            JOIN jobs j USING (job_id)
                            WHERE l.worker_id = w.worker_id AND l.released_at_ms IS NULL
                              AND l.lease_state IN ('claimed','started','submitted')
                              AND j.canary_kind = 'draft_probe'
                        ) AS pending_draft_probe,
                        (EXISTS (
                            SELECT 1 FROM job_leases l
                            WHERE l.member_id = w.member_id COLLATE NOCASE
                              AND l.released_at_ms IS NULL AND l.lease_state = 'submitted'
                              AND l.kproof_sha256 IS NOT NULL
                         ) OR EXISTS (
                            SELECT 1 FROM job_leases l
                            WHERE l.member_id = w.member_id COLLATE NOCASE
                              AND l.evidence_rejected_at_ms >= ?7
                         ) OR EXISTS (
                            SELECT 1 FROM job_leases l
                            WHERE l.member_id = w.member_id COLLATE NOCASE
                              AND l.hoarded AND l.released_at_ms >= ?7
                         ) OR EXISTS (
                            SELECT 1 FROM job_leases l
                            WHERE l.member_id = w.member_id COLLATE NOCASE
                              AND l.fault = 1 AND l.started_at_ms >= ?7
                              AND l.reported_failure_class IS NOT 'resource_limit'
                              AND l.ip_prefix_16 <> 'center'
                         )) AS check_formal_limits,
                        pool.active_jobs, pool.ready, pool.owned
                 FROM pool JOIN workers w ON w.rowid = pool.worker_rowid
                 WHERE pool.seen_at >= ?6
                 ORDER BY pool.seen_at DESC, pool.worker_rowid DESC"
    ))?;
    let mut rows = stmt.query(params![
        lane_id,
        now,
        DAG_MODULE_CAPABILITY,
        idle_lane,
        since,
        online,
        // A superset of both one-hour claim limit windows.
        now.saturating_sub(86_400_000).max(0)
    ])?;
    while let Some(r) = rows.next()? {
        let worker_id: String = r.get("worker_id")?;
        workers.push(HostCapacityWorker {
            draft_progress: progress.remove(&worker_id).unwrap_or_default(),
            pending_draft_probe: r.get("pending_draft_probe")?,
            check_formal_limits: r.get("check_formal_limits")?,
            worker_id,
            member_id: r.get("member_id")?,
            trust_state: parse_enum(r.get("trust_state")?)?,
            custody_failed: small(r.get("custody_failed")?),
            spot_audit_failed: small(r.get("spot_audit_failed")?),
            memory_tier: super::MemoryTier::try_from(r.get::<_, u8>("memory_tier")?)
                .map_err(|_| StoreError::BadRecord("invalid memory tier".into()))?,
            total_ram_mb: small(r.get("total_ram_mb")?),
            sandbox_cap_ram_mb: small(r.get("sandbox_cap_ram_mb")?),
            cpu_logical_cores: u16::try_from(small(r.get("cpu_logical_cores")?))
                .unwrap_or(u16::MAX),
            active_lease_count: uint(r.get("active_lease_count")?),
            active_jobs: uint(r.get("active_jobs")?),
            ready: r.get("ready")?,
            owned: r.get("owned")?,
        });
    }
    Ok(workers)
}

#[cfg(test)]
mod member_block {
    use crate::{canary_repo::ensure_draft_storage, db::Durability, Store};

    #[test]
    fn old_block_covers_offline_details_and_online_capacity_without_local_rows() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), Default::default()).unwrap();
        store
            .write(Durability::Full, |conn, _| {
                ensure_draft_storage(conn)?;
                conn.execute_batch(
                    "INSERT INTO workers(worker_id, member_id, memory_tier, total_ram_mb,
                         sandbox_cap_ram_mb, zram_cap_mb, cpu_logical_cores, nat_type,
                         uplink_kbps, isp_region_tag, last_seen_at_ms) VALUES
                     ('old', 'Member', 1, 16384, 4096, 0, 4, 'cone', 1024, 'local', 1),
                     ('offline', 'MEMBER', 1, 16384, 4096, 0, 4, 'cone', 1024, 'local', 20),
                     ('other', 'other', 1, 16384, 4096, 0, 4, 'cone', 1024, 'local', 31),
                     ('online', 'member', 1, 16384, 4096, 0, 4, 'cone', 1024, 'local', 32);
                     INSERT INTO draft_restrictions VALUES ('old', 1, NULL, 1, 0, 0, 0, 0, 0, 0, 0);",
                )?;
                Ok(())
            })
            .unwrap();
        let snapshot = |limit| store.host_stats("L1", "L1", 40, 20, 30, limit).unwrap();
        let mut stats = snapshot(3);
        assert_eq!(stats.workers.len(), 3);
        assert!(stats.workers[0].draft_blocked);
        assert!(!stats.workers[1].draft_blocked);
        assert_eq!(stats.workers[2].record.profile.worker_id, "offline");
        assert!(stats.workers[2].draft_blocked);
        assert_eq!(stats.capacity_workers.len(), 2);
        assert!(stats.capacity_workers[0].draft_progress.blocked);
        assert!(!stats.capacity_workers[1].draft_progress.blocked);
        stats.workers.clear();
        assert_eq!(snapshot(0), stats);
    }
}
