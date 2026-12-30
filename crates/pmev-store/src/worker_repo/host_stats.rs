use super::{worker_record, HostCapacityWorker, HostStats, HostWorker, WORKER_COLUMNS};
use crate::{
    convert::{int, small, uint},
    dag_repo::DAG_MODULE_CAPABILITY,
    db::Store,
    error::Result,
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
                    active_lease_count: uint(r.get("active_lease_count")?),
                    active_jobs: uint(r.get("active_jobs")?),
                });
            }
            let mut stmt = conn.prepare_cached(&format!(
                "WITH pool AS ({HOST_WORKER_LOAD})
                 SELECT w.worker_id, w.member_id, w.cpu_logical_cores, pool.active_lease_count,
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
                online
            ])?;
            while let Some(r) = rows.next()? {
                stats.capacity_workers.push(HostCapacityWorker {
                    worker_id: r.get("worker_id")?,
                    member_id: r.get("member_id")?,
                    cpu_logical_cores: u16::try_from(small(r.get("cpu_logical_cores")?))
                        .unwrap_or(u16::MAX),
                    active_lease_count: uint(r.get("active_lease_count")?),
                    active_jobs: uint(r.get("active_jobs")?),
                    ready: r.get("ready")?,
                    owned: r.get("owned")?,
                });
            }
            Ok(stats)
        })
    }
}
