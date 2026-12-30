//! Opt-in accounting on the existing writer. One row per worker per half hour,
//! independent of job retention. Only a sealed, immutable roster can leave SQLite.
use crate::{convert::int, db::Durability, Result, Store, StoreError};
use pmev_contract::{edge_v2::HEARTBEAT_INTERVAL_SECS, pm_v1::FailureClass};
use rusqlite::{params, Connection, OptionalExtension};

pub const UPTIME_WINDOW_MS: u64 = 1_800_000;
const SLOT_MS: u64 = HEARTBEAT_INTERVAL_SECS as u64 * 1000;
const SLOTS: u64 = UPTIME_WINDOW_MS / SLOT_MS;
const _: () = assert!(SLOTS == 120);

fn start(ms: u64) -> u64 {
    ms - ms % UPTIME_WINDOW_MS
}

pub(crate) fn initialize(conn: &mut Connection, now: u64) -> Result<()> {
    let tx = conn.transaction()?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS uptime_cursor (
            singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
            start_ms INTEGER NOT NULL,
            next_worker TEXT
         ) STRICT;
         CREATE TABLE IF NOT EXISTS uptime_workers (
            start_ms INTEGER NOT NULL, worker_id TEXT NOT NULL, member_id TEXT NOT NULL,
            slots_lo INTEGER NOT NULL, slots_hi INTEGER NOT NULL,
            sandbox_ok INTEGER NOT NULL, lcas_warm INTEGER NOT NULL,
            env_faults INTEGER NOT NULL, timeouts INTEGER NOT NULL, weight INTEGER NOT NULL,
            PRIMARY KEY(start_ms, worker_id)
         ) STRICT, WITHOUT ROWID;",
    )?;
    tx.execute(
        "INSERT OR IGNORE INTO uptime_cursor VALUES (1, ?1, NULL)",
        [int(start(now))?],
    )?;
    tx.commit()?;
    Ok(())
}

#[derive(Debug)]
pub struct UptimeWorker {
    pub worker_id: String,
    pub member_id: String,
    pub uptime_ratio: f64,
    pub sandbox_ok: bool,
    pub lcas_warm: bool,
    pub env_fault_count: u32,
    pub timeout_reject_count: u32,
    pub verified_jobs_weighted: u32,
}

#[derive(Debug)]
pub struct UptimeWindow {
    pub start_ms: u64,
    pub workers: Vec<UptimeWorker>,
    /// Resume at this index, always sending the *whole* roster as evidence.
    pub next: usize,
}

pub(crate) enum Observation {
    Heartbeat {
        sandbox_ok: bool,
        lcas_warm: Option<bool>,
    },
    Fault(FailureClass),
    Verified(u8),
    Quarantined,
    CustodyFailed,
}

pub(crate) fn record(conn: &Connection, worker: &str, now: i64, event: Observation) -> Result<()> {
    let ms = now as u64;
    let slot = ms % UPTIME_WINDOW_MS / SLOT_MS;
    // Two 60-bit maps. Capacity refreshes and replayed heartbeats cannot add uptime.
    let mut slots = [0_i64; 2];
    // Preserve legacy 0 (cold) and 1 (warm). Only open windows use 2
    // for observations that provide no cache evidence.
    let (mut sandbox, mut warm) = (true, 2);
    let (mut env, mut timeout, mut weight) = (0, 0, 0);
    match event {
        Observation::Heartbeat {
            sandbox_ok,
            lcas_warm,
        } => {
            slots[(slot / 60) as usize] = 1 << (slot % 60);
            sandbox = sandbox_ok;
            warm = match lcas_warm {
                None => 2,
                Some(true) => 1,
                Some(false) => 0,
            };
        }
        Observation::Fault(FailureClass::Environment) => env = 1,
        Observation::Fault(FailureClass::Timeout) => timeout = 1,
        Observation::Fault(_) => return Ok(()),
        Observation::Verified(tier) => weight = tier,
        Observation::Quarantined => sandbox = false,
        Observation::CustodyFailed => warm = 0,
    }
    // The singleton fences both new entrants and updates after sealing, including
    // old timestamps queued behind the snapshot. Synthetic center leases have no worker.
    conn.prepare_cached(
        "INSERT INTO uptime_workers
         SELECT ?1, worker_id, member_id, ?3, ?4, ?5 AND trust_state <> 'quarantined',
                ?6, ?7, ?8, ?9
         FROM workers CROSS JOIN uptime_cursor c
         WHERE worker_id = ?2 AND (?1 > c.start_ms OR (?1 = c.start_ms AND c.next_worker IS NULL))
         ON CONFLICT(start_ms, worker_id) DO UPDATE SET
            slots_lo = slots_lo | excluded.slots_lo, slots_hi = slots_hi | excluded.slots_hi,
            sandbox_ok = sandbox_ok AND excluded.sandbox_ok,
            lcas_warm = CASE
                WHEN excluded.lcas_warm = 2 THEN lcas_warm
                WHEN lcas_warm = 0 THEN 0
                ELSE excluded.lcas_warm END,
            env_faults = env_faults + excluded.env_faults, timeouts = timeouts + excluded.timeouts,
            weight = weight + excluded.weight",
    )?
    .execute(params![
        int(start(ms))?,
        worker,
        slots[0],
        slots[1],
        sandbox,
        warm,
        env,
        timeout,
        weight
    ])?;
    Ok(())
}

impl Store {
    pub fn uptime_enabled(&self) -> bool {
        self.inner.uptime
    }

    /// Called on authenticated heartbeats, independently of last_seen write throttling.
    /// Pass `None` until the cache digest has a synchronized baseline.
    pub fn record_heartbeat(
        &self,
        worker: &str,
        now_ms: u64,
        sandbox_ok: bool,
        lcas_warm: Option<bool>,
    ) -> Result<()> {
        if !self.uptime_enabled() {
            return Ok(());
        }
        let worker = worker.to_owned();
        self.write(Durability::Normal, move |conn, _| {
            record(
                conn,
                &worker,
                int(now_ms)?,
                Observation::Heartbeat {
                    sandbox_ok,
                    lcas_warm,
                },
            )
        })
    }

    /// A missed custody challenge can be detected by another node's heartbeat.
    /// Mark the failure without granting a heartbeat slot to the silent node.
    pub fn record_custody_failure(&self, worker: &str, now_ms: u64) -> Result<()> {
        if !self.uptime_enabled() {
            return Ok(());
        }
        let worker = worker.to_owned();
        self.write(Durability::Normal, move |conn, _| {
            record(conn, &worker, int(now_ms)?, Observation::CustodyFailed)
        })
    }

    /// Seal the oldest closed window before the first POST. Skip only provably
    /// empty intervals. Reopening the store cannot reset a partially paid window.
    pub fn uptime_window(&self, now_ms: u64) -> Result<Option<UptimeWindow>> {
        if !self.uptime_enabled() {
            return Ok(None);
        }
        let boundary = int(start(now_ms))?;
        self.write(Durability::Full, move |conn, _| {
            let (cursor, next): (i64, Option<String>) =
                conn.query_row("SELECT start_ms, next_worker FROM uptime_cursor", [], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })?;
            if boundary <= cursor {
                return Ok(None);
            }
            // On restart the reaper can be several batches behind. Its timeout
            // belongs to expires_at_ms, even when that window looks empty so far.
            if next.is_none()
                && conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM job_leases WHERE released_at_ms IS NULL
                     AND expires_at_ms >= ?1 AND expires_at_ms < ?2
                     AND lease_state IN ('claimed', 'started'))",
                    params![cursor, boundary],
                    |r| r.get::<_, bool>(0),
                )?
            {
                return Ok(None);
            }
            let first: Option<i64> = conn.query_row(
                "SELECT MIN(start_ms) FROM uptime_workers WHERE start_ms >= ?1 AND start_ms < ?2",
                params![cursor, boundary],
                |r| r.get(0),
            )?;
            let Some(window) = first else {
                if next.is_some() {
                    return Err(StoreError::RevisionConflict);
                }
                conn.execute("UPDATE uptime_cursor SET start_ms = ?1", [boundary])?;
                return Ok(None);
            };
            let mut stmt = conn.prepare(
                "SELECT worker_id, member_id, slots_lo, slots_hi, sandbox_ok, lcas_warm,
                        env_faults, timeouts, weight FROM uptime_workers
                 WHERE start_ms = ?1 ORDER BY worker_id LIMIT 2001",
            )?;
            let workers = stmt
                .query_map([window], |row| {
                    let count =
                        row.get::<_, i64>(2)?.count_ones() + row.get::<_, i64>(3)?.count_ones();
                    Ok(UptimeWorker {
                        worker_id: row.get(0)?,
                        member_id: row.get(1)?,
                        uptime_ratio: f64::from(count) / SLOTS as f64,
                        sandbox_ok: count > 0 && row.get(4)?,
                        lcas_warm: count > 0 && row.get::<_, i64>(5)? == 1,
                        env_fault_count: row.get(6)?,
                        timeout_reject_count: row.get(7)?,
                        verified_jobs_weighted: row.get(8)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            if workers.len() > 2000 {
                return Err(StoreError::Invalid("Points roster exceeds 2000 workers"));
            }
            let next = match next {
                Some(id) if cursor == window => workers
                    .iter()
                    .position(|w| w.worker_id == id)
                    .ok_or(StoreError::RevisionConflict)?,
                Some(_) => return Err(StoreError::RevisionConflict),
                None => {
                    // Legacy readers treat any nonzero value as warm. Seal the
                    // boolean roster and its settlement cursor atomically.
                    conn.execute(
                        "UPDATE uptime_workers SET lcas_warm = 0
                         WHERE start_ms = ?1 AND lcas_warm <> 1",
                        [window],
                    )?;
                    conn.execute(
                        "UPDATE uptime_cursor SET start_ms = ?1, next_worker = ?2",
                        params![window, workers[0].worker_id],
                    )?;
                    0
                }
            };
            Ok(Some(UptimeWindow {
                start_ms: window as u64,
                workers,
                next,
            }))
        })
    }

    /// Compare-and-advance, so a delayed response cannot skip a different claim.
    pub fn acknowledge_uptime(&self, start_ms: u64, worker: &str) -> Result<()> {
        let start_ms = int(start_ms)?;
        let worker = worker.to_owned();
        self.write(Durability::Full, move |conn, _| {
            let next: Option<String> = conn
                .query_row(
                    "SELECT worker_id FROM uptime_workers WHERE start_ms = ?1 AND worker_id > ?2
                 ORDER BY worker_id LIMIT 1",
                    params![start_ms, worker],
                    |r| r.get(0),
                )
                .optional()?;
            let advance = if next.is_none() {
                UPTIME_WINDOW_MS as i64
            } else {
                0
            };
            if conn.execute(
                "UPDATE uptime_cursor SET start_ms = start_ms + ?3, next_worker = ?4
                 WHERE start_ms = ?1 AND next_worker = ?2",
                params![start_ms, worker, advance, next],
            )? != 1
            {
                return Err(StoreError::RevisionConflict);
            }
            if next.is_none() {
                conn.execute("DELETE FROM uptime_workers WHERE start_ms = ?1", [start_ms])?;
            }
            Ok(())
        })
    }
}
