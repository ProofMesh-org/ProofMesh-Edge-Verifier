//! Opening, migrations, the writer thread and the reader pool.
mod checkpoint;
mod migrations;
mod queue_age;
mod readers;
mod writer;

#[cfg(test)]
mod tests;

pub(crate) use migrations::migrate;
pub(crate) use writer::{Durability, WriterCtx, UNSTARTED_HOARD_WINDOW_MS};

use crate::{
    error::{Result, StoreError},
    job_repo::{MAX_JOB_LIMIT_MS, MIN_JOB_LIMIT_MS},
    payload::{create_private_dir, PayloadStore},
};
use checkpoint::Checkpointer;
use migrations::check_identity;
use pmev_contract::pm_v1::MAX_ATTEMPTS_LIMIT;
use readers::ReaderPool;
use rusqlite::{config::DbConfig, Connection, OpenFlags, OptionalExtension};
use std::{
    collections::HashMap,
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};
use writer::Writer;

const DB_FILE: &str = "pmev.sqlite3";
const LOCK_FILE: &str = "writer.lock";
const BUSY_TIMEOUT: Duration = Duration::from_millis(5_000);
/// Cooperative writer-side WAL autocheckpoint backstop (~8 MiB at 4 KiB pages) paired
/// with the 15 ms background `PASSIVE` checkpointer (Hybrid Run F). Never set to 0, or
/// continuous readers will pin WAL frame 0 and bloat `-wal` 4x-6x on tmpfs.
const HYBRID_WAL_AUTOCHECKPOINT_PAGES: i64 = 2_000;
/// Private page cache per reader connection (8 MiB); readers also share 256 MiB OS mmap.
const READER_CACHE_SIZE_KIB: i64 = -8_192;
/// Private page cache for the single writer connection (64 MiB).
const WRITER_CACHE_SIZE_KIB: i64 = -65_536;

#[derive(Debug, Clone)]
pub struct StoreOptions {
    /// First observation time on opt-in. An existing settlement cursor always wins.
    pub uptime_from_ms: Option<u64>,
    pub reader_connections: usize,
    /// `enqueue` fails with `CapacityExceeded` beyond this many unfinished jobs.
    pub max_unsettled_jobs: u64,
    /// How long a worker may not reclaim a job it let expire before the start, and a
    /// trusted one a job it faulted on.
    pub retry_backoff_ms: u64,
    /// How long no worker of a member may reclaim a job on which one of them reported a
    /// fault or went silent, unless it was a trusted one.
    pub member_backoff_ms: u64,
    /// How long a formal job is retried, counted from its enqueueing, but at least one
    /// hour from its first start. A job nobody ever started has no limit. One hour to
    /// 30 days.
    pub job_limit_ms: u64,
    /// After how many `postpone` calls in a row a job is isolated.
    pub max_transient_failures: u32,
    /// How often the center tries to check one certificate.
    pub max_central_attempts: u32,
    /// Longest time a lease may be renewed without being started.
    pub max_unstarted_ms: u64,
    /// A started lease ends at most this long after the timeout of its job. Leaves
    /// room for exporting and uploading the certificate.
    pub run_grace_ms: u64,
    /// How many explicit wall-clock `Timeout` reports from trusted center workers conclude
    /// a job immediately instead of repeating full timeout cycles.
    pub max_trusted_timeout_attempts: u32,
    /// How many distinct untrusted members reporting explicit `Timeout` escalate a formal
    /// job to `trusted_only` (preserving D33/D35). Draft jobs always require at least 2
    /// distinct untrusted members so a single untrusted member cannot conclude a draft.
    pub max_untrusted_timeout_attempts: u32,
    /// Window in which a repeat submission with identical `content_sha256` already confirmed
    /// as a trusted wall-clock `Timeout` is demoted to background priority (`0`) and a single
    /// attempt instead of amplifying full retry loops (`0` disables demotion; max 24h).
    pub repeat_timeout_window_ms: u64,
    /// Maximum wait for fresh formal requests after repeated trusted resource faults.
    /// Zero bypasses cross-request backoff. At most 24 hours.
    pub resource_backoff_ms: u64,
    /// Generation of the deployed toolchains and pack roots.
    pub resource_runtime: [u8; 32],
}

impl Default for StoreOptions {
    fn default() -> Self {
        Self {
            uptime_from_ms: None,
            reader_connections: 8,
            max_unsettled_jobs: 200_000,
            retry_backoff_ms: 30_000,
            member_backoff_ms: 600_000,
            job_limit_ms: 86_400_000,
            max_transient_failures: 20,
            max_central_attempts: 5,
            max_unstarted_ms: 600_000,
            run_grace_ms: 600_000,
            max_trusted_timeout_attempts: 1,
            max_untrusted_timeout_attempts: 1,
            repeat_timeout_window_ms: 15 * 60 * 1_000,
            resource_backoff_ms: 15 * 60 * 1_000,
            resource_runtime: [0; 32],
        }
    }
}

/// Handle to the store. Clones share the writer and the readers. The writer stops
/// and releases the directory when the last clone is dropped.
#[derive(Clone)]
pub struct Store {
    pub(crate) inner: Arc<Inner>,
}

#[derive(Clone, Copy)]
pub(crate) struct ResourcePolicy {
    pub window_ms: i64,
    pub runtime: [u8; 32],
    pub aged_through: i64,
}

pub(crate) struct Inner {
    pub uptime: bool,
    pub resources: ResourcePolicy,
    queue_age: queue_age::QueueAge,
    readers: ReaderPool,
    pub payloads: PayloadStore,
    // Dropped before `writer` so the background checkpoint connection closes cleanly
    // before `writer` releases `writer.lock`.
    #[allow(dead_code)]
    checkpointer: Checkpointer,
    writer: Writer,
    damaged: AtomicBool,
}

impl Store {
    /// Open or create the store in `dir`. Fails closed on a foreign, damaged or
    /// newer database and when another process has the directory open.
    pub fn open(dir: &Path, options: StoreOptions) -> Result<Self> {
        if !(MIN_JOB_LIMIT_MS..=MAX_JOB_LIMIT_MS).contains(&options.job_limit_ms) {
            return Err(StoreError::Invalid("job_limit_ms"));
        }
        if !(1..=MAX_ATTEMPTS_LIMIT).contains(&options.max_trusted_timeout_attempts) {
            return Err(StoreError::Invalid("max_trusted_timeout_attempts"));
        }
        if !(1..=MAX_ATTEMPTS_LIMIT).contains(&options.max_untrusted_timeout_attempts) {
            return Err(StoreError::Invalid("max_untrusted_timeout_attempts"));
        }
        if options.resource_backoff_ms > 86_400_000 {
            return Err(StoreError::Invalid("resource_backoff_ms"));
        }
        if options.repeat_timeout_window_ms > 86_400_000 {
            return Err(StoreError::Invalid("repeat_timeout_window_ms"));
        }
        create_private_dir(dir)?;
        let lock = lock_directory(&dir.join(LOCK_FILE))?;
        let db_path = dir.join(DB_FILE);
        let mut conn = Connection::open_with_flags(
            &db_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.busy_timeout(BUSY_TIMEOUT)?;
        check_identity(&conn)?;
        let mode: String =
            conn.pragma_update_and_check(None, "journal_mode", "WAL", |row| row.get(0))?;
        if mode != "wal" {
            return Err(StoreError::Sqlite(format!("WAL is unavailable ({mode})")));
        }
        configure(&conn)?;
        // Writer gets 64 MiB private page cache; readers stay at 8 MiB (configured in
        // `configure`) and share the 256 MiB OS mmap_size to prevent N * 64 MiB RSS bloat.
        conn.pragma_update(None, "cache_size", WRITER_CACHE_SIZE_KIB)?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        // Hybrid WAL (Run F): background event-driven 15 ms `PASSIVE` checkpointer drains
        // dirty WAL frames off the writer thread while `wal_autocheckpoint = 2000` (~8 MiB)
        // acts as a hard cooperative backstop against continuous-reader WAL bloat.
        conn.pragma_update(None, "wal_autocheckpoint", HYBRID_WAL_AUTOCHECKPOINT_PAGES)?;
        conn.pragma_update(None, "journal_size_limit", 16 * 1024 * 1024)?;
        migrate(&mut conn)?;
        if let Some(now) = options.uptime_from_ms {
            crate::uptime::initialize(&mut conn, now)?;
        }

        let watermark: i64 = conn.query_row(
            "SELECT value FROM meta WHERE key = 'lease_seq_reserved'",
            [],
            |row| row.get(0),
        )?;
        let reserved = u64::try_from(watermark)
            .ok()
            .filter(|v| *v >= 1)
            .ok_or_else(|| StoreError::DatabaseCorrupt("invalid lease watermark".into()))?;
        // D64 permits switching binaries on this database. Every writer reserves
        // a fresh lease block on its first write. Only a streak-aware binary
        // advances both keys together. After an intervening legacy writer,
        // revert to the original UTC rules for the now mixed history.
        let tracked: Option<i64> = conn
            .query_row(
                "SELECT value FROM meta WHERE key = 'resource_writer'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        if tracked != Some(watermark) {
            let tx = conn.transaction()?;
            tx.execute(
                "DELETE FROM meta WHERE key GLOB 'resource_streak:*' OR key GLOB 'resource_reset:*'",
                [],
            )?;
            tx.execute(
                "INSERT OR REPLACE INTO meta(key, value) VALUES ('resource_writer', ?1)",
                [watermark],
            )?;
            tx.commit()?;
        }
        let unsettled: i64 = conn.query_row(
            "SELECT (SELECT COUNT(*) FROM jobs
                      WHERE state IN ('queued', 'awaiting_quorum') AND canary_kind IS NULL)
                  + (SELECT COUNT(*) FROM job_leases l JOIN jobs j USING (job_id)
                      WHERE l.released_at_ms IS NULL AND j.canary_kind IS NULL)",
            [],
            |row| row.get(0),
        )?;
        let ctx = WriterCtx {
            uptime: options.uptime_from_ms.is_some(),
            next_lease_seq: reserved,
            lease_seq_reserved: reserved,
            unsettled: unsettled.unsigned_abs(),
            max_unsettled: options.max_unsettled_jobs,
            retry_backoff_ms: options.retry_backoff_ms,
            member_backoff_ms: options.member_backoff_ms,
            max_central_attempts: options.max_central_attempts,
            job_limit_ms: options.job_limit_ms,
            max_transient_failures: options.max_transient_failures,
            max_unstarted_ms: options.max_unstarted_ms,
            run_grace_ms: options.run_grace_ms,
            max_trusted_timeout_attempts: options.max_trusted_timeout_attempts,
            max_untrusted_timeout_attempts: options.max_untrusted_timeout_attempts,
            repeat_timeout_window_ms: options.repeat_timeout_window_ms,
            unstarted_expiries: HashMap::new(),
        };

        let existing = conn.query_row("SELECT coalesce(max(job_id), 0) FROM jobs", [], |r| {
            r.get(0)
        })?;
        let payloads = PayloadStore::open(dir)?;
        let readers = ReaderPool::open(&db_path, options.reader_connections.clamp(1, 64))?;
        let checkpointer = Checkpointer::spawn(&db_path)?;
        let writer = Writer::spawn(conn, lock, ctx, checkpointer.signal())?;
        Ok(Self {
            inner: Arc::new(Inner {
                uptime: options.uptime_from_ms.is_some(),
                resources: ResourcePolicy {
                    window_ms: options.resource_backoff_ms as i64,
                    runtime: options.resource_runtime,
                    aged_through: 0,
                },
                queue_age: queue_age::QueueAge::new(existing),
                readers,
                payloads,
                checkpointer,
                writer,
                damaged: AtomicBool::new(false),
            }),
        })
    }

    /// Run SQLite's full consistency check. Slow on a large database, so it bypasses the
    /// runtime 2 s snapshot timeout.
    pub fn integrity_check(&self) -> Result<()> {
        self.unless_damaged(|| {
            self.inner.readers.with_unbounded(|conn| {
                let report: String =
                    conn.query_row("PRAGMA integrity_check(1)", [], |row| row.get(0))?;
                if report != "ok" {
                    return Err(StoreError::DatabaseCorrupt(report));
                }
                let orphan = conn
                    .query_row("PRAGMA foreign_key_check", [], |row| {
                        row.get::<_, String>(0)
                    })
                    .optional()?;
                match orphan {
                    Some(table) => Err(StoreError::DatabaseCorrupt(format!(
                        "orphan row in {table}"
                    ))),
                    None => Ok(()),
                }
            })
        })
    }

    /// Run `f` against one consistent snapshot.
    pub(crate) fn read<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        self.unless_damaged(|| self.inner.readers.with(f))
    }

    /// Run a single-statement read without wrapping it in explicit `BEGIN`/`ROLLBACK`.
    pub(crate) fn read_single<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        self.unless_damaged(|| self.inner.readers.with_single(f))
    }

    /// Run `f` on the writer thread in its own savepoint and wait for the commit.
    pub(crate) fn write<T, F>(&self, durability: Durability, f: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&Connection, &mut WriterCtx) -> Result<T> + Send + 'static,
    {
        self.write_with_lease_budget(durability, 1, f)
    }

    /// Reserve numbers for every lease this operation might create before the
    /// writer begins the transaction. Most operations need at most one, but the
    /// reaper may need a separate signing lease for each overdue job.
    pub(crate) fn write_with_lease_budget<T, F>(
        &self,
        durability: Durability,
        lease_budget: u32,
        f: F,
    ) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&Connection, &mut WriterCtx) -> Result<T> + Send + 'static,
    {
        self.unless_damaged(|| self.inner.writer.submit(durability, lease_budget, f))
    }

    /// Whether SQLite found the database damaged since it was opened. All calls fail with
    /// `DatabaseCorrupt` then, so no part of the server goes on with half of the truth.
    pub fn is_damaged(&self) -> bool {
        self.inner.damaged.load(Ordering::Acquire)
    }

    fn unless_damaged<T>(&self, call: impl FnOnce() -> Result<T>) -> Result<T> {
        if self.is_damaged() {
            return Err(StoreError::DatabaseCorrupt("found damaged earlier".into()));
        }
        let result = call();
        if matches!(result, Err(StoreError::DatabaseCorrupt(_))) {
            self.inner.damaged.store(true, Ordering::Release);
        }
        result
    }
}

/// Hold an exclusive SQLite lock on a side file. The operating system drops it with
/// the process, so a crash leaves nothing to clean up.
fn lock_directory(path: &Path) -> Result<Connection> {
    let conn = Connection::open(path)?;
    conn.busy_timeout(Duration::ZERO)?;
    match conn.execute_batch("PRAGMA journal_mode = MEMORY; BEGIN EXCLUSIVE") {
        Ok(()) => Ok(conn),
        Err(err) => match StoreError::from(err) {
            StoreError::Busy => Err(StoreError::AlreadyOpen),
            other => Err(other),
        },
    }
}

pub(crate) fn configure(conn: &Connection) -> Result<()> {
    conn.busy_timeout(BUSY_TIMEOUT)?;
    conn.pragma_update(None, "mmap_size", 268_435_456_i64)?;
    // SQLite defaults to ~2 MiB (-2000 KiB); 8 MiB per reader avoids N * 64 MiB private
    // RSS duplication across `ReaderPool` while writer upgrades to 64 MiB in `Store::open`.
    conn.pragma_update(None, "cache_size", READER_CACHE_SIZE_KIB)?;
    conn.pragma_update(None, "foreign_keys", true)?;
    conn.pragma_update(None, "temp_store", "MEMORY")?;
    // Otherwise every new binding of a dispatch query compiles it again, because the
    // planner peeks at the values when it considers a partial index.
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_QPSG, true)?;
    conn.set_prepared_statement_cache_capacity(128);
    Ok(())
}
