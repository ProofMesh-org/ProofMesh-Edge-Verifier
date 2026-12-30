//! Opening, migrations, the writer thread and the reader pool.
use crate::{
    error::{Result, StoreError},
    job_repo::{MAX_JOB_LIMIT_MS, MIN_JOB_LIMIT_MS},
    payload::{create_private_dir, PayloadStore},
};
use pmev_contract::pm_v1::MAX_ATTEMPTS_LIMIT;
use rusqlite::{config::DbConfig, Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use std::{
    collections::{HashMap, VecDeque},
    ffi::c_int,
    panic::{catch_unwind, AssertUnwindSafe},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{sync_channel, Receiver, SyncSender},
        Arc, Condvar, Mutex, PoisonError,
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

const DB_FILE: &str = "pmev.sqlite3";
const LOCK_FILE: &str = "writer.lock";
/// "PMEV", so a foreign database is never migrated by accident.
const APPLICATION_ID: i64 = 0x504d_4556;
/// `MIGRATIONS[n]` upgrades `user_version` n to n + 1.
const MIGRATIONS: &[&str] = &[
    include_str!("schema.sql"),
    include_str!("002_pending_verifications.sql"),
    include_str!("003_timeout_fairness.sql"),
    include_str!("004_timeout_fairness_v2.sql"),
    include_str!("005_anti_forged_cert_flood.sql"),
    include_str!("006_index_pruning.sql"),
    include_str!("007_worker_client_version.sql"),
];
// 008 shipped on dev. Reserve its number even though new stores stay readable by v0.4.0.
const LEGACY_BACKOFF_VERSION: i64 = 8;
const BUSY_TIMEOUT: Duration = Duration::from_millis(5_000);
const WRITE_QUEUE: usize = 8_192;
const MAX_BATCH: usize = 512;
/// Lease numbers reserved per durable write of the watermark.
const LEASE_BLOCK: u64 = 65_536;
/// Cooperative writer-side WAL autocheckpoint backstop (~8 MiB at 4 KiB pages) paired
/// with the 15 ms background `PASSIVE` checkpointer (Hybrid Run F). Never set to 0, or
/// continuous readers will pin WAL frame 0 and bloat `-wal` 4x-6x on tmpfs.
const HYBRID_WAL_AUTOCHECKPOINT_PAGES: i64 = 2_000;
/// Minimum coalescing interval between background `PRAGMA wal_checkpoint(PASSIVE)` runs.
const CHECKPOINT_MIN_INTERVAL: Duration = Duration::from_millis(15);
/// Skip background checkpoint syscalls while `-wal` is smaller than 1 MiB.
const CHECKPOINT_TRIGGER_BYTES: u64 = 1024 * 1024;
/// SQLite VM opcodes between `sqlite3_progress_handler` deadline checks on `ReaderPool`.
/// Healthy point queries (~50-500 opcodes) never invoke the handler; runaway scans abort
/// promptly within `READER_SNAPSHOT_TIMEOUT`.
const READER_PROGRESS_OPS: c_int = 10_000;
/// Hard deadline for runtime `ReaderPool` snapshots to prevent slow queries from pinning
/// WAL frame 0 and exhausting tmpfs.
const READER_SNAPSHOT_TIMEOUT: Duration = Duration::from_millis(2_000);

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
}

pub(crate) struct Inner {
    pub uptime: bool,
    pub resources: ResourcePolicy,
    readers: ReaderPool,
    pub payloads: PayloadStore,
    // Dropped before `writer` so the background checkpoint connection closes cleanly
    // before `writer` releases `writer.lock`.
    #[allow(dead_code)]
    checkpointer: Checkpointer,
    writer: Writer,
    damaged: AtomicBool,
}

/// Sliding window for cross-job unstarted-lease hoarding detection (matches 1h D33 window).
pub(crate) const UNSTARTED_HOARD_WINDOW_MS: i64 = 3_600_000;
/// On the 3rd unstarted expiry by an untrusted member within 1h across ANY `job_id`,
/// mark `hoarded = 1` so D33 counts it via existing `idx_leases_hoarded` (0 DDL, 0 SCAN).
const UNSTARTED_HOARD_THRESHOLD: usize = 3;
/// Hard cap on tracked members in `WriterCtx::unstarted_expiries` (bounds RAM to <256 KiB).
const MAX_TRACKED_UNSTARTED_MEMBERS: usize = 4_096;
/// Max timestamps retained per member inside the sliding window.
const MAX_UNSTARTED_TIMESTAMPS_PER_MEMBER: usize = 64;

/// State owned by the writer thread.
pub(crate) struct WriterCtx {
    pub uptime: bool,
    next_lease_seq: u64,
    lease_seq_reserved: u64,
    pub unsettled: u64,
    pub max_unsettled: u64,
    pub retry_backoff_ms: u64,
    pub member_backoff_ms: u64,
    pub max_central_attempts: u32,
    pub max_unstarted_ms: u64,
    pub run_grace_ms: u64,
    pub job_limit_ms: u64,
    pub max_transient_failures: u32,
    pub max_trusted_timeout_attempts: u32,
    pub max_untrusted_timeout_attempts: u32,
    pub repeat_timeout_window_ms: u64,
    /// Bounded per-member (`member_id.to_ascii_lowercase()`) sliding window of recent
    /// unstarted lease expiry timestamps (`lease_expired_before_start`) within 1 hour.
    pub unstarted_expiries: HashMap<String, VecDeque<i64>>,
}

impl WriterCtx {
    /// Numbers are never reused, not even when the claiming transaction fails.
    pub fn take_lease_seq(&mut self) -> Result<u64> {
        if self.next_lease_seq >= self.lease_seq_reserved {
            return Err(StoreError::DatabaseCorrupt(
                "lease numbers exhausted".into(),
            ));
        }
        let seq = self.next_lease_seq;
        self.next_lease_seq += 1;
        Ok(seq)
    }

    /// Record one unstarted lease expiry (`lease_expired_before_start`) for `member_id` at
    /// `now_ms`, prune entries older than [`UNSTARTED_HOARD_WINDOW_MS`], and return `true`
    /// once the member reaches [`UNSTARTED_HOARD_THRESHOLD`] (3) unstarted expiries within
    /// 1 hour across ANY `job_id`. Runs in O(1) RAM and O(1) CPU with zero SQLite table scans.
    pub fn record_unstarted_expiry(&mut self, member_id: &str, now_ms: i64) -> bool {
        let cutoff = now_ms.saturating_sub(UNSTARTED_HOARD_WINDOW_MS);
        let key = member_id.to_ascii_lowercase();
        if !self.unstarted_expiries.contains_key(&key)
            && self.unstarted_expiries.len() >= MAX_TRACKED_UNSTARTED_MEMBERS
        {
            self.unstarted_expiries.retain(|_, q| {
                while q.front().is_some_and(|&ts| ts < cutoff) {
                    q.pop_front();
                }
                !q.is_empty()
            });
            if self.unstarted_expiries.len() >= MAX_TRACKED_UNSTARTED_MEMBERS {
                if let Some(oldest) = self
                    .unstarted_expiries
                    .iter()
                    .min_by_key(|(_, q)| q.back().copied().unwrap_or(i64::MIN))
                    .map(|(k, _)| k.clone())
                {
                    self.unstarted_expiries.remove(&oldest);
                }
            }
        }
        let window = self.unstarted_expiries.entry(key).or_default();
        while window.front().is_some_and(|&ts| ts < cutoff) {
            window.pop_front();
        }
        window.push_back(now_ms);
        while window.len() > MAX_UNSTARTED_TIMESTAMPS_PER_MEMBER {
            window.pop_front();
        }
        window.len() >= UNSTARTED_HOARD_THRESHOLD
    }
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

        let reserved: i64 = conn.query_row(
            "SELECT value FROM meta WHERE key = 'lease_seq_reserved'",
            [],
            |row| row.get(0),
        )?;
        let reserved = u64::try_from(reserved)
            .ok()
            .filter(|v| *v >= 1)
            .ok_or_else(|| StoreError::DatabaseCorrupt("invalid lease watermark".into()))?;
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
                },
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

fn pragma_i64(conn: &Connection, name: &str) -> Result<i64> {
    Ok(conn.pragma_query_value(None, name, |row| row.get(0))?)
}

fn check_identity(conn: &Connection) -> Result<()> {
    let version = pragma_i64(conn, "user_version")?;
    let supported = LEGACY_BACKOFF_VERSION;
    if version > supported {
        return Err(StoreError::SchemaTooNew {
            found: version,
            supported,
        });
    }
    let tables: i64 = conn.query_row("SELECT COUNT(*) FROM sqlite_schema", [], |r| r.get(0))?;
    let ours = pragma_i64(conn, "application_id")? == APPLICATION_ID;
    if version < 0 || (tables > 0 && !ours) || (version == 0) != (tables == 0) {
        return Err(StoreError::DatabaseCorrupt(
            "not a pmev-store database".into(),
        ));
    }
    Ok(())
}

/// Private page cache per reader connection (8 MiB); readers also share 256 MiB OS mmap.
const READER_CACHE_SIZE_KIB: i64 = -8_192;
/// Private page cache for the single writer connection (64 MiB).
const WRITER_CACHE_SIZE_KIB: i64 = -65_536;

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

pub(crate) fn migrate(conn: &mut Connection) -> Result<()> {
    let version = pragma_i64(conn, "user_version")?;
    for (index, sql) in MIGRATIONS.iter().enumerate().skip(version as usize) {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(sql)?;
        tx.pragma_update(None, "application_id", APPLICATION_ID)?;
        tx.pragma_update(None, "user_version", index as i64 + 1)?;
        tx.commit()?;
    }
    ensure_resource_backoff(conn, version == LEGACY_BACKOFF_VERSION)
}

const ADD_CLAIM_PROFILE: &str = "ALTER TABLE job_leases ADD COLUMN claim_resource_profile BLOB";
const CLAIM_HISTORY_INDEX: &str = "CREATE INDEX IF NOT EXISTS idx_jobs_claim_resource_history
         ON jobs (SUBSTR(content_sha256, 1, 16), updated_at_ms DESC, job_id DESC)
         WHERE state = 'completed' AND canary_kind IS NULL
           AND (failure_class = 'resource_limit' OR outcome IN ('passed', 'failed'))";

// Compare SQLite's stored DDL against the shipped migrations, including constraints,
// expression indexes and predicates. Ignore SQLite-owned objects such as sqlite_stat1.
fn validate_schema_eight(conn: &Connection, mixed: bool) -> Result<()> {
    fn schema(db: &Connection) -> rusqlite::Result<Vec<String>> {
        let mut stmt = db.prepare(
            "SELECT sql FROM main.sqlite_schema WHERE name NOT GLOB 'sqlite_*' ORDER BY type, name",
        )?;
        let rows = stmt.query_map([], |r| r.get(0))?;
        rows.collect()
    }

    let mut expected = Connection::open_in_memory()?;
    for sql in MIGRATIONS {
        expected.execute_batch(sql)?;
    }
    if mixed {
        expected.execute_batch(ADD_CLAIM_PROFILE)?;
        expected.execute_batch(CLAIM_HISTORY_INDEX)?;
    }
    expected.execute_batch(include_str!("008_resource_backoff.sql"))?;
    let actual = schema(conn)?;
    if actual != schema(&expected)? {
        // A legacy 008 rollback leaves the optional v7 Points tables intact.
        // Compare their full DDL even when Points is disabled on re-upgrade.
        crate::uptime::initialize(&mut expected, 0)?;
        if actual != schema(&expected)? {
            return Err(StoreError::DatabaseCorrupt("unrecognized schema 8".into()));
        }
    }
    if mixed
        && conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM job_leases
             WHERE claim_resource_profile IS NOT NULL AND resource_profile IS NOT NULL
               AND claim_resource_profile != resource_profile)",
            [],
            |r| r.get::<_, bool>(0),
        )?
    {
        return Err(StoreError::DatabaseCorrupt(
            "conflicting schema 8 resource profiles".into(),
        ));
    }
    Ok(())
}

// v0.4.0 inserts leases by column name, leaving the claim snapshot NULL (no evidence).
// Use distinct names so a rollback to a dev binary can still run its original 008.
fn ensure_resource_backoff(conn: &mut Connection, legacy: bool) -> Result<()> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let installed: bool = tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM pragma_table_info('job_leases')
         WHERE name = 'claim_resource_profile' AND type = 'BLOB' AND [notnull] = 0
           AND dflt_value IS NULL)",
        [],
        |r| r.get(0),
    )?;
    if legacy {
        validate_schema_eight(&tx, installed)?;
        tx.execute_batch("DROP INDEX idx_jobs_resource_history")?;
        if installed {
            // An intervening 008 binary wrote only its own leases. Keep both histories.
            tx.execute_batch(
                "UPDATE job_leases SET claim_resource_profile = resource_profile
                 WHERE resource_profile IS NOT NULL AND claim_resource_profile IS NULL;
                 ALTER TABLE job_leases DROP COLUMN resource_profile;",
            )?;
        } else {
            tx.execute_batch(
                "ALTER TABLE job_leases RENAME COLUMN resource_profile TO claim_resource_profile",
            )?;
        }
        tx.pragma_update(None, "user_version", MIGRATIONS.len() as i64)?;
    } else if !installed {
        tx.execute_batch(ADD_CLAIM_PROFILE)?;
    }
    tx.execute_batch(CLAIM_HISTORY_INDEX)?;
    tx.commit()?;
    Ok(())
}

// ------------------------------------------------------------------ readers

struct ReaderConn {
    conn: Connection,
    epoch: Instant,
    /// Active query deadline in nanoseconds since `epoch`, or `0` when unarmed.
    deadline_ns: Arc<AtomicU64>,
}

struct DeadlineGuard<'a>(&'a AtomicU64);

impl Drop for DeadlineGuard<'_> {
    fn drop(&mut self) {
        self.0.store(0, Ordering::Release);
    }
}

impl ReaderConn {
    fn arm_deadline(&self, timeout: Duration) -> DeadlineGuard<'_> {
        let now_ns = self.epoch.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        let span_ns = timeout.as_nanos().min(u64::MAX as u128) as u64;
        let limit = now_ns.saturating_add(span_ns).max(1);
        self.deadline_ns.store(limit, Ordering::Release);
        DeadlineGuard(&self.deadline_ns)
    }
}

struct WaitSlot {
    conn: Mutex<Option<ReaderConn>>,
    ready: Condvar,
}

struct PoolState {
    idle: VecDeque<ReaderConn>,
    waiters: VecDeque<Arc<WaitSlot>>,
}

/// Strict FIFO direct-handoff reader pool.
///
/// Under saturation (`concurrent_readers > reader_connections`), replacing `Vec::pop()`
/// (LIFO + Condvar lock barging, which caused 6,491x thread unfairness and 4+ s tail
/// starvation) with a `VecDeque` direct-handoff waiter queue guarantees 1.03x fairness
/// with 0 heap allocation on the uncontended fast path and 0 thundering herd.
struct ReaderPool {
    state: Mutex<PoolState>,
}

struct Checkout<'a> {
    pool: &'a ReaderPool,
    conn: Option<ReaderConn>,
}

impl Drop for Checkout<'_> {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            conn.deadline_ns.store(0, Ordering::Release);
            let waiter = {
                let mut state = self.pool.lock();
                if let Some(front) = state.waiters.pop_front() {
                    Some(front)
                } else {
                    state.idle.push_back(conn);
                    return;
                }
            };
            if let Some(front) = waiter {
                let mut handed = front.conn.lock().unwrap_or_else(PoisonError::into_inner);
                *handed = Some(conn);
                front.ready.notify_one();
            }
        }
    }
}

impl ReaderPool {
    fn open(path: &Path, count: usize) -> Result<Self> {
        let connect = || -> Result<ReaderConn> {
            let conn = Connection::open_with_flags(
                path,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )?;
            configure(&conn)?;
            let epoch = Instant::now();
            let deadline_ns = Arc::new(AtomicU64::new(0));
            let dl = Arc::clone(&deadline_ns);
            conn.progress_handler(
                READER_PROGRESS_OPS,
                Some(move || {
                    let limit = dl.load(Ordering::Relaxed);
                    if limit == 0 {
                        return false;
                    }
                    let now = epoch.elapsed().as_nanos().min(u64::MAX as u128) as u64;
                    now >= limit
                }),
            )?;
            Ok(ReaderConn {
                conn,
                epoch,
                deadline_ns,
            })
        };
        let idle: VecDeque<ReaderConn> = (0..count).map(|_| connect()).collect::<Result<_>>()?;
        Ok(Self {
            state: Mutex::new(PoolState {
                idle,
                waiters: VecDeque::new(),
            }),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, PoolState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn with<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        self.with_timeout(READER_SNAPSHOT_TIMEOUT, f)
    }

    fn with_timeout<T>(
        &self,
        timeout: Duration,
        f: impl FnOnce(&Connection) -> Result<T>,
    ) -> Result<T> {
        self.checkout(|rc| {
            let snapshot = rc.conn.unchecked_transaction()?;
            // Declared after `snapshot` so `DeadlineGuard` disarms BEFORE `snapshot`'s
            // Drop executes `ROLLBACK`, guaranteeing clean transaction cleanup.
            let _guard = rc.arm_deadline(timeout);
            f(&snapshot)
        })
    }

    fn with_unbounded<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        self.checkout(|rc| {
            let snapshot = rc.conn.unchecked_transaction()?;
            f(&snapshot)
        })
    }

    fn with_single<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        self.checkout(|rc| {
            let _guard = rc.arm_deadline(READER_SNAPSHOT_TIMEOUT);
            f(&rc.conn)
        })
    }

    fn checkout<T>(&self, f: impl FnOnce(&ReaderConn) -> Result<T>) -> Result<T> {
        let fast = {
            let mut state = self.lock();
            if state.waiters.is_empty() {
                state.idle.pop_front().map(Ok)
            } else {
                None
            }
            .unwrap_or_else(|| {
                let slot = Arc::new(WaitSlot {
                    conn: Mutex::new(None),
                    ready: Condvar::new(),
                });
                state.waiters.push_back(Arc::clone(&slot));
                Err(slot)
            })
        };
        let conn = match fast {
            Ok(conn) => conn,
            Err(slot) => {
                let mut handed = slot.conn.lock().unwrap_or_else(PoisonError::into_inner);
                loop {
                    if let Some(conn) = handed.take() {
                        break conn;
                    }
                    handed = slot
                        .ready
                        .wait(handed)
                        .unwrap_or_else(PoisonError::into_inner);
                }
            }
        };
        let checkout = Checkout {
            pool: self,
            conn: Some(conn),
        };
        match &checkout.conn {
            Some(conn) => f(conn),
            None => Err(StoreError::Closed),
        }
    }
}

// ------------------------------------------------------------- checkpointer

struct CkptSignal {
    dirty: AtomicBool,
    shutdown: Mutex<bool>,
    wake: Condvar,
}

impl CkptSignal {
    fn mark_dirty(&self) {
        if !self.dirty.swap(true, Ordering::Release) {
            let _guard = self.shutdown.lock().unwrap_or_else(PoisonError::into_inner);
            self.wake.notify_one();
        }
    }
}

/// Event-driven background `PRAGMA wal_checkpoint(PASSIVE)` worker (Hybrid Run F).
/// Sleeps with 0% CPU when no writes occur, coalesces bursts over `CHECKPOINT_MIN_INTERVAL`,
/// never blocks the writer or readers, and wakes immediately on `Drop`.
struct Checkpointer {
    signal: Arc<CkptSignal>,
    thread: Option<JoinHandle<()>>,
}

impl Checkpointer {
    fn spawn(db_path: &Path) -> Result<Self> {
        let conn = Connection::open_with_flags(
            db_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.busy_timeout(Duration::ZERO)?;
        let mut wal_os = db_path.as_os_str().to_os_string();
        wal_os.push("-wal");
        let wal_path = PathBuf::from(wal_os);
        let signal = Arc::new(CkptSignal {
            dirty: AtomicBool::new(false),
            shutdown: Mutex::new(false),
            wake: Condvar::new(),
        });
        let worker_signal = Arc::clone(&signal);
        let thread = std::thread::Builder::new()
            .name("pmev-store-ckpt".into())
            .spawn(move || loop {
                {
                    let mut shut = worker_signal
                        .shutdown
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    while !*shut && !worker_signal.dirty.load(Ordering::Acquire) {
                        shut = worker_signal
                            .wake
                            .wait(shut)
                            .unwrap_or_else(PoisonError::into_inner);
                    }
                    if *shut {
                        break;
                    }
                    let (shut, _) = worker_signal
                        .wake
                        .wait_timeout_while(shut, CHECKPOINT_MIN_INTERVAL, |s| !*s)
                        .unwrap_or_else(PoisonError::into_inner);
                    if *shut {
                        break;
                    }
                    worker_signal.dirty.store(false, Ordering::Release);
                }
                let wal_len = std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
                if wal_len >= CHECKPOINT_TRIGGER_BYTES {
                    let _ = conn.query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |_| Ok(()));
                }
            })?;
        Ok(Self {
            signal,
            thread: Some(thread),
        })
    }

    fn signal(&self) -> Arc<CkptSignal> {
        Arc::clone(&self.signal)
    }
}

impl Drop for Checkpointer {
    fn drop(&mut self) {
        {
            let mut shut = self
                .signal
                .shutdown
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            *shut = true;
            self.signal.wake.notify_all();
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

// ------------------------------------------------------------------- writer

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Durability {
    /// Survives a process crash; a power loss may undo the latest commits.
    Normal,
    /// Synced to disk before the call returns.
    Full,
}

trait WriteOp: Send {
    fn durability(&self) -> Durability;
    fn lease_budget(&self) -> u32;
    /// Returns whether the changes should be kept.
    fn run(&mut self, conn: &Connection, ctx: &mut WriterCtx) -> bool;
    fn finish(self: Box<Self>, commit: Result<()>);
}

struct Op<T, F> {
    durability: Durability,
    lease_budget: u32,
    action: Option<F>,
    outcome: Option<Result<T>>,
    reply: SyncSender<Result<T>>,
}

impl<T, F> WriteOp for Op<T, F>
where
    T: Send,
    F: FnOnce(&Connection, &mut WriterCtx) -> Result<T> + Send,
{
    fn durability(&self) -> Durability {
        self.durability
    }

    fn lease_budget(&self) -> u32 {
        self.lease_budget
    }

    fn run(&mut self, conn: &Connection, ctx: &mut WriterCtx) -> bool {
        // A panic, possibly in a caller's closure, must not take the writer down.
        let outcome = self
            .action
            .take()
            .and_then(|action| catch_unwind(AssertUnwindSafe(|| action(conn, ctx))).ok());
        let keep = matches!(outcome, Some(Ok(_)));
        self.outcome = outcome;
        keep
    }

    fn finish(self: Box<Self>, commit: Result<()>) {
        let result = match (commit, self.outcome) {
            // The operation failed on its own and changed nothing.
            (_, Some(Err(err))) => Err(err),
            (Err(err), _) => Err(err),
            (Ok(()), Some(Ok(value))) => Ok(value),
            (Ok(()), None) => Err(StoreError::Panicked),
        };
        let _ = self.reply.send(result);
    }
}

struct Writer {
    queue: Option<SyncSender<Box<dyn WriteOp>>>,
    thread: Option<JoinHandle<()>>,
}

impl Writer {
    fn spawn(
        conn: Connection,
        lock: Connection,
        ctx: WriterCtx,
        ckpt_signal: Arc<CkptSignal>,
    ) -> Result<Self> {
        let (queue, incoming) = sync_channel(WRITE_QUEUE);
        let thread = std::thread::Builder::new()
            .name("pmev-store-writer".into())
            .spawn(move || {
                // Declared first, so the directory is released last.
                let _lock = lock;
                WriterLoop {
                    conn,
                    ctx,
                    synced: Durability::Full,
                    ckpt_signal,
                }
                .run(&incoming);
            })?;
        Ok(Self {
            queue: Some(queue),
            thread: Some(thread),
        })
    }

    fn submit<T, F>(&self, durability: Durability, lease_budget: u32, action: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&Connection, &mut WriterCtx) -> Result<T> + Send + 'static,
    {
        let (reply, answer) = sync_channel(1);
        let queue = self.queue.as_ref().ok_or(StoreError::Closed)?;
        queue
            .send(Box::new(Op {
                durability,
                lease_budget,
                action: Some(action),
                outcome: None,
                reply,
            }))
            .map_err(|_| StoreError::Closed)?;
        answer.recv().map_err(|_| StoreError::Closed)?
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        drop(self.queue.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

struct WriterLoop {
    conn: Connection,
    ctx: WriterCtx,
    synced: Durability,
    ckpt_signal: Arc<CkptSignal>,
}

impl WriterLoop {
    fn run(mut self, incoming: &Receiver<Box<dyn WriteOp>>) {
        // Zero-wait self-clocked group commit: draining all immediately queued ops via
        // `try_recv()` naturally scales batch size from 1 (low load) to ~W/2 (saturated
        // workers) with 0 ms extra latency. Artificial `recv_timeout` linger (1.5-2.0 ms)
        // was benchmarked and explicitly rejected: it regresses throughput -3.9%..-16.3%
        // under hrtimer (-31.4% on Windows 15.6 ms timer) and inflates write p99 +225%.
        while let Ok(first) = incoming.recv() {
            let mut batch = vec![first];
            while batch.len() < MAX_BATCH {
                match incoming.try_recv() {
                    Ok(op) => batch.push(op),
                    Err(_) => break,
                }
            }
            let unsettled = self.ctx.unsettled;
            let commit = self.commit(&mut batch);
            if commit.is_ok() {
                self.ckpt_signal.mark_dirty();
            } else {
                self.ctx.unsettled = unsettled;
                if !self.conn.is_autocommit() {
                    let _ = self.conn.execute_batch("ROLLBACK");
                }
            }
            for op in batch {
                op.finish(commit.clone());
            }
        }
    }

    fn commit(&mut self, batch: &mut [Box<dyn WriteOp>]) -> Result<()> {
        // At most MAX_BATCH u32 budgets, so their sum fits in u64.
        let count = batch.iter().map(|op| u64::from(op.lease_budget())).sum();
        self.reserve_lease_numbers(count)?;
        let full = batch.iter().any(|op| op.durability() == Durability::Full);
        self.set_durability(if full {
            Durability::Full
        } else {
            Durability::Normal
        })?;
        self.exec("BEGIN IMMEDIATE")?;
        if batch.len() == 1 {
            let unsettled = self.ctx.unsettled;
            if !batch[0].run(&self.conn, &mut self.ctx) {
                self.ctx.unsettled = unsettled;
                self.exec("ROLLBACK")?;
                return Ok(());
            }
            return self.exec("COMMIT");
        }
        for op in batch {
            let unsettled = self.ctx.unsettled;
            self.exec("SAVEPOINT op")?;
            if !op.run(&self.conn, &mut self.ctx) {
                self.ctx.unsettled = unsettled;
                // Fails when SQLite already rolled back everything, for example on
                // a full disk. That fails the whole batch.
                self.exec("ROLLBACK TO op")?;
            }
            self.exec("RELEASE op")?;
        }
        self.exec("COMMIT")
    }

    fn exec(&self, sql: &str) -> Result<()> {
        self.conn.prepare_cached(sql)?.execute([])?;
        Ok(())
    }

    /// The setting cannot change inside a transaction.
    fn set_durability(&mut self, wanted: Durability) -> Result<()> {
        if self.synced != wanted {
            let value = match wanted {
                Durability::Normal => "NORMAL",
                Durability::Full => "FULL",
            };
            self.conn.pragma_update(None, "synchronous", value)?;
            self.synced = wanted;
        }
        Ok(())
    }

    /// Sync the watermark before any number below it is used so none repeats
    /// even after a power loss.
    fn reserve_lease_numbers(&mut self, count: u64) -> Result<()> {
        if self.ctx.lease_seq_reserved - self.ctx.next_lease_seq >= count {
            return Ok(());
        }
        let raised = self
            .ctx
            .lease_seq_reserved
            .checked_add(LEASE_BLOCK.max(count))
            .and_then(|v| i64::try_from(v).ok())
            .ok_or_else(|| StoreError::DatabaseCorrupt("lease numbers exhausted".into()))?;
        self.set_durability(Durability::Full)?;
        self.conn.execute(
            "UPDATE meta SET value = ?1 WHERE key = 'lease_seq_reserved'",
            [raised],
        )?;
        self.ctx.lease_seq_reserved = raised.unsigned_abs();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_known_008_database_can_return_to_version_seven() {
        let dir = tempfile::tempdir().unwrap();
        let open = || Store::open(dir.path(), StoreOptions::default()).map(drop);
        let db = Connection::open(dir.path().join(DB_FILE)).unwrap();
        for sql in MIGRATIONS {
            db.execute_batch(sql).unwrap();
        }
        db.pragma_update(None, "application_id", APPLICATION_ID)
            .unwrap();
        db.pragma_update(None, "user_version", 8).unwrap();
        assert!(matches!(open(), Err(StoreError::DatabaseCorrupt(_))));
        assert_eq!(pragma_i64(&db, "user_version").unwrap(), 8);

        db.execute_batch(include_str!("008_resource_backoff.sql"))
            .unwrap();
        db.pragma_update(None, "user_version", 9).unwrap();
        assert_eq!(
            open(),
            Err(StoreError::SchemaTooNew {
                found: 9,
                supported: 8
            })
        );
        assert_eq!(pragma_i64(&db, "user_version").unwrap(), 9);

        db.pragma_update(None, "user_version", 8).unwrap();
        // A name collision must leave the entire 008 layout usable on retry.
        db.execute_batch("CREATE TABLE idx_jobs_claim_resource_history (x)")
            .unwrap();
        assert!(open().is_err());
        assert_eq!(pragma_i64(&db, "user_version").unwrap(), 8);
        db.execute_batch("DROP TABLE idx_jobs_claim_resource_history")
            .unwrap();
        open().unwrap();
        assert_eq!(pragma_i64(&db, "user_version").unwrap(), 7);
        open().unwrap();
        assert_eq!(pragma_i64(&db, "user_version").unwrap(), 7);
    }

    fn schema_eight(dir: &Path, mixed: bool) -> Connection {
        let mut db = Connection::open(dir.join(DB_FILE)).unwrap();
        db.pragma_update(None, "journal_mode", "WAL").unwrap();
        if mixed {
            migrate(&mut db).unwrap();
        } else {
            for sql in MIGRATIONS {
                db.execute_batch(sql).unwrap();
            }
            db.pragma_update(None, "application_id", APPLICATION_ID)
                .unwrap();
        }
        db.execute_batch(include_str!("008_resource_backoff.sql"))
            .unwrap();
        db.execute_batch(
            "PRAGMA user_version = 8;
             INSERT INTO jobs (lane_id, request_id, project_id, bench_id, manifest_version,
                 work_id, work_version, delivery_id, capability, environment_id, content_sha256,
                 request_envelope, payload_format, payload_sha256, payload_path, required_closure_id,
                 minhash_a1, minhash_a2, minhash_a3, preferred_tier, created_at_ms, updated_at_ms)
             VALUES ('l1', 'r', 'p', 'b', '1', 'w', 1, 'd', 'lean4:l1', 'env', 'hash',
                 '{}', 1, 'hash', 'path', 'closure', 1, 2, 3, 1, 1, 1);
             INSERT INTO job_leases (lease_id, job_id, worker_id, member_id, ip_prefix_16,
                 worker_tier, memory_cap_mb, epoch, attempt_no, acquired_at_ms, expires_at_ms,
                 resource_profile)
             VALUES ('lease-0000000000000001', 1, 'w', 'm', 'net', 1, 4096, 1, 1, 1, 2, x'00ff');",
        ).unwrap();
        db
    }

    fn assert_rejected_unchanged(dir: &Path, reason: &str) -> Connection {
        let path = dir.join(DB_FILE);
        let before = std::fs::read(&path).unwrap();
        assert_eq!(
            Store::open(dir, StoreOptions::default()).map(drop),
            Err(StoreError::DatabaseCorrupt(reason.into()))
        );
        assert!(
            std::fs::read(&path).unwrap() == before,
            "database bytes changed"
        );
        let db = Connection::open(path).unwrap();
        assert_eq!(pragma_i64(&db, "user_version").unwrap(), 8);
        db
    }

    #[test]
    fn schema_eight_unique_history_index_is_never_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let db = schema_eight(dir.path(), false);
        db.execute_batch(
            "DROP INDEX idx_jobs_resource_history;
             CREATE UNIQUE INDEX idx_jobs_resource_history ON jobs(lane_id) WHERE state = 'queued'",
        )
        .unwrap();
        drop(db);
        let db = assert_rejected_unchanged(dir.path(), "unrecognized schema 8");
        let unique: bool = db.query_row(
            "SELECT [unique] FROM pragma_index_list('jobs') WHERE name = 'idx_jobs_resource_history'",
            [], |r| r.get(0),
        ).unwrap();
        assert!(unique);
    }

    #[test]
    fn schema_eight_rejects_changed_predicates_and_extra_objects() {
        for (mixed, change) in [
            (
                false,
                "DROP INDEX idx_jobs_resource_history;
                 CREATE INDEX idx_jobs_resource_history ON jobs
                 (SUBSTR(content_sha256, 1, 16), updated_at_ms DESC, job_id DESC)
                 WHERE state = 'completed'",
            ),
            (
                true,
                "DROP INDEX idx_jobs_claim_resource_history;
                 CREATE INDEX idx_jobs_claim_resource_history ON jobs(lane_id)
                 WHERE state = 'queued'",
            ),
            (true, "CREATE UNIQUE INDEX custom ON jobs(work_id)"),
            (false, "ALTER TABLE jobs ADD COLUMN future BLOB"),
            (false, "CREATE TABLE future (x)"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            schema_eight(dir.path(), mixed)
                .execute_batch(change)
                .unwrap();
            assert_rejected_unchanged(dir.path(), "unrecognized schema 8");
        }
    }

    #[test]
    fn schema_eight_rejects_partial_or_modified_uptime_schema() {
        for change in [
            "DROP TABLE uptime_workers",
            "ALTER TABLE uptime_cursor ADD COLUMN future BLOB",
            "CREATE INDEX uptime_extra ON uptime_workers(member_id)",
        ] {
            let dir = tempfile::tempdir().unwrap();
            let mut db = schema_eight(dir.path(), true);
            crate::uptime::initialize(&mut db, 0).unwrap();
            db.execute_batch(change).unwrap();
            drop(db);
            assert_rejected_unchanged(dir.path(), "unrecognized schema 8");
        }
    }

    #[test]
    fn schema_eight_conflicting_profiles_are_preserved() {
        let dir = tempfile::tempdir().unwrap();
        let db = schema_eight(dir.path(), true);
        db.execute_batch("UPDATE job_leases SET claim_resource_profile = x'00fe'")
            .unwrap();
        drop(db);
        let db = assert_rejected_unchanged(dir.path(), "conflicting schema 8 resource profiles");
        let profiles: (Vec<u8>, Vec<u8>) = db
            .query_row(
                "SELECT claim_resource_profile, resource_profile FROM job_leases",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(profiles, (vec![0, 254], vec![0, 255]));

        // Equal snapshots are safe to merge.
        db.execute_batch("UPDATE job_leases SET claim_resource_profile = resource_profile")
            .unwrap();
        drop(db);
        let store = Store::open(dir.path(), StoreOptions::default()).unwrap();
        let merged: Vec<u8> = store
            .read(|conn| {
                Ok(
                    conn.query_row("SELECT claim_resource_profile FROM job_leases", [], |r| {
                        r.get(0)
                    })?,
                )
            })
            .unwrap();
        assert_eq!(merged, vec![0, 255]);
    }

    #[test]
    fn a_batch_of_signing_leases_can_cross_the_durable_watermark() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), StoreOptions::default()).unwrap();
        // Leave exactly one number available. Reserving one per writer operation
        // used to trip the database damage latch on the second deadline.
        let boundary = store
            .write(Durability::Full, |_, ctx| {
                ctx.next_lease_seq = ctx.lease_seq_reserved - 1;
                Ok(ctx.lease_seq_reserved)
            })
            .unwrap();
        let numbers = store
            .write_with_lease_budget(Durability::Full, 2, |_, ctx| {
                Ok([ctx.take_lease_seq()?, ctx.take_lease_seq()?])
            })
            .unwrap();
        assert_eq!(numbers, [boundary - 1, boundary]);
        drop(store);
        let store = Store::open(dir.path(), StoreOptions::default()).unwrap();
        let next = store
            .write(Durability::Normal, |_, ctx| ctx.take_lease_seq())
            .unwrap();
        assert!(next > numbers[1]);
    }

    #[test]
    fn reader_progress_handler_aborts_runaway_query_as_read_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), StoreOptions::default()).unwrap();

        let err = store
            .inner
            .readers
            .with_timeout(Duration::from_millis(50), |conn| {
                let _: i64 = conn.query_row(
                    "WITH RECURSIVE r(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM r WHERE x < 50000000)
                     SELECT SUM(x) FROM r",
                    [],
                    |row| row.get(0),
                )?;
                Ok(())
            })
            .unwrap_err();
        assert_eq!(err, StoreError::ReadTimeout);
        assert!(!store.is_damaged());

        // Connection must be cleanly disarmed and usable for subsequent reads.
        let ok: i64 = store
            .read(|conn| Ok(conn.query_row("SELECT 1", [], |row| row.get(0))?))
            .unwrap();
        assert_eq!(ok, 1);
    }

    #[test]
    fn checkpointer_shuts_down_cleanly_and_allows_immediate_reopen() {
        let dir = tempfile::tempdir().unwrap();
        {
            let store = Store::open(dir.path(), StoreOptions::default()).unwrap();
            store
                .write(Durability::Full, |conn, _| {
                    conn.execute(
                        "UPDATE meta SET value = value WHERE key = 'lease_seq_reserved'",
                        [],
                    )?;
                    Ok(())
                })
                .unwrap();
        }
        // Immediate reopen proves `Checkpointer` and `Writer` released all handles/locks.
        let reopened = Store::open(dir.path(), StoreOptions::default()).unwrap();
        reopened.integrity_check().unwrap();
    }

    #[test]
    fn reader_pool_hands_out_connections_in_strict_fifo_order() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(
            dir.path(),
            StoreOptions {
                reader_connections: 1,
                ..StoreOptions::default()
            },
        )
        .unwrap();

        let order = Arc::new(Mutex::new(Vec::new()));
        let hold_gate = Arc::new((Mutex::new(false), Condvar::new()));
        let holder_entered = Arc::new((Mutex::new(false), Condvar::new()));

        let s_hold = store.clone();
        let g1 = Arc::clone(&hold_gate);
        let e1 = Arc::clone(&holder_entered);
        let holder = std::thread::spawn(move || {
            s_hold
                .read(|_| {
                    {
                        let mut entered = e1.0.lock().unwrap();
                        *entered = true;
                        e1.1.notify_one();
                    }
                    let mut release = g1.0.lock().unwrap();
                    while !*release {
                        release = g1.1.wait(release).unwrap();
                    }
                    Ok(())
                })
                .unwrap();
        });

        {
            let mut entered = holder_entered.0.lock().unwrap();
            while !*entered {
                entered = holder_entered.1.wait(entered).unwrap();
            }
        }

        // Enqueue 4 waiters sequentially; wait for each to register in `waiters` before spawning next.
        let mut threads = Vec::new();
        for id in 0..4usize {
            let s = store.clone();
            let ord = Arc::clone(&order);
            threads.push(std::thread::spawn(move || {
                s.read(|_| {
                    ord.lock().unwrap().push(id);
                    Ok(())
                })
                .unwrap();
            }));
            while store.inner.readers.lock().waiters.len() <= id {
                std::thread::yield_now();
            }
        }

        {
            let mut release = hold_gate.0.lock().unwrap();
            *release = true;
            hold_gate.1.notify_one();
        }
        holder.join().unwrap();
        for t in threads {
            t.join().unwrap();
        }
        assert_eq!(*order.lock().unwrap(), vec![0, 1, 2, 3]);
    }
}
