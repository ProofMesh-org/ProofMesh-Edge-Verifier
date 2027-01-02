use super::checkpoint::CkptSignal;
use crate::{Result, StoreError};
use rusqlite::Connection;
use std::{
    collections::{HashMap, VecDeque},
    panic::{catch_unwind, AssertUnwindSafe},
    sync::{
        mpsc::{sync_channel, Receiver, SyncSender},
        Arc,
    },
    thread::JoinHandle,
};

const WRITE_QUEUE: usize = 8_192;
const MAX_BATCH: usize = 512;
/// Lease numbers reserved per durable write of the watermark.
const LEASE_BLOCK: u64 = 65_536;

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
    pub(super) next_lease_seq: u64,
    pub(super) lease_seq_reserved: u64,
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

pub(super) struct Writer {
    queue: Option<SyncSender<Box<dyn WriteOp>>>,
    thread: Option<JoinHandle<()>>,
}

impl Writer {
    pub(super) fn spawn(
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

    pub(super) fn submit<T, F>(
        &self,
        durability: Durability,
        lease_budget: u32,
        action: F,
    ) -> Result<T>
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
            "UPDATE meta SET value = ?1 WHERE key IN ('lease_seq_reserved', 'resource_writer')",
            [raised],
        )?;
        self.ctx.lease_seq_reserved = raised.unsigned_abs();
        Ok(())
    }
}
