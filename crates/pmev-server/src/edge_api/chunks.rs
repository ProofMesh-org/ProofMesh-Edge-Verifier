//! Certificates too large for one request, received in chunks (decision D28).
//!
//! One directory per lease holds the announcement and the chunks received so far, so an
//! upload survives a restart. Chunks are not trusted: joining them checks the size and
//! the digest of the whole certificate.

mod transfer;

use super::EdgeError;
use pmev_contract::edge_v2::KproofReport;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

const ANNOUNCED: &str = "announced.json";
const QUEUED: &str = "queued.json";

/// Unfinished uploads of one member, who may have many nodes.
const MAX_MEMBER_UPLOADS: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sender {
    pub worker_id: String,
    /// In lower case.
    pub member_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Announced {
    sender: Sender,
    kproof: KproofReport,
}

/// How far an upload got, see decision D36.
#[derive(Debug, Clone, Copy)]
struct Progress {
    /// Most chunks ever held at once. Sending some again, or starting over, is none.
    most: usize,
    at: Instant,
}

impl Progress {
    fn remaining(&self, stall: Duration, now: Instant) -> Duration {
        stall.saturating_sub(now.saturating_duration_since(self.at))
    }

    fn advance(&mut self, now: Instant) {
        self.at = self.at.max(now);
    }
}

#[derive(Debug, Default)]
struct State {
    held: HashMap<String, Announced>,
    /// Counts against the member and disk budgets, but cannot receive or
    /// assemble any data until the active upload has released its turn.
    queued: HashMap<String, Announced>,
    /// Outlives a failed upload: its lease is not worth more time for a second one.
    progress: HashMap<String, Progress>,
}

pub struct Chunks {
    dir: PathBuf,
    /// Limit for the announced sizes of all unfinished uploads together.
    budget: u64,
    /// How long an upload may go without a new chunk.
    stall: Duration,
    state: Mutex<State>,
}

impl Chunks {
    /// Continue with the uploads a previous process left behind. The time it was not
    /// running does not count as a stall.
    pub fn open(dir: PathBuf, budget: u64, stall: Duration, now: Instant) -> io::Result<Self> {
        fs::create_dir_all(&dir)?;
        let mut state = State::default();
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let (name, entries) = if entry.path().join(ANNOUNCED).try_exists()? {
                (ANNOUNCED, &mut state.held)
            } else {
                (QUEUED, &mut state.queued)
            };
            let announced = fs::read(entry.path().join(name))
                .ok()
                .and_then(|text| serde_json::from_slice(&text).ok());
            match (entry.file_name().into_string(), announced) {
                (Ok(lease_id), Some(announced)) => {
                    entries.insert(lease_id, announced);
                }
                _ => fs::remove_dir_all(entry.path())?,
            }
        }
        let chunks = Self {
            dir,
            budget,
            stall,
            state: Mutex::default(),
        };
        for (lease_id, Announced { kproof, .. }) in state.held.iter().chain(&state.queued) {
            let most = if state.queued.contains_key(lease_id) {
                0
            } else {
                chunks.received(lease_id, kproof)
            };
            let progress = Progress { most, at: now };
            state.progress.insert(lease_id.clone(), progress);
        }
        *chunks.lock() = state;
        Ok(chunks)
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn path(&self, lease_id: &str, index: u32) -> PathBuf {
        self.dir.join(lease_id).join(index.to_string())
    }

    fn missing(&self, lease_id: &str, kproof: &KproofReport) -> Vec<u32> {
        (0..kproof.chunk_count())
            .filter(|index| {
                let size = fs::metadata(self.path(lease_id, *index)).map(|meta| meta.len());
                size.ok() != kproof.chunk_len(*index)
            })
            .collect()
    }

    fn received(&self, lease_id: &str, kproof: &KproofReport) -> usize {
        kproof.chunk_count() as usize - self.missing(lease_id, kproof).len()
    }

    /// Check the old deadline under the lock, before accepting any new progress.
    fn ensure_live(&self, progress: Option<&Progress>, now: Instant) -> Result<(), EdgeError> {
        if progress.is_some_and(|p| p.remaining(self.stall, now).is_zero()) {
            return Err(EdgeError::STALE);
        }
        Ok(())
    }

    pub fn stalled(&self, lease_id: &str) -> bool {
        let state = self.lock();
        self.ensure_live(state.progress.get(lease_id), Instant::now())
            .is_err()
    }

    #[cfg(test)]
    pub(super) fn check_stall_at(&self, lease_id: &str, now: Instant) -> Result<(), EdgeError> {
        self.ensure_live(self.lock().progress.get(lease_id), now)
    }

    /// Whole milliseconds available for renewal. `None` means no upload has begun.
    pub fn remaining_ms(&self, lease_id: &str) -> Option<u64> {
        self.remaining_ms_with(lease_id, Instant::now)
    }

    #[cfg(test)]
    pub(super) fn time_left_ms(&self, lease_id: &str, now: Instant) -> Option<u64> {
        self.remaining_ms_with(lease_id, || now)
    }

    fn remaining_ms_with(&self, lease_id: &str, clock: impl FnOnce() -> Instant) -> Option<u64> {
        let state = self.lock();
        let progress = state.progress.get(lease_id)?;
        // Subtract at full precision so a fractional millisecond never extends a lease.
        let left = progress.remaining(self.stall, clock());
        Some(u64::try_from(left.as_millis()).unwrap_or(u64::MAX))
    }

    /// Server-side delays give an upload another interval only while it is still live.
    pub fn excuse(&self, lease_id: &str, clock: impl FnOnce() -> Instant) {
        if let Some(progress) = self.lock().progress.get_mut(lease_id) {
            let now = clock();
            if self.ensure_live(Some(progress), now).is_ok() {
                progress.advance(now);
            }
        }
    }

    fn remove(&self, held: &mut HashMap<String, Announced>, lease_id: &str) -> io::Result<()> {
        match fs::remove_dir_all(self.dir.join(lease_id)) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => held.remove(lease_id),
        };
        Ok(())
    }

    pub fn forget(&self, lease_id: &str) {
        self.sweep(|id| id != lease_id);
    }

    /// Only a lease that has actually ended may lose its progress. A wall-clock
    /// expiry check alone can change its answer after a clock adjustment.
    pub fn sweep(&self, alive: impl Fn(&str) -> bool) {
        let mut state = self.lock();
        state.progress.retain(|id, _| alive(id));
        self.drop_dead(&mut state.held, &alive);
        self.drop_dead(&mut state.queued, alive);
    }

    fn drop_dead(&self, held: &mut HashMap<String, Announced>, alive: impl Fn(&str) -> bool) {
        let dead: Vec<String> = held.keys().filter(|id| !alive(id)).cloned().collect();
        for lease_id in dead {
            if let Err(error) = self.remove(held, &lease_id) {
                tracing::warn!(kind = ?error.kind(), "cannot remove an upload");
            }
        }
    }
}

fn disk(error: io::Error) -> EdgeError {
    tracing::error!(kind = ?error.kind(), "cannot store an upload");
    EdgeError::busy(30)
}

#[cfg(test)]
mod tests;
