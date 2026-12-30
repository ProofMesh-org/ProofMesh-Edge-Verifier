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
use std::time::Duration;

const ANNOUNCED: &str = "announced.json";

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
    at_ms: u64,
}

#[derive(Debug, Default)]
struct State {
    held: HashMap<String, Announced>,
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
    pub fn open(dir: PathBuf, budget: u64, stall: Duration, now_ms: u64) -> io::Result<Self> {
        fs::create_dir_all(&dir)?;
        let mut state = State::default();
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let announced = fs::read(entry.path().join(ANNOUNCED))
                .ok()
                .and_then(|text| serde_json::from_slice(&text).ok());
            match (entry.file_name().into_string(), announced) {
                (Ok(lease_id), Some(announced)) => {
                    state.held.insert(lease_id, announced);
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
        for (lease_id, Announced { kproof, .. }) in &state.held {
            let most = chunks.received(lease_id, kproof);
            let progress = Progress {
                most,
                at_ms: now_ms,
            };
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

    /// How much longer the lease may live without a new chunk. `None` when it has not
    /// begun an upload.
    pub fn time_left_ms(&self, lease_id: &str, now_ms: u64) -> Option<u64> {
        let since = self.lock().progress.get(lease_id)?.at_ms;
        let stall = u64::try_from(self.stall.as_millis()).unwrap_or(u64::MAX);
        Some(since.saturating_add(stall).saturating_sub(now_ms))
    }

    /// The server had no room for a chunk. The node starts to wait anew.
    pub fn excuse(&self, lease_id: &str, now_ms: u64) {
        if let Some(progress) = self.lock().progress.get_mut(lease_id) {
            progress.at_ms = progress.at_ms.max(now_ms);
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

    /// Delete the uploads of leases that are over.
    pub fn sweep(&self, alive: impl Fn(&str) -> bool) {
        let mut state = self.lock();
        state.progress.retain(|id, _| alive(id));
        self.drop_dead(&mut state.held, alive);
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
