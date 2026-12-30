//! Memory-only custody. No filesystem or network operations from a heartbeat.

mod challenge;
mod load;
mod sampling;
#[cfg(test)]
mod tests;

#[cfg(test)]
pub(super) use tests::test_reference;

use super::*;
use pmev_cas::bao_verify::{Outboard, VerifiedRange};
use pmev_cas::packfile::{Dictionary, FileEntry, PackError, Unpacker};
use pmev_scheduler::custody::{GroupFile, SlicePlan};
use std::collections::VecDeque;
use std::sync::atomic::AtomicUsize;
use tokio::sync::Notify;

const SAMPLES: usize = 8;
const LOW: usize = 2;
const COOLDOWN: u64 = 60_000;
const WINDOW: u64 = 600_000;
const BURST: usize = 16;
const MAX_REFS: usize = 512;
const LOCAL_RAW: u64 = MIB;

type Root = [u8; 32];
type Buffer = Box<[u8]>;

#[derive(Default)]
struct Buffers {
    free: Vec<Buffer>,
    allocated: usize,
}

struct CustodySlicePool {
    buffers: Mutex<Buffers>,
    capacity: usize,
}

struct Sample {
    pool: Arc<CustodySlicePool>,
    word: u64,
    data: Buffer,
    len: usize,
}

struct ResampleSource {
    group: Arc<[FileEntry]>,
    member_idx: usize,
    local: Option<Arc<(VerifiedRange, Mutex<Unpacker>)>>,
}

impl ResampleSource {
    fn new(
        group: Arc<[FileEntry]>,
        member_idx: usize,
        local: Option<Arc<(VerifiedRange, Mutex<Unpacker>)>>,
    ) -> Result<Self, PackError> {
        if group.get(member_idx).is_none() || group[0].stored_len == 0 {
            return Err(PackError::NotCovered);
        }
        Ok(Self {
            group,
            member_idx,
            local,
        })
    }
    fn entry(&self) -> &FileEntry {
        &self.group[self.member_idx]
    }
    fn can_refill_locally(&self) -> bool {
        self.local.is_some()
            && self.group[0].stored_len <= MIB
            && self.group.iter().map(|f| f.raw_len).sum::<u64>() <= LOCAL_RAW
    }
}

struct ReferenceFile {
    source: ResampleSource,
    samples: Mutex<Vec<Sample>>,
}

impl ReferenceFile {
    fn info(&self) -> GroupFile {
        let entry = self.source.entry();
        GroupFile {
            blake3: *entry.hash.as_bytes(),
            len: entry.raw_len,
        }
    }
    fn remaining(&self) -> usize {
        self.samples
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

struct Reference {
    pack: Root,
    module: String,
    files: Vec<ReferenceFile>,
}
impl Reference {
    fn needy(&self) -> bool {
        self.files.iter().any(|f| f.remaining() <= LOW)
    }
}

#[derive(Default)]
struct Budget {
    next_wake: u64,
    uses: VecDeque<u64>,
}

impl Budget {
    fn available(&self, now: u64) -> bool {
        self.uses.len() < BURST
            || self
                .uses
                .front()
                .is_some_and(|t| now.saturating_sub(*t) >= WINDOW)
    }
    fn spend(&mut self, now: u64) -> bool {
        while self
            .uses
            .front()
            .is_some_and(|t| now.saturating_sub(*t) >= WINDOW)
        {
            self.uses.pop_front();
        }
        if self.uses.len() >= BURST {
            return false;
        }
        self.uses.push_back(now);
        true
    }
}

struct Metadata {
    tree: Outboard,
    dictionary: Option<Dictionary>,
    cost: u64,
}

/// Outcome of one custody admission attempt. Only Installed publishes a module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReferenceLoad {
    Installed,
    Deferred,
    Skipped,
}

#[derive(Default)]
pub(super) struct References {
    cursor: AtomicUsize,
    held: Mutex<Vec<Arc<Reference>>>,
    budgets: Mutex<HashMap<Root, Budget>>,
    metadata: Mutex<VecDeque<Arc<Metadata>>>,
    // Serialize background loads, and allow at most one small local decode.
    loading: Mutex<()>,
    decoding: Mutex<()>,
    pub(super) wake: Notify,
    pool: Arc<CustodySlicePool>,
}

impl References {
    #[cfg(test)]
    pub(super) fn scaled(files: usize) -> Self {
        Self {
            pool: CustodySlicePool::new(files * SAMPLES),
            ..Self::default()
        }
    }

    #[cfg(test)]
    pub(super) fn pin_all(&self) -> impl Sized {
        self.held().clone()
    }

    fn held(&self) -> MutexGuard<'_, Vec<Arc<Reference>>> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }
    pub(super) fn next_start(&self, packs: usize) -> usize {
        self.cursor.fetch_add(1, Ordering::Relaxed) % packs.max(1)
    }

    pub(super) fn count(&self, pack: Root) -> usize {
        self.held().iter().filter(|r| r.pack == pack).count()
    }
    pub(super) fn needs_refresh(&self, pack: Root) -> bool {
        self.held().iter().any(|r| r.pack == pack && r.needy())
    }
    pub(super) fn retire(&self, root: Root) {
        self.held().retain(|r| r.pack != root);
    }
    fn available(&self, root: Root, now: u64) -> bool {
        self.budgets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&root)
            .is_none_or(|b| b.available(now))
    }
    fn signal(&self, pack: Root, now: u64) {
        let mut budgets = self.budgets.lock().unwrap_or_else(PoisonError::into_inner);
        let b = budgets.entry(pack).or_default();
        if now >= b.next_wake {
            b.next_wake = now.saturating_add(COOLDOWN);
            self.wake.notify_one();
        }
    }
    fn spend(&self, root: Root, now: u64) -> bool {
        self.budgets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(root)
            .or_default()
            .spend(now)
    }
}
