//! Memory-only custody. No filesystem or network operations from a heartbeat.
use super::*;
use pmev_cas::bao_verify::{Outboard, VerifiedRange};
use pmev_cas::packfile::{Codec, Dictionary, FileEntry, PackError, Unpacker};
use pmev_cas::r2_fetcher::is_presigned_pack;
use pmev_scheduler::custody::{GroupFile, SlicePlan, SLICE_LEN};
use std::collections::VecDeque;
use std::sync::atomic::AtomicUsize;
use tokio::sync::Notify;

const SAMPLES: usize = 8;
const LOW: usize = 2;
const COOLDOWN: u64 = 60_000;
const WINDOW: u64 = 600_000;
const BURST: usize = 16;
const MAX_REFS: usize = 512;
const MAX_METADATA: u64 = 16 * MIB;
// Retain a small public compressed span for local bursts. This is stricter
// than the 1 MiB wire ceiling. Large or private refills are background-only.
const LOCAL_WIRE: u64 = 128 << 10;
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

impl CustodySlicePool {
    #[cfg(test)]
    fn new(capacity: usize) -> Arc<Self> {
        Arc::new(Self {
            buffers: Mutex::default(),
            capacity,
        })
    }
    fn available(&self) -> usize {
        let state = self.buffers.lock().unwrap_or_else(PoisonError::into_inner);
        self.capacity - state.allocated + state.free.len()
    }

    // Claim the entire batch under one lock. The vacant samples are RAII
    // guards too, so partial fetches, entropy failures and unwinds return them.
    fn reserve(self: &Arc<Self>, count: usize) -> Option<Vec<Sample>> {
        let mut state = self.buffers.lock().unwrap_or_else(PoisonError::into_inner);
        if count > self.capacity - state.allocated + state.free.len() {
            return None;
        }
        let mut batch = Vec::with_capacity(count);
        for _ in 0..count {
            let data = state.free.pop().unwrap_or_else(|| {
                state.allocated += 1;
                Box::new([0; SLICE_LEN as usize])
            });
            batch.push(Sample {
                pool: self.clone(),
                data,
                word: 0,
                len: 0,
            });
        }
        Some(batch)
    }

    #[cfg(test)]
    fn take(self: &Arc<Self>, word: u64, bytes: &[u8]) -> Option<Sample> {
        self.reserve(1)?.pop()?.fill(word, bytes)
    }
}

impl Sample {
    fn fill(mut self, word: u64, bytes: &[u8]) -> Option<Self> {
        if bytes.is_empty() {
            return None;
        }
        self.data.get_mut(..bytes.len())?.copy_from_slice(bytes);
        self.len = bytes.len();
        self.word = word;
        Some(self)
    }
}

impl Drop for Sample {
    fn drop(&mut self) {
        self.data.fill(0);
        // Move the allocation back without allocating a replacement on drop.
        let mut state = self
            .pool
            .buffers
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let data = std::mem::take(&mut self.data);
        state.free.push(data);
    }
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

impl Default for CustodySlicePool {
    fn default() -> Self {
        Self {
            buffers: Mutex::default(),
            capacity: 8192,
        }
    }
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

    // The loader is serialized. Select only unpinned references while
    // holding the list lock, so no new reader can pin a victim before drop.
    fn reserve_module(&self, root: Root, name: &str, needed: usize) -> Option<Vec<Sample>> {
        if needed > self.pool.capacity {
            return None;
        }
        let mut held = self.held();
        let shortfall = needed.saturating_sub(self.pool.available());
        if shortfall == 0 && held.len() < MAX_REFS {
            return self.pool.reserve(needed);
        }

        // Plan before retiring anything. If too many readers hold samples,
        // a deferred admission must not also evict the remaining coverage.
        let mut counts = HashMap::<Root, usize>::new();
        for r in held.iter() {
            *counts.entry(r.pack).or_default() += 1;
        }
        let own = counts.get(&root).copied().unwrap_or_default();
        let mut victims = HashSet::new();
        let mut reclaimed = 0;
        let mut replacement = held.iter().position(|r| r.pack == root && r.module == name);
        while reclaimed < shortfall || held.len() - victims.len() >= MAX_REFS {
            let i = if let Some(i) = replacement.take() {
                // Replace a low-water module in place, never a sibling.
                if Arc::strong_count(&held[i]) > 1 {
                    return None;
                }
                i
            } else {
                // Prefer the oldest unpinned module of the best represented
                // pack. Additional replicas cannot evict another pack's last
                // reference. A pack at quota rotates its own oldest instead.
                held.iter()
                    .enumerate()
                    .filter(|(i, r)| {
                        !victims.contains(i)
                            && Arc::strong_count(r) == 1
                            && if r.pack == root {
                                counts[&root] == own
                            } else {
                                own == 0 || (own < REFERENCES_PER_PACK && counts[&r.pack] > own + 1)
                            }
                    })
                    .min_by_key(|(_, r)| std::cmp::Reverse(counts[&r.pack]))
                    .map(|(i, _)| i)?
            };
            victims.insert(i);
            let victim = &held[i];
            *counts.get_mut(&victim.pack)? -= 1;
            reclaimed += victim
                .files
                .iter()
                .map(ReferenceFile::remaining)
                .sum::<usize>();
        }
        // Removing the last Arc returns its zeroed buffers synchronously.
        for i in (0..held.len()).rev() {
            if victims.contains(&i) {
                held.remove(i);
            }
        }
        self.pool.reserve(needed)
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
    fn metadata(
        &self,
        fetcher: &HttpFetcher,
        pack: &PackRef,
        manifest: &VerifiedManifest,
    ) -> Result<Arc<Metadata>, FetchError> {
        let cached = self
            .metadata
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .find(|m| {
                m.tree.root() == manifest.lcas_root
                    && m.tree.object_len() == manifest.lcas_len
                    && m.dictionary.as_ref().map(Dictionary::hash)
                        == manifest.dictionary.map(|d| d.hash)
            })
            .cloned();
        if let Some(value) = cached {
            return Ok(value);
        }
        let tree = fetcher.fetch_outboard(&pack.outboard_url, manifest.lcas_root, pack.size)?;
        let dictionary = match &pack.dictionary_url {
            Some(url) => fetcher.fetch_dictionary(url, manifest)?,
            None => None,
        };
        if dictionary.is_some() != manifest.dictionary.is_some() {
            return Err(PackError::WrongDictionary.into());
        }
        let cost = Outboard::encoded_len(pack.size)?
            + dictionary.as_ref().map_or(0, |d| d.bytes().len() as u64)
            + 256;
        let value = Arc::new(Metadata {
            tree,
            dictionary,
            cost,
        });
        let mut cache = self.metadata.lock().unwrap_or_else(PoisonError::into_inner);
        cache.push_back(value.clone());
        while cache.iter().map(|m| m.cost).sum::<u64>() > MAX_METADATA || cache.len() > MAX_REFS {
            cache.pop_front();
        }
        Ok(value)
    }
}

impl Scheduler {
    fn choose(&self, n: usize) -> Option<usize> {
        if n == 0 {
            return None;
        }
        let n = n as u64;
        let threshold = n.wrapping_neg() % n;
        // Fail closed if an entropy provider persistently returns rejected words.
        for _ in 0..16 {
            let [word] = self.random_words()?;
            if word >= threshold {
                return Some((word % n) as usize);
            }
        }
        None
    }

    fn samples(
        &self,
        reserved: &mut Vec<Sample>,
        entry: &FileEntry,
        raw: &[u8],
    ) -> Option<Vec<Sample>> {
        if raw.len() as u64 != entry.raw_len || blake3::hash(raw) != entry.hash {
            return None;
        }
        let info = GroupFile {
            blake3: *entry.hash.as_bytes(),
            len: entry.raw_len,
        };
        (0..SAMPLES)
            .map(|_| {
                let [word] = self.random_words()?;
                let plan =
                    SlicePlan::new(info.blake3, std::slice::from_ref(&info), [0, word]).ok()?;
                let start = plan.offset() as usize;
                reserved
                    .pop()?
                    .fill(word, raw.get(start..start + plan.len() as usize)?)
            })
            .collect()
    }

    fn pop_sample(
        &self,
        refs: &References,
        root: Root,
        file: &ReferenceFile,
        now: u64,
    ) -> Option<Sample> {
        let mut samples = file.samples.lock().unwrap_or_else(PoisonError::into_inner);
        if samples.len() <= LOW + 1 {
            refs.signal(root, now)
        }
        if let Some(sample) = samples.pop() {
            return Some(sample);
        }
        drop(samples);
        let src = &file.source;
        if !src.can_refill_locally() {
            return None;
        }
        let _slot = match refs.decoding.try_lock() {
            Ok(slot) => slot,
            Err(std::sync::TryLockError::Poisoned(err)) => err.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => return None,
        };
        if let Some(sample) = file
            .samples
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop()
        {
            return Some(sample);
        }
        if !refs.spend(root, now) {
            return None;
        }
        let mut reserved = {
            // Do not race the loader between retiring a victim and reserving
            // the returned buffers. Release the list lock before decoding.
            let _held = refs.held();
            refs.pool.reserve(SAMPLES)?
        };
        let (range, decoder) = src.local.as_deref()?;
        let group = decoder.lock().ok()?.extract_group(&src.group, range).ok()?;
        let mut fresh = self.samples(&mut reserved, src.entry(), group.get(src.member_idx)?)?;
        let result = fresh.pop();
        *file.samples.lock().unwrap_or_else(PoisonError::into_inner) = fresh;
        result
    }

    pub(super) fn challenge(&self, worker_id: &str, now: u64) -> Option<CustodyChallenge> {
        let refs = self.references.as_ref()?;
        // Pin only the selected module while sampling. Holding a snapshot
        // of every Arc would make all victims ineligible on busy heartbeats.
        let (reference, key, index) = {
            let held = refs.held();
            let mut claimed = Vec::new();
            {
                let state = self.state();
                let digest = state.router.digest(worker_id)?;
                for reference in held.iter() {
                    if digest.contains(digest_key(&reference.pack)) {
                        claimed.push((reference, reference.pack, None));
                    } else {
                        for (idx, file) in reference.files.iter().enumerate() {
                            let hash = file.info().blake3;
                            if digest.contains(digest_key(&hash)) {
                                claimed.push((reference, hash, Some(idx)));
                            }
                        }
                    }
                }
            }
            let (reference, key, index) = claimed[self.choose(claimed.len())?];
            (Arc::clone(reference), key, index)
        };
        let files = match index {
            None => reference.files.as_slice(),
            Some(i) => std::slice::from_ref(&reference.files[i]),
        };
        // Never collapse a depleted whole-group challenge onto a sidecar.
        if files.iter().any(|f| {
            f.remaining() == 0
                && (!f.source.can_refill_locally() || !refs.available(reference.pack, now))
        }) {
            refs.signal(reference.pack, now);
            return None;
        }
        let group: Vec<_> = files.iter().map(ReferenceFile::info).collect();
        let [word] = self.random_words()?;
        let selected = SlicePlan::new(key, &group, [word, 0]).ok()?;
        let file = files
            .iter()
            .find(|f| f.info().blake3 == selected.file_blake3())?;
        let sample = self.pop_sample(refs, reference.pack, file, now)?;
        let plan = SlicePlan::new(key, &group, [word, sample.word]).ok()?;
        let seed = self.random::<32>()?;
        // A background rotation may have retired this generation while
        // the caller was sampling. Never issue from a superseded reference.
        let active = refs.held();
        if !active.iter().any(|r| Arc::ptr_eq(&reference, r)) {
            return None;
        }
        let mut state = self.state();
        if !state.router.digest(worker_id)?.contains(digest_key(&key)) {
            return None;
        }
        let challenge = state
            .custody
            .issue(worker_id, plan, &sample.data[..sample.len], &seed, now)
            .ok()?;
        state.asked.insert(worker_id.to_owned(), false);
        Some(CustodyChallenge {
            file_blake3: Hash::from_bytes(challenge.file_blake3).to_hex().to_string(),
            byte_offset: challenge.byte_offset,
            nonce: Hash::from_bytes(challenge.nonce).to_hex().to_string(),
        })
    }

    /// Accept only a currently authorized read. No URL is retained after loading.
    pub fn load_reference(
        &self,
        fetcher: &HttpFetcher,
        pack: &PackRef,
        manifest: &VerifiedManifest,
    ) -> Result<ReferenceLoad, FetchError> {
        let Some(refs) = &self.references else {
            return Ok(ReferenceLoad::Skipped);
        };
        let _loader = refs.loading.lock().unwrap_or_else(PoisonError::into_inner);
        let root = *manifest.lcas_root.as_bytes();
        if hash_of(&pack.bao_root) != Some(root)
            || pack.size != manifest.lcas_len
            || pack.pack_id != manifest.pack_id
        {
            return Err(PackError::Mismatch("custody pack").into());
        }
        let (needy, known) = {
            let held = refs.held();
            let same = held.iter().filter(|r| r.pack == root);
            let needy = same.clone().find(|r| r.needy()).map(|r| r.module.clone());
            let known: HashSet<_> = same.map(|r| r.module.clone()).collect();
            (needy, known)
        };
        let suitable: Vec<_> = manifest
            .modules
            .iter()
            .filter(|m| {
                let raw: u64 = m.files.iter().map(|f| f.raw_len).sum();
                let wire: u64 = m.files.iter().map(|f| f.stored_len).sum();
                raw <= MAX_REFERENCE_BYTES
                    && wire <= MAX_REFERENCE_BYTES
                    && match &needy {
                        Some(name) => *name == m.name,
                        None => !known.contains(m.name.as_str()),
                    }
            })
            .collect();
        if suitable.is_empty() {
            return Ok(ReferenceLoad::Skipped);
        }
        let Some(i) = self.choose(suitable.len()) else {
            return Ok(ReferenceLoad::Deferred);
        };
        let module = suitable[i];
        if needy.is_some() && !refs.spend(root, (self.clock)()) {
            return Ok(ReferenceLoad::Deferred);
        }
        let Some(mut reserved) =
            refs.reserve_module(root, &module.name, module.files.len() * SAMPLES)
        else {
            return Ok(ReferenceLoad::Deferred);
        };
        let meta = refs.metadata(fetcher, pack, manifest)?;
        let mut decoder = Unpacker::new(manifest, meta.dictionary.as_ref())?;
        let mut files = Vec::new();
        for entries in module.storage_groups() {
            let leader = &entries[0];
            let range = fetcher
                .fetch_ranges(&pack.r2_url, &meta.tree, &[leader.stored_range()])?
                .pop()
                .ok_or(PackError::NotCovered)?;
            let raw = decoder.extract_group(entries, &range)?;
            let local = if !is_presigned_pack(pack)
                && leader.codec != Codec::Raw
                && meta.dictionary.is_none()
                && range.data().len() as u64 <= LOCAL_WIRE
                && entries.iter().map(|f| f.raw_len).sum::<u64>() <= LOCAL_RAW
            {
                Some(Arc::new((
                    range,
                    Mutex::new(Unpacker::new(manifest, None)?),
                )))
            } else {
                None
            };
            let group: Arc<[FileEntry]> = entries.into();
            for (idx, entry) in entries.iter().enumerate() {
                let source = ResampleSource::new(group.clone(), idx, local.clone())?;
                let Some(samples) = self.samples(
                    &mut reserved,
                    entry,
                    raw.get(idx).ok_or(PackError::NotCovered)?,
                ) else {
                    return Ok(ReferenceLoad::Deferred);
                };
                files.push(ReferenceFile {
                    source,
                    samples: Mutex::new(samples),
                });
            }
        }
        let mut held = refs.held();
        if let Some(pos) = held
            .iter()
            .position(|r| r.pack == root && r.module == module.name)
            .or_else(|| {
                (held.iter().filter(|r| r.pack == root).count() >= REFERENCES_PER_PACK)
                    .then(|| held.iter().position(|r| r.pack == root))
                    .flatten()
            })
        {
            held.remove(pos);
        }
        debug_assert!(held.len() < MAX_REFS);
        held.push(Arc::new(Reference {
            pack: root,
            module: module.name.clone(),
            files,
        }));
        Ok(ReferenceLoad::Installed)
    }
}

#[cfg(test)]
pub(super) fn test_reference(scheduler: &Scheduler, exhausted: bool) {
    use pmev_cas::packfile::FileKind;
    let refs = scheduler.references.as_ref().unwrap();
    let large = vec![5; 2 << 20];
    let small = vec![7; 128];
    let make = |kind, raw: &[u8], stored_len| FileEntry {
        kind,
        raw_len: raw.len() as u64,
        hash: blake3::hash(raw),
        codec: Codec::OleanzGroupMember,
        offset: 0,
        stored_len,
        target_base_addr: 0,
    };
    let mut leader = make(FileKind::Olean, &small, 2 << 20);
    leader.codec = Codec::OleanzS11;
    let group: Arc<[FileEntry]> = vec![leader, make(FileKind::OleanServer, &large, 0)].into();
    let files = [small, large]
        .iter()
        .enumerate()
        .map(|(i, raw)| ReferenceFile {
            source: ResampleSource::new(group.clone(), i, None).unwrap(),
            samples: Mutex::new(if exhausted && i == 1 {
                vec![]
            } else {
                scheduler
                    .samples(&mut refs.pool.reserve(SAMPLES).unwrap(), &group[i], raw)
                    .unwrap()
            }),
        })
        .collect();
    refs.held().push(Arc::new(Reference {
        pack: [1; 32],
        module: "M".into(),
        files,
    }));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;
    #[test]
    fn bounded_concurrent_slices_zero_and_return_on_unwind_and_error() {
        let pool = CustodySlicePool::new(4);
        let barrier = Barrier::new(5);
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    let sample = pool.take(42, &[7; 4096]).unwrap();
                    barrier.wait();
                    barrier.wait();
                    drop(sample);
                });
            }
            barrier.wait();
            assert!(pool.take(0, &[0]).is_none());
            barrier.wait();
        });
        let failed = std::panic::catch_unwind(|| {
            let _sample = pool.take(0, &[23; 4096]).unwrap();
            panic!("interrupted");
        });
        assert!(failed.is_err());
        let fail = || -> Result<(), ()> {
            let _sample = pool.take(0, &[37; 4096]).unwrap();
            Err(())
        };
        assert!(fail().is_err());
        let samples: Vec<_> = (0..4).map(|_| pool.take(1, &[55]).unwrap()).collect();
        for sample in &samples {
            assert_eq!(sample.len, 1);
            assert_eq!(sample.data[0], 55);
            assert!(sample.data[1..].iter().all(|b| *b == 0));
        }
        drop(samples);
        let buffers = pool.buffers.lock().unwrap();
        assert_eq!((buffers.allocated, buffers.free.len()), (4, 4));
    }

    #[test]
    fn saturated_pool_prefers_replicas_and_does_not_partially_evict_on_deferral() {
        use pmev_cas::packfile::FileKind;
        let refs = References::scaled(3);
        let entry = FileEntry {
            kind: FileKind::Olean,
            raw_len: 1,
            hash: blake3::hash(&[7]),
            codec: Codec::Raw,
            offset: 0,
            stored_len: 1,
            target_base_addr: 0,
        };
        for (pack, module) in [(1, "Only"), (2, "First"), (2, "Second")] {
            let samples = refs
                .pool
                .reserve(SAMPLES)
                .unwrap()
                .into_iter()
                .map(|s| s.fill(0, &[7]).unwrap())
                .collect();
            refs.held().push(Arc::new(Reference {
                pack: [pack; 32],
                module: module.into(),
                files: vec![ReferenceFile {
                    source: ResampleSource::new(vec![entry.clone()].into(), 0, None).unwrap(),
                    samples: Mutex::new(samples),
                }],
            }));
        }
        let reader = refs.held()[1].clone();
        assert!(refs.reserve_module([3; 32], "Large", 3 * SAMPLES).is_none());
        assert_eq!(refs.held().len(), 3);
        assert_eq!(refs.pool.available(), 0);
        let batch = refs.reserve_module([3; 32], "Small", SAMPLES).unwrap();
        let names: Vec<_> = refs.held().iter().map(|r| r.module.clone()).collect();
        assert_eq!(names, ["Only", "First"]);
        assert_eq!(refs.pool.available(), 0);
        drop(reader);
        drop(batch);
        assert_eq!(refs.pool.available(), SAMPLES);
    }

    #[test]
    fn rolling_refill_budget_is_per_pack() {
        let refs = References::default();
        for n in 0..BURST {
            assert!(refs.spend([1; 32], n as u64));
        }
        assert!(!refs.spend([1; 32], WINDOW - 1));
        assert!(refs.spend([2; 32], 1));
        assert!(refs.spend([1; 32], WINDOW));
        assert!(!refs.spend([1; 32], WINDOW));
    }
}
