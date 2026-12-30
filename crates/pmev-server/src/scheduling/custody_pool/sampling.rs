use super::*;
use pmev_scheduler::custody::SLICE_LEN;

impl Default for CustodySlicePool {
    fn default() -> Self {
        Self {
            buffers: Mutex::default(),
            capacity: 8192,
        }
    }
}

impl CustodySlicePool {
    #[cfg(test)]
    pub(super) fn new(capacity: usize) -> Arc<Self> {
        Arc::new(Self {
            buffers: Mutex::default(),
            capacity,
        })
    }
    pub(super) fn available(&self) -> usize {
        let state = self.buffers.lock().unwrap_or_else(PoisonError::into_inner);
        self.capacity - state.allocated + state.free.len()
    }

    // Claim the entire batch under one lock. The vacant samples are RAII
    // guards too, so partial fetches, entropy failures and unwinds return them.
    pub(super) fn reserve(self: &Arc<Self>, count: usize) -> Option<Vec<Sample>> {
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
    pub(super) fn take(self: &Arc<Self>, word: u64, bytes: &[u8]) -> Option<Sample> {
        self.reserve(1)?.pop()?.fill(word, bytes)
    }
}

impl Sample {
    pub(super) fn fill(mut self, word: u64, bytes: &[u8]) -> Option<Self> {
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

impl Scheduler {
    pub(super) fn choose(&self, n: usize) -> Option<usize> {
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

    pub(super) fn samples(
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
}
