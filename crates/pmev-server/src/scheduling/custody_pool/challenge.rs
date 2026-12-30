use super::*;

impl Scheduler {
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

    pub(in crate::scheduling) fn challenge(
        &self,
        worker_id: &str,
        now: u64,
    ) -> Option<CustodyChallenge> {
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
}
