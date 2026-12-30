use super::*;
use pmev_cas::packfile::Codec;
use pmev_cas::r2_fetcher::is_presigned_pack;

const MAX_METADATA: u64 = 16 * MIB;
// Retain a small public compressed span for local bursts. This is stricter
// than the 1 MiB wire ceiling. Large or private refills are background-only.
const LOCAL_WIRE: u64 = 128 << 10;

impl References {
    // The loader is serialized. Select only unpinned references while
    // holding the list lock, so no new reader can pin a victim before drop.
    pub(super) fn reserve_module(
        &self,
        root: Root,
        name: &str,
        needed: usize,
    ) -> Option<Vec<Sample>> {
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
