//! Cold entries hold the smallest Bao-aligned span covering one PMOZ frame.
//! The signed manifest and authenticated outboard live in LocalStore's existing
//! metadata cache. Neither a filename nor a read-only bit authenticates bytes.
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::SystemTime;

use crate::bao_verify::{Outboard, VerifiedRange, GROUP_LEN};
use crate::local_store::{ensure_dir, has_other_links, hex_name, remove, sync_dir, StoreError};
use crate::packfile::{open_no_follow, FileEntry, VerifiedManifest, MAX_GROUP_RAW_LEN};
use blake3::Hash;

const MAX_SPAN: u64 = MAX_GROUP_RAW_LEN + 2 * GROUP_LEN as u64;
const MAX_ENTRIES: usize = 131_072;

/// Signed pack identity, physical range and ordered member descriptors.
/// Private grants never alias entries saved for public distribution.
pub(crate) fn key(manifest: &VerifiedManifest, private: bool, group: &[FileEntry]) -> Hash {
    let mut h = blake3::Hasher::new();
    h.update(b"pmev-cold-bao-v1\n");
    h.update(manifest.lcas_root.as_bytes());
    h.update(&manifest.lcas_len.to_le_bytes());
    h.update(&manifest.epoch.to_le_bytes());
    h.update(manifest.pack_id.as_bytes());
    h.update(&[0]);
    h.update(manifest.toolchain.as_bytes());
    h.update(&[0, private as u8, group.len() as u8]);
    for entry in group {
        h.update(&[entry.kind as u8, entry.codec as u8]);
        h.update(&entry.offset.to_le_bytes());
        h.update(&entry.stored_len.to_le_bytes());
        h.update(&entry.raw_len.to_le_bytes());
        h.update(&entry.target_base_addr.to_le_bytes());
        h.update(entry.hash.as_bytes());
    }
    h.finalize()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ColdUsage {
    pub capacity: u64,
    pub used: u64,
    pub frames: usize,
}

struct Entry {
    len: u64,
    tick: u64,
    pins: usize,
    corrupt: bool,
}

#[derive(Default)]
struct State {
    used: u64,
    tick: u64,
    entries: HashMap<Hash, Entry>,
    idle: BTreeSet<(u64, [u8; 32])>,
    pending: HashSet<Hash>,
}

impl State {
    fn insert(&mut self, key: Hash, len: u64) {
        self.tick += 1;
        self.idle.insert((self.tick, *key.as_bytes()));
        self.entries.insert(
            key,
            Entry {
                len,
                tick: self.tick,
                pins: 0,
                corrupt: false,
            },
        );
    }
}

pub(crate) struct ColdTier {
    dir: PathBuf,
    capacity: u64,
    state: Mutex<State>,
}

impl ColdTier {
    pub(crate) fn open(root: &Path, capacity: u64) -> Result<Self, StoreError> {
        let dir = root.join(".cold");
        ensure_dir(&dir)?;
        let mut found = Vec::new();
        for item in fs::read_dir(&dir)? {
            let item = item?;
            if !item.file_type()?.is_file() {
                continue;
            }
            let name = item.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if name.strip_suffix(".tmp").and_then(hex_name).is_some() {
                remove(&item.path())?;
                continue;
            }
            let Some(key) = name.strip_suffix(".pmoz").and_then(hex_name) else {
                continue;
            };
            let meta = item.metadata()?;
            if !meta.permissions().readonly()
                || !(1..=MAX_SPAN).contains(&meta.len())
                || found.len() >= MAX_ENTRIES
            {
                if !has_other_links(&meta) {
                    remove(&item.path())?;
                }
                continue;
            }
            found.push((
                meta.modified().unwrap_or(SystemTime::UNIX_EPOCH),
                key,
                meta.len(),
            ));
        }
        found.sort_unstable_by_key(|v| v.0);
        let mut state = State::default();
        for (_, key, len) in found {
            state.used += len;
            state.insert(key, len);
        }
        let cold = Self {
            dir,
            capacity,
            state: Mutex::new(state),
        };
        cold.shrink_to(capacity);
        Ok(cold)
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn path(&self, key: Hash) -> PathBuf {
        self.dir.join(format!("{}.pmoz", key.to_hex()))
    }

    pub(crate) fn usage(&self) -> ColdUsage {
        let state = self.lock();
        ColdUsage {
            capacity: self.capacity,
            used: state.used,
            frames: state.entries.len(),
        }
    }

    fn discard(&self, state: &mut State, key: Hash) -> bool {
        let entry = &state.entries[&key];
        debug_assert_eq!(entry.pins, 0);
        let path = self.path(key);
        if !fs::symlink_metadata(&self.dir).is_ok_and(|m| m.is_dir())
            || fs::symlink_metadata(&path).is_ok_and(|m| !m.is_file() || has_other_links(&m))
            || remove(&path).is_err()
        {
            return false;
        }
        state.used -= entry.len;
        state.idle.remove(&(entry.tick, *key.as_bytes()));
        state.entries.remove(&key);
        true
    }

    fn evict(&self, state: &mut State, target: u64, slots: usize) {
        let mut cursor = 0;
        while state.used > target || state.entries.len() + state.pending.len() > MAX_ENTRIES - slots
        {
            let Some(&(tick, bytes)) = state.idle.range((cursor, [0; 32])..).next() else {
                break;
            };
            cursor = tick + 1;
            self.discard(state, Hash::from_bytes(bytes));
        }
    }

    pub(crate) fn shrink_to(&self, target: u64) -> u64 {
        let mut state = self.lock();
        self.evict(&mut state, target, 0);
        state.used
    }

    /// Only the fetcher can publish, and only from a verified transport span.
    pub(crate) fn put(&self, key: Hash, bytes: &[u8]) -> io::Result<()> {
        let len = bytes.len() as u64;
        if !(1..=MAX_SPAN.min(self.capacity)).contains(&len) {
            return Ok(());
        }
        {
            let mut state = self.lock();
            if state.entries.contains_key(&key) || state.pending.contains(&key) {
                return Ok(());
            }
            self.evict(&mut state, self.capacity - len, 1);
            if state.used > self.capacity - len
                || state.entries.len() + state.pending.len() >= MAX_ENTRIES
            {
                return Ok(());
            }
            state.pending.insert(key);
            state.used += len;
        }
        let tmp = self.dir.join(format!("{}.tmp", key.to_hex()));
        let mut reservation = Reservation {
            tier: self,
            key,
            len,
            tmp: None,
        };
        if !fs::symlink_metadata(&self.dir)?.is_dir() {
            return Err(io::Error::other("invalid cold directory"));
        }
        let mut file = OpenOptions::new().create_new(true).write(true).open(&tmp)?;
        reservation.tmp = Some(&tmp);
        file.write_all(bytes)?;
        let mut permissions = file.metadata()?.permissions();
        permissions.set_readonly(true);
        file.set_permissions(permissions)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, self.path(key))?;
        reservation.tmp = None;
        let mut state = self.lock();
        state.insert(key, len);
        state.pending.remove(&key);
        reservation.len = 0;
        drop(state);
        sync_dir(&self.dir)
    }

    pub(crate) fn pin(&self, key: Hash) -> Option<ColdPin<'_>> {
        let mut state = self.lock();
        let entry = state.entries.get_mut(&key)?;
        if entry.corrupt {
            return None;
        }
        entry.pins += 1;
        let tick = entry.tick;
        state.idle.remove(&(tick, *key.as_bytes()));
        Some(ColdPin { tier: self, key })
    }
}

struct Reservation<'a> {
    tier: &'a ColdTier,
    key: Hash,
    len: u64,
    tmp: Option<&'a Path>,
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        if self.len != 0 {
            if let Some(path) = self.tmp {
                let _ = remove(path);
            }
            let mut state = self.tier.lock();
            state.pending.remove(&self.key);
            state.used -= self.len;
        }
    }
}

pub(crate) struct ColdPin<'a> {
    tier: &'a ColdTier,
    key: Hash,
}

impl ColdPin<'_> {
    pub(crate) fn read(&self, outboard: &Outboard, leader: &FileEntry) -> Option<VerifiedRange> {
        let span = outboard.align(leader.stored_range()).ok()?;
        let len = span.end - span.start;
        if self.tier.lock().entries[&self.key].len != len
            || !fs::symlink_metadata(&self.tier.dir).ok()?.is_dir()
        {
            return None;
        }
        let mut file = open_no_follow(&self.tier.path(self.key), false).ok()?;
        let meta = file.metadata().ok()?;
        if !meta.is_file() || !meta.permissions().readonly() || meta.len() != len {
            return None;
        }
        let mut data = vec![0; len as usize];
        file.read_exact(&mut data).ok()?;
        if file.read(&mut [0]).ok()? != 0 {
            return None;
        }
        outboard.verify_range(span.start, data).ok()
    }

    pub(crate) fn invalidate(&self) {
        if let Some(entry) = self.tier.lock().entries.get_mut(&self.key) {
            entry.corrupt = true;
        }
    }
}

impl Drop for ColdPin<'_> {
    fn drop(&mut self) {
        let mut state = self.tier.lock();
        state.tick += 1;
        let tick = state.tick;
        let Some(entry) = state.entries.get_mut(&self.key) else {
            return;
        };
        entry.pins -= 1;
        if entry.pins == 0 {
            entry.tick = tick;
            let corrupt = entry.corrupt;
            state.idle.insert((tick, *self.key.as_bytes()));
            if corrupt {
                self.tier.discard(&mut state, self.key);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eviction_skips_active_readers_and_defers_scrubbing_until_last_drop() {
        let dir = tempfile::tempdir().unwrap();
        let tier = ColdTier::open(dir.path(), 8).unwrap();
        let [a, b, c] = [1, 2, 3].map(|v| blake3::hash(&[v]));
        tier.put(a, b"aaaa").unwrap();
        tier.put(b, b"bbbb").unwrap();
        let first = tier.pin(a).unwrap();
        let second = tier.pin(a).unwrap();
        std::thread::scope(|scope| {
            scope.spawn(|| tier.put(c, b"cccc").unwrap());
        });
        assert!(tier.pin(b).is_none());
        assert!(tier.pin(c).is_some());
        assert_eq!(tier.shrink_to(0), 4);
        first.invalidate();
        drop(first);
        assert!(tier.path(a).exists());
        assert!(tier.pin(a).is_none());
        drop(second);
        assert_eq!(tier.usage().used, 0);
        assert!(!tier.path(a).exists());
    }

    #[test]
    fn crash_leftovers_and_publish_failure_never_expose_partial_frames() {
        let dir = tempfile::tempdir().unwrap();
        let tier = ColdTier::open(dir.path(), 32).unwrap();
        let key = blake3::hash(b"frame");
        let tmp = tier.dir.join(format!("{}.tmp", key.to_hex()));
        fs::create_dir(tier.path(key)).unwrap();
        assert!(tier.put(key, b"frame").is_err());
        assert!(!tmp.exists());
        assert_eq!(tier.usage().used, 0);
        assert!(tier.pin(key).is_none());
        fs::remove_dir(tier.path(key)).unwrap();
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| tier.put(key, b"frame").unwrap());
            }
        });
        assert_eq!(tier.usage().used, 5);
        fs::write(&tmp, b"partial").unwrap();
        drop(tier);
        let tier = ColdTier::open(dir.path(), 32).unwrap();
        assert!(!tmp.exists());
        assert_eq!(fs::read(tier.path(key)).unwrap(), b"frame");
        assert_eq!(tier.usage().frames, 1);
        drop(tier);
        assert_eq!(ColdTier::open(dir.path(), 4).unwrap().usage().used, 0);
    }

    #[cfg(unix)]
    #[test]
    fn refuses_cold_directory_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join(".cold")).unwrap();
        assert!(matches!(
            ColdTier::open(dir.path(), 100),
            Err(StoreError::UnsafeLayout(_))
        ));
    }
}
