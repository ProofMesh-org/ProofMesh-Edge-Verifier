//! Attachments of accepted results, named by the SHA-256 of their content.

use super::upload::StoredPart;
use pmev_store::StoreError;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

/// Keep settled certificates for debugging unless the vault is over budget.
const KEEP: Duration = Duration::from_secs(30 * 60);
/// Evict oldest first above 512 MiB. Active uploads and pending reviews always win.
const MAX_VAULT_BYTES: u64 = 512 << 20;
/// Minimum age before an unwanted file becomes eligible for LRU eviction.
const MIN_INFLIGHT_GRACE: Duration = Duration::from_secs(120);

#[derive(Debug, Default)]
struct InflightState {
    active: HashMap<String, usize>,
    generation: u64,
}

#[derive(Debug, Clone)]
pub struct Vault {
    dir: PathBuf,
    inflight: Arc<Mutex<InflightState>>,
}

/// RAII guard pinning an uploaded certificate digest as in-flight between
/// [`Vault::keep_guarded`] and `store.submit`, preventing concurrent failed-submission
/// cleanup from deleting a file needed by another active upload.
pub(super) struct VaultHold {
    vault: Vault,
    sha256: String,
}

impl VaultHold {
    pub(super) fn into_sha256(self) -> String {
        let sha256 = self.sha256.clone();
        drop(self);
        sha256
    }
}

impl Drop for VaultHold {
    fn drop(&mut self) {
        let mut state = self
            .vault
            .inflight
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = state.active.get_mut(&self.sha256) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                state.active.remove(&self.sha256);
            }
        }
    }
}

impl Vault {
    pub fn open(dir: PathBuf) -> io::Result<Self> {
        fs::create_dir_all(&dir)?;
        Ok(Self {
            dir,
            inflight: Arc::new(Mutex::new(InflightState::default())),
        })
    }

    fn path(&self, sha256: &str) -> Option<PathBuf> {
        pmev_contract::pm_v1::is_valid_sha256_hex(sha256).then(|| self.dir.join(sha256))
    }

    /// Persist a verified attachment and hold an in-flight pin on `sha256` until the
    /// caller commits or discards it.
    pub(super) fn keep_guarded(&self, part: StoredPart, sha256: &str) -> io::Result<VaultHold> {
        if self.path(sha256).is_none() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let hold = {
            let mut state = self.inflight.lock().unwrap_or_else(PoisonError::into_inner);
            state.generation = state.generation.wrapping_add(1);
            *state.active.entry(sha256.to_owned()).or_default() += 1;
            VaultHold {
                vault: self.clone(),
                sha256: sha256.to_owned(),
            }
        };
        self.keep(part, sha256)?;
        Ok(hold)
    }

    /// Remove `sha256` during a sweep or after a failed submit when no concurrent upload
    /// holds it and `is_needed()` reports no unsettled lease referencing it.
    pub(super) fn remove_if_unused<E>(
        &self,
        sha256: &str,
        is_needed: impl FnOnce() -> Result<bool, E>,
    ) -> Result<bool, E> {
        let Some(path) = self.path(sha256) else {
            return Ok(false);
        };
        let gen_before = {
            let state = self.inflight.lock().unwrap_or_else(PoisonError::into_inner);
            if state.active.contains_key(sha256) {
                return Ok(false);
            }
            state.generation
        };
        if is_needed()? {
            return Ok(false);
        }
        let state = self.inflight.lock().unwrap_or_else(PoisonError::into_inner);
        if state.active.contains_key(sha256) || state.generation != gen_before {
            return Ok(false);
        }
        // A new keep_guarded must not pin and persist between the check and unlink.
        let removed = fs::remove_file(path).is_ok();
        drop(state);
        Ok(removed)
    }

    /// Keep a verified attachment. The digest was checked while receiving it.
    pub(super) fn keep(&self, part: StoredPart, sha256: &str) -> io::Result<()> {
        let path = self.path(sha256).ok_or(io::ErrorKind::InvalidInput)?;
        if let Err(failed) = part.file.persist(&path) {
            #[cfg(not(windows))]
            return Err(failed.error);
            // Windows may refuse replacement during another read. Reuse only
            // a regular file whose actual bytes equal this checked upload.
            #[cfg(windows)]
            {
                use sha2::{Digest, Sha256};
                use std::io::Read;
                let existing = open_checked(&path, true)?;
                let len = failed.file.as_file().metadata()?.len();
                if existing.metadata()?.len() != len {
                    return Err(failed.error);
                }
                let mut digest = Sha256::new();
                if io::copy(&mut (&existing).take(len.saturating_add(1)), &mut digest)? != len
                    || hex::encode(digest.finalize()) != sha256
                {
                    return Err(failed.error);
                }
                existing.set_modified(SystemTime::now())?;
            }
        }
        #[cfg(unix)]
        File::open(&self.dir)?.sync_all()?;
        Ok(())
    }

    /// Open an attachment for the central review. The bytes were written by this
    /// process, but the reader must hash what it checks again.
    pub fn read(&self, sha256: &str) -> io::Result<File> {
        let path = self.path(sha256).ok_or(io::ErrorKind::InvalidInput)?;
        open_regular(&path)
    }

    /// The wanted snapshot can exclude files from eviction, but only a fresh
    /// lookup bracketed by the upload generation checks can authorize deletion.
    pub(super) fn sweep(
        &self,
        wanted: &HashSet<String>,
        now: SystemTime,
        is_needed: impl FnMut(&str) -> Result<bool, StoreError>,
    ) -> io::Result<usize> {
        self.sweep_with_cap(wanted, now, MAX_VAULT_BYTES, is_needed)
    }

    fn sweep_with_cap(
        &self,
        wanted: &HashSet<String>,
        now: SystemTime,
        max_bytes: u64,
        mut is_needed: impl FnMut(&str) -> Result<bool, StoreError>,
    ) -> io::Result<usize> {
        let mut removed = 0;
        let mut total_bytes: u64 = 0;
        let mut candidates = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str().filter(|n| self.path(n).is_some()) else {
                continue;
            };
            let meta = entry.metadata()?;
            let len = meta.len();
            total_bytes = total_bytes.saturating_add(len);
            let age = now.duration_since(meta.modified()?).unwrap_or_default();
            if !wanted.contains(name) && age >= MIN_INFLIGHT_GRACE {
                candidates.push((age, len, name.to_owned()));
            }
        }
        candidates.sort_unstable_by_key(|(age, _, _)| std::cmp::Reverse(*age));
        for (age, len, name) in candidates {
            if age <= KEEP && total_bytes <= max_bytes {
                break;
            }
            // Both expiry and LRU eviction fail closed on a lookup error.
            if matches!(self.remove_if_unused(&name, || is_needed(&name)), Ok(true)) {
                total_bytes = total_bytes.saturating_sub(len);
                removed += 1;
            }
        }
        Ok(removed)
    }

    pub fn directory(&self) -> &Path {
        &self.dir
    }
}

/// Open a file for reading that is neither a link nor a device.
pub(super) fn open_regular(path: &Path) -> io::Result<File> {
    open_checked(path, false)
}

fn open_checked(path: &Path, _refresh_mtime: bool) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
        if _refresh_mtime {
            // GENERIC_READ | FILE_WRITE_ATTRIBUTES, without allowing data writes.
            options.access_mode(0x8000_0000 | 0x0100);
        }
    }
    let file = options.open(path)?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if file.metadata()?.file_attributes() & 0x0400 != 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
    }
    if !file.metadata()?.is_file() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sweeping_spares_recent_wanted_and_foreign_files() {
        let dir = tempfile::tempdir().unwrap();
        let vault = Vault::open(dir.path().to_owned()).unwrap();
        let (old, wanted) = ("a".repeat(64), "b".repeat(64));
        for name in [old.as_str(), wanted.as_str(), "other"] {
            fs::write(dir.path().join(name), b"x").unwrap();
        }
        let wanted_set = HashSet::from([wanted.clone()]);
        assert_eq!(
            vault
                .sweep(&wanted_set, SystemTime::now(), |_| Ok(false))
                .unwrap(),
            0
        );
        let later = SystemTime::now() + KEEP + Duration::from_secs(60);
        assert_eq!(vault.sweep(&wanted_set, later, |_| Ok(false)).unwrap(), 1);
        assert!(vault.read(&old).is_err() && vault.read(&wanted).is_ok());
        assert!(dir.path().join("other").exists());
        assert!(vault.read("../other").is_err());
    }

    #[test]
    fn sweeping_enforces_lru_cap_for_unwanted_files() {
        let dir = tempfile::tempdir().unwrap();
        let vault = Vault::open(dir.path().to_owned()).unwrap();
        let (a, b, c) = ("1".repeat(64), "2".repeat(64), "3".repeat(64));
        let now = SystemTime::now();
        for (idx, name) in [a.as_str(), b.as_str(), c.as_str()].iter().enumerate() {
            let p = dir.path().join(name);
            fs::write(&p, vec![0u8; 1024]).unwrap();
            let f = OpenOptions::new().write(true).open(&p).unwrap();
            f.set_modified(now - Duration::from_secs(300 - idx as u64 * 60))
                .unwrap();
        }
        // `a` is oldest (300s), `b` middle (240s), `c` newest (180s), all within KEEP=30m.
        // Cap 2048 B with `c` wanted: must evict oldest unwanted `a` only.
        let wanted = HashSet::from([c.clone()]);
        assert_eq!(
            vault
                .sweep_with_cap(&wanted, now, 2048, |_| Ok(false))
                .unwrap(),
            1
        );
        assert!(vault.read(&a).is_err());
        assert!(vault.read(&b).is_ok());
        assert!(vault.read(&c).is_ok());
    }

    #[test]
    fn sweeping_spares_inflight_upload_even_when_wanted_exceeds_cap() {
        let dir = tempfile::tempdir().unwrap();
        let vault = Vault::open(dir.path().to_owned()).unwrap();
        let (wanted_big, inflight_fresh, old_settled) =
            ("4".repeat(64), "5".repeat(64), "6".repeat(64));
        let now = SystemTime::now();

        let p_wanted = dir.path().join(&wanted_big);
        fs::write(&p_wanted, vec![0u8; 2048]).unwrap();
        OpenOptions::new()
            .write(true)
            .open(&p_wanted)
            .unwrap()
            .set_modified(now - Duration::from_secs(600))
            .unwrap();

        // Persisted 5ms ago, not yet committed into SQLite `wanted` set.
        let p_inflight = dir.path().join(&inflight_fresh);
        fs::write(&p_inflight, vec![0u8; 1024]).unwrap();
        OpenOptions::new()
            .write(true)
            .open(&p_inflight)
            .unwrap()
            .set_modified(now - Duration::from_millis(5))
            .unwrap();

        // Settled 5 minutes ago (>= MIN_INFLIGHT_GRACE, < KEEP): eligible for LRU cap eviction.
        let p_old = dir.path().join(&old_settled);
        fs::write(&p_old, vec![0u8; 1024]).unwrap();
        OpenOptions::new()
            .write(true)
            .open(&p_old)
            .unwrap()
            .set_modified(now - Duration::from_secs(300))
            .unwrap();

        let wanted = HashSet::from([wanted_big.clone()]);
        // Cap is 1024 B while `wanted_big` alone is 2048 B: must evict `old_settled`,
        // must NEVER evict `wanted_big` or the 5ms-old `inflight_fresh` upload.
        assert_eq!(
            vault
                .sweep_with_cap(&wanted, now, 1024, |_| Ok(false))
                .unwrap(),
            1
        );
        assert!(vault.read(&old_settled).is_err());
        assert!(vault.read(&wanted_big).is_ok());
        assert!(vault.read(&inflight_fresh).is_ok());
    }

    fn pending_upload(dir: &Path, sha: &str) -> (pmev_store::Store, pmev_store::Submission) {
        use pmev_contract::{edge_v2::NatType, tier::MemoryTier};
        use pmev_store::{ClaimFilter, NewJob, Store, Submission, WorkerProfile, WorkerReport};
        let store = Store::open(dir, Default::default()).unwrap();
        let worker = WorkerProfile {
            worker_id: "worker".into(),
            member_id: "member".into(),
            display_name: None,
            memory_tier: MemoryTier::T1_16G,
            total_ram_mb: 16_384,
            sandbox_cap_ram_mb: 8_192,
            zram_cap_mb: 0,
            cpu_logical_cores: 1,
            nat_type: NatType::Cone,
            uplink_kbps: 20_000,
            isp_region_tag: "test".into(),
            iroh_node_id: None,
        };
        let now = crate::now_ms();
        store.register_worker(worker, now).unwrap();
        let payload = serde_json::json!({
            "request": {
                "schema_version": 1, "request_id": "proof", "project_id": "p", "bench_id": "lean4",
                "manifest_version": "m1", "work_id": "w", "work_version": 1, "delivery_id": "d",
                "capability": "lean4:l1", "environment_id": "env-v1",
                "content_sha256": super::super::sha256_hex(b"x"),
            },
            "source": "x", "signatures": ["theorem T : True"], "allowed_imports": [],
            "submitter_member_id": "submitter", "target_module": "T",
        });
        let job = NewJob {
            lane_id: "L1".into(),
            payload: serde_json::from_value(payload).unwrap(),
            request_envelope: None,
            schedule: Default::default(),
        };
        store.enqueue(job, now).unwrap();
        let filter = ClaimFilter {
            lane_id: "L1".into(),
            worker_id: "worker".into(),
            capabilities: vec!["lean4:l1".into()],
            ip_prefix_16: "203.0".into(),
            start_ttl_ms: 30_000,
            trusted: true,
            memory_cap_mb: 8_192,
            request_id: None,
            environment_ids: vec!["env-v1".into()],
        };
        let claimed = store.claim_and_start(filter, 60_000, now).unwrap().unwrap();
        let submission = Submission {
            lease: claimed.lease.lease_ref(),
            worker_id: "worker".into(),
            digest: sha.into(),
            report: WorkerReport::KproofUploaded {
                sha256: sha.into(),
                size_bytes: 5,
            },
        };
        (store, submission)
    }

    #[test]
    fn expiry_and_lru_recheck_replaced_certificates() {
        let dir = tempfile::tempdir().unwrap();
        let vault = Vault::open(dir.path().join("vault")).unwrap();
        let sha = super::super::sha256_hex(b"proof");
        let path = vault.path(&sha).unwrap();
        let upload = || {
            let mut file = tempfile::NamedTempFile::new_in(dir.path()).unwrap();
            std::io::Write::write_all(&mut file, b"proof").unwrap();
            vault
                .keep_guarded(
                    StoredPart {
                        file,
                        head: b"proof".to_vec(),
                    },
                    &sha,
                )
                .unwrap()
        };
        for (age, cap) in [(MIN_INFLIGHT_GRACE, 0), (KEEP, u64::MAX)] {
            let db = tempfile::tempdir().unwrap();
            let (store, submission) = pending_upload(db.path(), &sha);
            let stale = super::super::needed_certificates(&store).unwrap();
            fs::write(&path, b"proof").unwrap();
            let now = SystemTime::now() + age + Duration::from_secs(10);
            let mut hold = None;
            // Pause after selection, with a negative lookup already in flight.
            let removed = vault
                .sweep_with_cap(&stale, now, cap, |name| {
                    assert_eq!(name, sha);
                    let needed = store.certificate_is_needed(name)?;
                    hold = Some(upload());
                    Ok(needed)
                })
                .unwrap();
            assert_eq!(removed, 0);
            assert_eq!(fs::read(&path).unwrap(), b"proof");
            drop(hold.take().unwrap());

            // An upload that committed and released its pin during the lookup
            // can only be detected by the generation change.
            let removed = vault
                .sweep_with_cap(&stale, now, cap, |name| {
                    let needed = store.certificate_is_needed(name)?;
                    let _hold = upload();
                    store.submit(submission.clone(), crate::now_ms())?;
                    Ok(needed)
                })
                .unwrap();
            assert_eq!(removed, 0);
            assert_eq!(fs::read(&path).unwrap(), b"proof");

            // The next sweep still has the old snapshot, but the DB now needs H.
            assert!(store.certificate_is_needed(&sha).unwrap());
            let removed = vault
                .sweep_with_cap(&stale, now, cap, |name| store.certificate_is_needed(name))
                .unwrap();
            assert_eq!(removed, 0);
            assert_eq!(fs::read(&path).unwrap(), b"proof");
        }
    }

    #[test]
    fn failed_expiry_lookup_keeps_bytes_charged_for_lru() {
        let dir = tempfile::tempdir().unwrap();
        let vault = Vault::open(dir.path().to_owned()).unwrap();
        let (expired, recent) = ("a".repeat(64), "b".repeat(64));
        let now = SystemTime::now();
        for (sha, age) in [(&expired, KEEP), (&recent, MIN_INFLIGHT_GRACE)] {
            let file = File::create(dir.path().join(sha)).unwrap();
            file.set_len(10).unwrap();
            file.set_modified(now - age - Duration::from_secs(1))
                .unwrap();
        }
        let removed = vault
            .sweep_with_cap(&HashSet::new(), now, 10, |name| {
                if name == expired {
                    Err(StoreError::Invalid("lookup failed"))
                } else {
                    Ok(false)
                }
            })
            .unwrap();
        assert_eq!(removed, 1);
        assert!(vault.read(&expired).is_ok());
        assert!(vault.read(&recent).is_err());
    }

    #[test]
    fn remove_if_unused_respects_active_holds_and_needed_checks() {
        let dir = tempfile::tempdir().unwrap();
        let staging = tempfile::tempdir().unwrap();
        let vault = Vault::open(dir.path().to_owned()).unwrap();
        let sha = "a".repeat(64);
        let make_part = || {
            let mut file = tempfile::NamedTempFile::new_in(staging.path()).unwrap();
            std::io::Write::write_all(&mut file, b"proof-bytes").unwrap();
            StoredPart {
                file,
                head: b"proof-bytes".to_vec(),
            }
        };

        let hold1 = vault.keep_guarded(make_part(), &sha).unwrap();
        let hold2 = vault.keep_guarded(make_part(), &sha).unwrap();
        assert!(vault.read(&sha).is_ok());

        // While another hold is active, cleanup must spare the file without calling `is_needed`.
        drop(hold1);
        let removed = vault
            .remove_if_unused::<()>(&sha, || {
                panic!("must not query store while hold2 is active")
            })
            .unwrap();
        assert!(!removed);
        assert!(vault.read(&sha).is_ok());

        // Once all holds are dropped, a needed certificate is still spared.
        drop(hold2);
        let removed = vault.remove_if_unused::<()>(&sha, || Ok(true)).unwrap();
        assert!(!removed);
        assert!(vault.read(&sha).is_ok());

        // When no hold is active and store reports unneeded, the orphan is deleted immediately.
        let removed = vault.remove_if_unused::<()>(&sha, || Ok(false)).unwrap();
        assert!(removed);
        assert!(vault.read(&sha).is_err());
    }
}
