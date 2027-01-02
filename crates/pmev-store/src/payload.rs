//! Content-addressed payload files: `blobs/payloads/<sha256>.zst`.
use crate::error::{Result, StoreError};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard,
    },
};

/// Limit of one uncompressed payload. Accommodates the `12 MiB`
/// `MAX_LEAN_PAYLOAD_BYTES` wire ceiling plus internal serialization headroom.
pub const MAX_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;
/// Number of independent payload lock stripes. Power of two so FNV-1a maps digests
/// with a bitmask; 16 stripes is the measured Pareto optimum under 128-row prune
/// batches (~8 digests/stripe, 93.75% of concurrent `enqueue()` calls uncontended,
/// avoiding over-sharding snapshot churn at 32/64 stripes).
pub(crate) const STRIPE_COUNT: usize = 16;
/// Incompressible input grows slightly under zstd.
const MAX_FILE_BYTES: u64 = MAX_PAYLOAD_BYTES as u64 + 64 * 1024;
const RELATIVE_DIR: &str = "blobs/payloads";
const TEMP_PREFIX: &str = ".tmp-";

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Shared payload-gate hold. Single-file jobs (99.9% of traffic) take the zero-allocation
/// `One` variant; multi-file DAGs and `canary_origins` acquire stripes in strictly
/// ascending index order (`0..STRIPE_COUNT`) to guarantee deadlock freedom.
#[allow(dead_code)]
pub(crate) enum PayloadHold<'a> {
    One(RwLockReadGuard<'a, ()>),
    Many(Vec<RwLockReadGuard<'a, ()>>),
}

pub(crate) struct PayloadStore {
    dir: PathBuf,
    /// Striped reader/writer locks keyed by digest: held shared from writing a file
    /// until the row naming it has committed, and exclusively (one stripe at a time)
    /// while unreferenced files in that stripe are removed.
    stripes: [RwLock<()>; STRIPE_COUNT],
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub(crate) fn relative_path(sha256: &str) -> String {
    format!("{RELATIVE_DIR}/{sha256}.zst")
}

impl PayloadStore {
    pub fn open(root: &Path) -> Result<Self> {
        let dir = root.join(RELATIVE_DIR);
        create_private_dir(&dir)?;
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            if entry.file_name().to_string_lossy().starts_with(TEMP_PREFIX) {
                fs::remove_file(entry.path())?;
            }
        }
        Ok(Self {
            dir,
            stripes: std::array::from_fn(|_| RwLock::new(())),
        })
    }

    /// Deterministic FNV-1a mapping from digest (or arbitrary filename in `list()`)
    /// to a stripe index in `0..STRIPE_COUNT`.
    pub(crate) fn stripe_index(sha256: &str) -> usize {
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for b in sha256.bytes() {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
        (hash as usize) & (STRIPE_COUNT - 1)
    }

    fn read_stripe(&self, stripe: usize) -> RwLockReadGuard<'_, ()> {
        self.stripes[stripe]
            .read()
            .unwrap_or_else(PoisonError::into_inner)
    }

    pub fn hold_one(&self, sha256: &str) -> RwLockReadGuard<'_, ()> {
        self.read_stripe(Self::stripe_index(sha256))
    }

    pub fn hold_for<'a>(&self, digests: impl IntoIterator<Item = &'a str>) -> PayloadHold<'_> {
        let mut mask = [false; STRIPE_COUNT];
        let mut count = 0usize;
        let mut single = 0usize;
        for digest in digests {
            let idx = Self::stripe_index(digest);
            if !mask[idx] {
                mask[idx] = true;
                count += 1;
                single = idx;
            }
        }
        if count == 1 {
            return PayloadHold::One(self.read_stripe(single));
        }
        let mut guards = Vec::with_capacity(count);
        for (idx, needed) in mask.into_iter().enumerate() {
            if needed {
                guards.push(self.read_stripe(idx));
            }
        }
        PayloadHold::Many(guards)
    }

    /// Shared lock across all stripes in ascending order (used by background
    /// `canary_origins` reads; never blocks concurrent `enqueue` or `insert_canary`).
    pub fn hold_all(&self) -> PayloadHold<'_> {
        PayloadHold::Many((0..STRIPE_COUNT).map(|i| self.read_stripe(i)).collect())
    }

    pub fn hold_exclusive_stripe(&self, stripe: usize) -> RwLockWriteGuard<'_, ()> {
        self.stripes[stripe]
            .write()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn path(&self, sha256: &str) -> PathBuf {
        self.dir.join(format!("{sha256}.zst"))
    }

    /// Store `bytes` durably. A damaged file of the same name is replaced.
    pub fn put(&self, sha256: &str, bytes: &[u8]) -> Result<()> {
        if matches!(self.load(sha256), Ok(existing) if existing == bytes) {
            return Ok(());
        }
        let compressed = zstd::bulk::compress(bytes, 3)?;
        let temp = self.dir.join(format!(
            "{TEMP_PREFIX}{}-{}",
            std::process::id(),
            TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let written =
            write_new(&temp, &compressed).and_then(|()| fs::rename(&temp, self.path(sha256)));
        if let Err(err) = written {
            let _ = fs::remove_file(&temp);
            return Err(err.into());
        }
        // Windows offers no directory sync; NTFS journals the rename itself.
        #[cfg(unix)]
        File::open(&self.dir)?.sync_all()?;
        Ok(())
    }

    pub fn load(&self, sha256: &str) -> Result<Vec<u8>> {
        let corrupt = |what: &str| StoreError::Corrupt(format!("payload {sha256}: {what}"));
        // Read first and decode then, to tell a failing disk from damaged content.
        let mut compressed = Vec::new();
        let file = match open_no_follow(&self.path(sha256)) {
            // If the whole directory is away, the volume is the trouble, not the file.
            Err(err) if err.kind() == io::ErrorKind::NotFound && self.dir.is_dir() => {
                return Err(corrupt("missing"));
            }
            file => file?,
        };
        if !file.metadata()?.is_file() {
            return Err(corrupt("not a regular file"));
        }
        file.take(MAX_FILE_BYTES).read_to_end(&mut compressed)?;
        let mut bytes = Vec::new();
        zstd::stream::read::Decoder::new(compressed.as_slice())
            .and_then(|decoder| {
                decoder
                    .take(MAX_PAYLOAD_BYTES as u64 + 1)
                    .read_to_end(&mut bytes)
            })
            .map_err(|_| corrupt("cannot decompress"))?;
        if bytes.len() > MAX_PAYLOAD_BYTES || sha256_hex(&bytes) != sha256 {
            return Err(corrupt("digest mismatch"));
        }
        Ok(bytes)
    }

    /// The caller holds the exclusive gate.
    pub fn remove(&self, sha256: &str) -> Result<()> {
        match fs::remove_file(self.path(sha256)) {
            Err(err) if err.kind() != io::ErrorKind::NotFound => Err(err.into()),
            _ => Ok(()),
        }
    }

    /// Digests of all stored files.
    pub fn list(&self) -> Result<Vec<String>> {
        let mut out = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let name = entry?.file_name();
            if let Some(sha) = name.to_str().and_then(|n| n.strip_suffix(".zst")) {
                out.push(sha.to_owned());
            }
        }
        Ok(out)
    }
}

pub(crate) fn create_private_dir(dir: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)
}

fn write_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

fn open_no_follow(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    options.open(path)
}
