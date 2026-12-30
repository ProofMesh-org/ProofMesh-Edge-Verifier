use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use super::{Receipt, ReceiptSigner, SignedReceipt, SignerError};

const MAX_SIDECAR_BYTES: u64 = 65_536;
static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

impl ReceiptSigner {
    /// Store a receipt atomically and read it back. Replaces an earlier sidecar of
    /// the same request.
    pub fn persist(&self, signed: &SignedReceipt) -> Result<(), SignerError> {
        if !self.verify(signed) {
            return Err(SignerError::Corrupt("mac does not verify"));
        }
        let receipt = parse_payload(signed)?;
        let mut bytes = serde_json::to_vec(signed)
            .map_err(|err| SignerError::Io("serialize signed receipt", err.into()))?;
        bytes.push(b'\n');
        if bytes.len() as u64 > MAX_SIDECAR_BYTES {
            return Err(SignerError::Corrupt("sidecar exceeds the size limit"));
        }
        self.create_dir()?;
        let path = self.sidecar_path(&receipt.request_id);
        write_atomically(&path, &bytes)?;
        if read_sidecar(&path)?.as_deref() != Some(&bytes[..]) {
            return Err(SignerError::Corrupt(
                "read back differs from what was written",
            ));
        }
        Ok(())
    }

    /// Load the stored receipt of a settled job. The MAC is checked over the stored
    /// payload bytes and the content must equal the verdict on record.
    pub fn load(&self, expected: &Receipt) -> Result<Option<SignedReceipt>, SignerError> {
        let Some(bytes) = read_sidecar(&self.sidecar_path(&expected.request_id))? else {
            return Ok(None);
        };
        let signed: SignedReceipt =
            serde_json::from_slice(&bytes).map_err(|_| SignerError::Corrupt("not valid JSON"))?;
        if !self.verify(&signed) {
            return Err(SignerError::Corrupt("mac does not verify"));
        }
        if parse_payload(&signed)? != *expected {
            return Err(SignerError::Corrupt("differs from the recorded verdict"));
        }
        Ok(Some(signed))
    }

    /// Delete the sidecar of a pruned job. A missing file is not an error.
    pub fn remove(&self, request_id: &str) -> Result<(), SignerError> {
        match fs::remove_file(self.sidecar_path(request_id)) {
            Err(err) if err.kind() != io::ErrorKind::NotFound => {
                Err(SignerError::Io("remove signed receipt", err))
            }
            _ => Ok(()),
        }
    }

    pub(super) fn sidecar_path(&self, request_id: &str) -> PathBuf {
        let name = hex::encode(Sha256::digest(request_id.as_bytes()));
        self.dir.join(format!("{name}.json"))
    }

    fn create_dir(&self) -> Result<(), SignerError> {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(&self.dir)
            .map_err(|err| SignerError::Io("create receipt directory", err))?;
        let meta = fs::symlink_metadata(&self.dir)
            .map_err(|err| SignerError::Io("inspect receipt directory", err))?;
        if !meta.is_dir() {
            return Err(SignerError::Corrupt("receipt directory is a link"));
        }
        Ok(())
    }
}

fn parse_payload(signed: &SignedReceipt) -> Result<Receipt, SignerError> {
    let receipt: Receipt = serde_json::from_str(&signed.payload)
        .map_err(|_| SignerError::Corrupt("payload is not a receipt"))?;
    receipt.validate().map_err(SignerError::InvalidReceipt)?;
    Ok(receipt)
}

fn read_sidecar(path: &Path) -> Result<Option<Vec<u8>>, SignerError> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    // Elsewhere there is no O_NOFOLLOW, so look at the entry itself first.
    #[cfg(not(unix))]
    if fs::symlink_metadata(path).is_ok_and(|meta| !meta.is_file()) {
        return Err(SignerError::Corrupt("sidecar is not a regular file"));
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        #[cfg(unix)]
        Err(err) if err.raw_os_error() == Some(libc::ELOOP) => {
            return Err(SignerError::Corrupt("sidecar is a symbolic link"));
        }
        Err(err) => return Err(SignerError::Io("open signed receipt", err)),
    };
    let meta = file
        .metadata()
        .map_err(|err| SignerError::Io("inspect signed receipt", err))?;
    if !meta.is_file() {
        return Err(SignerError::Corrupt("sidecar is not a regular file"));
    }
    let mut bytes = Vec::new();
    file.take(MAX_SIDECAR_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|err| SignerError::Io("read signed receipt", err))?;
    if bytes.len() as u64 > MAX_SIDECAR_BYTES {
        return Err(SignerError::Corrupt("sidecar exceeds the size limit"));
    }
    Ok(Some(bytes))
}

fn write_atomically(path: &Path, bytes: &[u8]) -> Result<(), SignerError> {
    let (temp, mut file) = create_temp(path)?;
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    if let Err(err) = written.and_then(|()| fs::rename(&temp, path)) {
        let _ = fs::remove_file(&temp);
        return Err(SignerError::Io("write signed receipt", err));
    }
    // The rename is durable only once the directory is.
    #[cfg(unix)]
    if let Some(dir) = path.parent() {
        File::open(dir)
            .and_then(|dir| dir.sync_all())
            .map_err(|err| SignerError::Io("sync receipt directory", err))?;
    }
    Ok(())
}

fn create_temp(path: &Path) -> Result<(PathBuf, File), SignerError> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("receipt");
    let pid = std::process::id();
    let mut retries = 32u32;
    loop {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        let temp = path.with_file_name(format!(".{name}.tmp-{pid}-{nanos}-{seq}"));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        match options.open(&temp) {
            Ok(file) => return Ok((temp, file)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists && retries > 0 => retries -= 1,
            Err(err) => return Err(SignerError::Io("create temporary receipt", err)),
        }
    }
}
