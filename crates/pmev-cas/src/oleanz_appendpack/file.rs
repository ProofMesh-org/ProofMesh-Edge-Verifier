//! Positioned reads, file identity checks and exclusive writer lifetime.

use std::fs::File;
use std::io::{self, Seek, SeekFrom, Write};
use std::path::Path;

use super::{AppendPackError, Result};

const MAX_PACK_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Safe positioned exact read (`pread` on Unix, `seek_read` on Windows, zero `unsafe`).
#[cfg(unix)]
pub(super) fn read_exact_at(file: &File, offset: u64, buf: &mut [u8]) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    let mut done = 0usize;
    while done < buf.len() {
        let pos = offset
            .checked_add(done as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "read offset overflow"))?;
        let n = file.read_at(&mut buf[done..], pos)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF during positioned read",
            ));
        }
        done += n;
    }
    Ok(())
}

/// Safe positioned exact read (`seek_read` on Windows, zero `unsafe`).
#[cfg(windows)]
pub(super) fn read_exact_at(file: &File, offset: u64, buf: &mut [u8]) -> io::Result<()> {
    use std::os::windows::fs::FileExt;
    let mut done = 0usize;
    while done < buf.len() {
        let pos = offset
            .checked_add(done as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "read offset overflow"))?;
        let n = file.seek_read(&mut buf[done..], pos)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF during positioned read",
            ));
        }
        done += n;
    }
    Ok(())
}

pub(super) fn buffer<T>(capacity: usize) -> Result<Vec<T>> {
    let mut out = Vec::new();
    out.try_reserve_exact(capacity).map_err(io::Error::other)?;
    Ok(out)
}

pub(super) fn read_bytes(file: &File, offset: u64, len: usize) -> Result<Vec<u8>> {
    let mut bytes = buffer(len)?;
    bytes.resize(len, 0);
    read_exact_at(file, offset, &mut bytes)?;
    Ok(bytes)
}

pub(super) struct WriteState {
    pub(super) file: File,
    pub(super) write_offset: u64,
}

impl Drop for WriteState {
    fn drop(&mut self) {
        // A concurrently spawned child can hold a duplicate until exec.
        // Closing our descriptors alone would leave the writer lock held.
        let _ = fs4::FileExt::unlock(&self.file);
    }
}

impl WriteState {
    pub(super) fn append(&mut self, path: &Path, first: &[u8], second: &[u8]) -> Result<u64> {
        let end = self
            .write_offset
            .checked_add(first.len() as u64)
            .and_then(|v| v.checked_add(second.len() as u64))
            .filter(|v| *v <= MAX_PACK_BYTES)
            .ok_or(AppendPackError::InvalidMetadata("pack exceeds size limit"))?;
        self.append_with(path, end, |file| {
            file.write_all(first)?;
            file.write_all(second)
        })
    }

    pub(super) fn append_with(
        &mut self,
        path: &Path,
        end: u64,
        write: impl FnOnce(&mut File) -> io::Result<()>,
    ) -> Result<u64> {
        let offset = self.write_offset;
        check_file(path, &self.file, Some(offset))?;
        self.file.seek(SeekFrom::Start(offset))?;
        let result = (|| {
            write(&mut self.file)?;
            self.file.flush()?;
            check_file(path, &self.file, Some(end))
        })();
        if let Err(error) = result {
            // Only undo growth within this append on the same named file.
            // Preserve the original error even if rollback also fails.
            if check_file(path, &self.file, None).is_ok_and(|len| offset < len && len <= end) {
                let _ = self.file.set_len(offset);
                let _ = self.file.seek(SeekFrom::Start(offset));
            }
            return Err(error);
        }
        self.write_offset = end;
        Ok(offset)
    }
}

pub(super) fn check_file(path: &Path, file: &File, expected_len: Option<u64>) -> Result<u64> {
    let handle = file.metadata()?;
    let named = std::fs::symlink_metadata(path)?;
    #[cfg(unix)]
    let same = {
        use std::os::unix::fs::MetadataExt;
        (handle.dev(), handle.ino()) == (named.dev(), named.ino())
    };
    #[cfg(not(unix))]
    let same = handle.created()? == named.created()?;
    if !same
        || !handle.is_file()
        || !named.is_file()
        || expected_len.is_some_and(|n| n != handle.len() || n != named.len())
    {
        return Err(AppendPackError::InvalidMetadata("pack replaced or resized"));
    }
    if handle.len() > MAX_PACK_BYTES {
        return Err(AppendPackError::FrameTooLarge {
            len: handle.len(),
            limit: MAX_PACK_BYTES,
        });
    }
    Ok(handle.len())
}
