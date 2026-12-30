//! Create, recover or open a sealed append pack.

use super::file::{check_file, WriteState};
use super::index::{load_sealed_index, scan_pmpl_frames, PackIndex};
use super::{AppendPackError, OleanzAppendPack, PackLimits, Result};
use crate::packfile::open_no_follow;
use blake3::Hash;
use std::fs::{File, OpenOptions};
use std::io;
use std::path::Path;
use std::sync::{Mutex, RwLock};

impl OleanzAppendPack {
    /// Exclusively create a new pack. Never overwrite or repair an existing path.
    pub fn create(path: impl AsRef<Path>, limits: PackLimits) -> Result<Self> {
        let path = path.as_ref();
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(path)?;
        Self::writer(path, file, limits.bounded(), false)
    }

    /// Resume an owned local file after an interrupted write. This may remove a
    /// partial frame or incomplete footer. Never use on downloaded data.
    pub fn recover_local(path: impl AsRef<Path>, limits: PackLimits) -> Result<Self> {
        let path = path.as_ref();
        Self::writer(path, open_no_follow(path, true)?, limits.bounded(), true)
    }

    fn writer(path: &Path, file: File, limits: PackLimits, recover: bool) -> Result<Self> {
        fs4::FileExt::try_lock(&file).map_err(io::Error::other)?;
        let mut writer = WriteState {
            file,
            write_offset: 0,
        };
        let file = &writer.file;
        let idx = if recover {
            let len = check_file(path, file, None)?;
            if load_sealed_index(file, len, PackLimits::default(), None).is_ok() {
                return Err(AppendPackError::PackSealed);
            }
            let (idx, end) = scan_pmpl_frames(file, len, limits)?;
            check_file(path, file, Some(len))?;
            if end < len {
                file.set_len(end)?;
                file.sync_data()?;
            }
            writer.write_offset = end;
            idx
        } else {
            check_file(path, file, Some(0))?;
            PackIndex::default()
        };
        Ok(Self {
            path: path.into(),
            read_file: file.try_clone()?,
            writer: Some(Mutex::new(writer)),
            index: RwLock::new(idx),
            limits,
        })
    }

    /// Strict sealed open for local data. Never scans a valid prefix on error.
    pub fn open_readonly(path: impl AsRef<Path>, limits: PackLimits) -> Result<Self> {
        Self::open(path.as_ref(), limits.bounded(), None)
    }

    /// Additionally check an independently trusted BLAKE3 of PMIX || PMAPTRL1
    /// (including both little-endian trailer fields). This binds the index only.
    pub fn open_verified(
        path: impl AsRef<Path>,
        limits: PackLimits,
        expected: Hash,
    ) -> Result<Self> {
        Self::open(path.as_ref(), limits.bounded(), Some(expected))
    }

    fn open(path: &Path, limits: PackLimits, expected: Option<Hash>) -> Result<Self> {
        let read_file = open_no_follow(path, false)?;
        let len = check_file(path, &read_file, None)?;
        let idx = load_sealed_index(&read_file, len, limits, expected)?;
        check_file(path, &read_file, Some(len))?;
        Ok(Self {
            path: path.into(),
            read_file,
            writer: None,
            index: RwLock::new(idx),
            limits,
        })
    }
}
