//! Read immutable release snapshots only. Never open a name derived from a
//! manifest before allowing just one portable filename component.
use super::{ensure, Result};
use crate::packfile::open_no_follow;
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

fn parents(path: &Path) -> Result<()> {
    ensure(
        !path.components().any(|c| c == Component::ParentDir),
        "parent traversal",
    )?;
    for parent in path
        .ancestors()
        .skip(1)
        .filter(|p| !p.as_os_str().is_empty())
    {
        let meta = fs::symlink_metadata(parent).map_err(|_| "missing directory")?;
        ensure(meta.is_dir(), "unsafe directory")?;
    }
    Ok(())
}

pub(super) fn file(path: &Path, limit: u64) -> Result<(File, u64)> {
    parents(path)?;
    let prior = fs::symlink_metadata(path).map_err(|_| "missing file")?;
    ensure(prior.is_file(), "not a regular file")?;
    let f = open_no_follow(path, false).map_err(|_| "unsafe input")?;
    let meta = f.metadata().map_err(|_| "file metadata")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure(
            meta.nlink() == 1 && (prior.dev(), prior.ino()) == (meta.dev(), meta.ino()),
            "linked or substituted file",
        )?;
    }
    ensure(meta.len() <= limit, "oversized input")?;
    Ok((f, meta.len()))
}

pub(super) fn read(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let (f, len) = file(path, limit)?;
    let mut bytes = Vec::new();
    f.take(len + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "read failure")?;
    ensure(bytes.len() as u64 == len, "changing input")?;
    Ok(bytes)
}

pub(super) struct Directory {
    pub path: PathBuf,
    pub names: BTreeSet<String>,
}

impl Directory {
    pub fn open(path: &Path, limit: usize) -> Result<Self> {
        // A trailing slash or "/." can make lstat follow the final symlink.
        let path: PathBuf = path.components().collect();
        parents(&path)?;
        ensure(
            fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir()),
            "unsafe directory",
        )?;
        let path = path.canonicalize().map_err(|_| "missing directory")?;
        let mut names = BTreeSet::new();
        for entry in fs::read_dir(&path).map_err(|_| "unreadable directory")? {
            let entry = entry.map_err(|_| "directory entry")?;
            ensure(
                entry.file_type().is_ok_and(|t| t.is_file()),
                "unexpected file type",
            )?;
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| "bad filename")?;
            ensure(
                names.len() < limit && name.len() <= 160 && names.insert(name),
                "invalid inventory",
            )?;
        }
        Ok(Self { path, names })
    }

    pub fn take(&mut self, name: &str) -> Result<PathBuf> {
        ensure(self.names.remove(name), "missing release object")?;
        Ok(self.path.join(name))
    }

    pub fn finish(self) -> Result<()> {
        ensure(self.names.is_empty(), "unlisted release objects")
    }
}
