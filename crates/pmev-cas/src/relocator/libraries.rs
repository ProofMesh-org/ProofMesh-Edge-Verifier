//! Account for artifacts supplied by the installed toolchain, outside the pack.
//! A normal import can rebase a conflicting region, but Lean's incremental reader
//! rejects overlapping *original* addresses in the snapshot dependency list.

use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use super::{
    parse_header, Header, ADDRESS_LIMIT, FIRST_OBJECT, HEADER_LEN, MAX_PART_BYTES, POOL_END,
    POOL_START, REGION_ALIGN,
};

/// Union of fixed addresses in one or more installations of the same Lean build.
/// Only the headers and lengths are needed. No contents enter the output pack.
#[derive(Default)]
pub struct LibraryReservations {
    pub(super) ranges: Vec<(u64, u64)>,
    version: Option<(u8, [u8; 33], [u8; 40])>,
}

impl LibraryReservations {
    /// Each directory is a local, immutable library tree, e.g. Lean's `lib/lean`.
    /// Reject missing or malformed inputs instead of silently leaving holes.
    pub fn read(roots: &[PathBuf]) -> io::Result<Self> {
        let mut libraries = Self::default();
        for root in roots {
            libraries.scan(root).map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("reserved library {}: {e}", root.display()),
                )
            })?;
        }
        libraries.ranges.sort_unstable();
        // Multiple platform builds may share part or all of their address space.
        let mut merged: Vec<(u64, u64)> = Vec::new();
        for (lo, hi) in libraries.ranges {
            if let Some(last) = merged.last_mut().filter(|last| last.1 >= lo) {
                last.1 = last.1.max(hi);
            } else {
                merged.push((lo, hi));
            }
        }
        libraries.ranges = merged;
        Ok(libraries)
    }

    fn scan(&mut self, root: &Path) -> io::Result<()> {
        let mut dirs = vec![root.to_path_buf()];
        let mut found_olean = false;
        while let Some(dir) = dirs.pop() {
            if !fs::symlink_metadata(&dir)?.is_dir() {
                return Err(io::Error::other(format!(
                    "not a directory: {}",
                    dir.display()
                )));
            }
            for entry in fs::read_dir(dir)? {
                let entry = entry?;
                let kind = entry.file_type()?;
                let path = entry.path();
                if kind.is_symlink() {
                    return Err(io::Error::other(format!(
                        "unexpected symlink: {}",
                        path.display()
                    )));
                }
                if kind.is_dir() {
                    dirs.push(path);
                    continue;
                }
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if ![
                    ".olean",
                    ".olean.server",
                    ".olean.private",
                    ".ir.sig",
                    ".ir",
                ]
                .iter()
                .any(|suffix| name.ends_with(suffix))
                {
                    continue;
                }
                if !kind.is_file() {
                    return Err(io::Error::other(format!("not a file: {}", path.display())));
                }
                self.reserve_file(&path)
                    .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))?;
                found_olean |= name.ends_with(".olean");
            }
        }
        if !found_olean {
            return Err(io::Error::other("no .olean files found"));
        }
        Ok(())
    }

    fn reserve_file(&mut self, path: &Path) -> io::Result<()> {
        let mut file = crate::packfile::open_no_follow(path, false)?;
        let len = file.metadata()?.len();
        let mut bytes = [0; HEADER_LEN];
        file.read_exact(&mut bytes)?;
        let header = parse_header(&bytes, 0).map_err(io::Error::other)?;
        self.check_version(&header)?;
        self.version = Some((header.flags, header.lean_version, header.githash));
        let base = header.base_addr;
        if !(FIRST_OBJECT as u64..=MAX_PART_BYTES as u64).contains(&len)
            || !len.is_multiple_of(8)
            || len > ADDRESS_LIMIT - base
        {
            return Err(io::Error::other("invalid library region length"));
        }
        let end = (base + len).next_multiple_of(REGION_ALIGN);
        if base < POOL_END && end > POOL_START {
            self.ranges.push((base, end));
        }
        Ok(())
    }

    /// Compare a pack input with the libraries whose addresses it must avoid.
    pub fn check_version(&self, part: &Header) -> io::Result<()> {
        if self
            .version
            .is_some_and(|v| v != (part.flags, part.lean_version, part.githash))
        {
            return Err(io::Error::other(
                "Lean version or git hash differs from reserved library, or flags are incompatible",
            ));
        }
        Ok(())
    }

    pub(super) fn overlaps(&self, start: u64, end: u64) -> bool {
        let index = self.ranges.partition_point(|&(_, hi)| hi <= start);
        self.ranges.get(index).is_some_and(|&(lo, _)| lo < end)
    }
}
