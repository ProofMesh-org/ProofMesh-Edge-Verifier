use super::Vault;
use pmev_store::StoreError;
use std::collections::HashSet;
use std::fs;
use std::io;
use std::time::{Duration, SystemTime};

/// Keep settled certificates for debugging unless the vault is over budget.
pub(super) const KEEP: Duration = Duration::from_secs(30 * 60);
/// Evict oldest first above 512 MiB. Active uploads and pending reviews always win.
const MAX_VAULT_BYTES: u64 = 512 << 20;
/// Minimum age before an unwanted file becomes eligible for LRU eviction.
pub(super) const MIN_INFLIGHT_GRACE: Duration = Duration::from_secs(120);

impl Vault {
    /// The wanted snapshot can exclude files from eviction, but only a fresh
    /// lookup bracketed by the upload generation checks can authorize deletion.
    pub(in crate::edge_api) fn sweep(
        &self,
        wanted: &HashSet<String>,
        now: SystemTime,
        is_needed: impl FnMut(&str) -> Result<bool, StoreError>,
    ) -> io::Result<usize> {
        self.sweep_with_cap(wanted, now, MAX_VAULT_BYTES, is_needed)
    }

    pub(super) fn sweep_with_cap(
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
}
