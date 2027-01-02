//! Read-only preflight for separate public delta and complete pack directories.
//! The approved fingerprint commits to the trust document, ordered indexes,
//! signed manifests and every published sidecar. Bao roots bind the payloads.
mod files;
mod packs;
mod updates;

use super::{signing::Document, TrustStore, MAX_TRUST_ROOT_LEN};
use blake3::{Hash, Hasher};
use packs::{Catalog, Format};
use std::path::Path;

/// Only static diagnostics can reach the command line.
type Result<T> = std::result::Result<T, &'static str>;

fn ensure(condition: bool, code: &'static str) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(code)
    }
}

fn bind(h: &mut Hasher, data: &[u8]) {
    h.update(&(data.len() as u64).to_le_bytes());
    h.update(data);
}

/// Facts about the checked snapshot, never an authorization to deploy.
pub struct Report {
    pub fingerprint: Hash,
    pub rollback_epoch: u64,
    pub base_epoch: u64,
    pub target_epoch: u64,
    pub rollback_files: u64,
    pub checked_packs: usize,
    pub delta_groups: usize,
    pub delta_bytes: u64,
}

/// Read three independently signed releases and a separate delta namespace.
/// Use an independently provisioned current trust root. A first inspection
/// cannot prove completeness without a previously approved fingerprint.
pub fn audit(
    root: &Path,
    v1: &Path,
    base: &Path,
    target: &Path,
    deltas: &Path,
    expected: Option<Hash>,
) -> Result<Report> {
    let bytes = files::read(root, MAX_TRUST_ROOT_LEN as u64)?;
    let trust = TrustStore::new(
        Document::decode(&bytes)
            .and_then(|d| d.open_current_root())
            .map_err(|_| "invalid trust document")?,
    );
    let mut fingerprint = Hasher::new_derive_key("pmev offline delta inventory v1");
    bind(&mut fingerprint, &bytes);

    // Do not retain the first v1 catalog as a substitute for a rollback.
    let initial = Catalog::open(v1, &trust, Format::Legacy)?;
    let baseline = initial.identity;
    let rollback_epoch = initial.epoch;
    let rollback_files = initial.files;
    let legacy_packs = initial.packs.len();
    let toolchain = initial.toolchain.clone();
    initial.verify_files()?;
    drop(initial);
    let old = Catalog::open(base, &trust, Format::S11)?;
    let new = Catalog::open(target, &trust, Format::S11)?;
    ensure(
        old.toolchain == toolchain && new.toolchain == toolchain,
        "toolchain mismatch",
    )?;
    ensure(
        old.epoch < new.epoch && rollback_epoch < new.epoch,
        "invalid generation order",
    )?;
    for id in [baseline, old.identity, new.identity] {
        bind(&mut fingerprint, id.as_bytes());
    }
    old.verify_files()?;
    let checked_packs = legacy_packs + old.packs.len() + new.packs.len();
    let mut updates = updates::Updates::open(deltas, &old, &trust)?;
    new.verify_with(|module, group, pack, span| {
        updates.check(module, group, pack, span, &mut fingerprint)
    })?;
    let (delta_groups, delta_bytes) = updates.finish()?;
    let fingerprint = fingerprint.finalize();
    if let Some(wanted) = expected {
        ensure(wanted == fingerprint, "inventory fingerprint mismatch")?;
    }

    // Reopen the original index, signatures and all content without relying
    // on anything cached while verifying the newer generations.
    let restored = Catalog::open(v1, &trust, Format::Legacy)?;
    ensure(restored.identity == baseline, "rollback release changed")?;
    restored.verify_files()?;
    Ok(Report {
        fingerprint,
        rollback_epoch,
        base_epoch: old.epoch,
        target_epoch: new.epoch,
        rollback_files,
        checked_packs,
        delta_groups,
        delta_bytes,
    })
}

#[cfg(test)]
mod tests;
