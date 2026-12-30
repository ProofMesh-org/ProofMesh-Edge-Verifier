use super::{strategy_b, EdgeEnvironment, PackIndex, PublicScope, Release, Snapshot};
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::Path;
use std::sync::Arc;

pub(super) const LIMIT: u64 = 12 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Journal {
    pub(super) current: Release,
    previous: Option<Release>,
    highest: u64,
    command: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Change {
    Publish(Release),
    Rollback(Rollback),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rollback {
    rollback_from: String,
    rollback_to: String,
}

pub(super) fn read(path: &Path, limit: u64) -> Result<Option<Vec<u8>>, ()> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Ok(m) if m.is_file() => strategy_b::read_regular_bounded(path, limit)
            .map(Some)
            .map_err(|_| ()),
        _ => Err(()),
    }
}

fn commit(folder: &Path, journal: &Journal) -> Result<(), ()> {
    let mut tmp = tempfile::NamedTempFile::new_in(folder).map_err(|_| ())?;
    let bytes = serde_json::to_vec(journal).map_err(|_| ())?;
    if bytes.len() as u64 > 2 * LIMIT + 4096 {
        return Err(());
    }
    tmp.write_all(&bytes).map_err(|_| ())?;
    tmp.as_file().sync_all().map_err(|_| ())?;
    tmp.persist(folder.join("active.json")).map_err(|_| ())?;
    #[cfg(unix)]
    std::fs::File::open(folder)
        .and_then(|dir| dir.sync_all())
        .map_err(|_| ())?;
    Ok(())
}

pub(super) fn activate(
    folder: &Path,
    index: &PackIndex,
    env_id: &str,
    env: &EdgeEnvironment,
    cached: Option<&Arc<Snapshot>>,
    scope: &PublicScope,
) -> Result<Arc<Snapshot>, ()> {
    let active = read(&folder.join("active.json"), 2 * LIMIT + 4096)?;
    let old: Option<Journal> = active
        .as_deref()
        .map(serde_json::from_slice)
        .transpose()
        .map_err(|_| ())?;
    // Losing a journal must not silently reset the epoch watermark.
    if cached.is_some() && old.is_none() {
        return Err(());
    }
    let pending = read(&folder.join("next.json"), LIMIT)?;
    let changed = pending
        .as_deref()
        .map(|b| blake3::hash(b).to_hex().to_string());
    if pending.is_none()
        || old
            .as_ref()
            .is_some_and(|o| Some(&o.command) == changed.as_ref())
    {
        let current = old.ok_or(())?.current;
        if let Some(cached) = cached {
            if cached.trust_version == index.trust_root_version()
                && cached.pack == current.pack
                && cached.manifest_digest == blake3::hash(current.signed_ltoc_b64.as_bytes())
                && current.environment == env_id
            {
                return Ok(cached.clone());
            }
        }
        return current.verify(index, env_id, env, scope);
    }
    let command = changed.ok_or(())?;
    let change: Change = serde_json::from_slice(&pending.ok_or(())?).map_err(|_| ())?;
    let highest = old.as_ref().map_or(0, |journal| journal.highest);
    let (current, rollback) = match change {
        Change::Publish(release) => (release, false),
        Change::Rollback(request) => {
            let journal = old.as_ref().ok_or(())?;
            let previous = journal.previous.as_ref().ok_or(())?;
            if request.rollback_from != journal.current.pack.bao_root
                || request.rollback_to != previous.pack.bao_root
            {
                return Err(());
            }
            (previous.clone(), true)
        }
    };
    let snapshot = current.verify(index, env_id, env, scope)?;
    let epoch = snapshot.manifest.epoch;
    if !rollback && epoch <= highest {
        return Err(());
    }
    if old
        .as_ref()
        .is_some_and(|o| o.current.pack.bao_root == current.pack.bao_root)
    {
        return Err(());
    }
    if index.trust_root_version() != snapshot.trust_version {
        return Err(());
    }
    commit(
        folder,
        &Journal {
            current,
            previous: old.map(|o| o.current),
            highest: highest.max(epoch),
            command,
        },
    )?;
    Ok(snapshot)
}
