//! Load the configured trust root and track its in-memory or persisted state.

use super::{TrustRootLedger, TrustRootLedgerError, TrustStore};
use pmev_cas::packfile::{TrustRoot, TrustRootSpec, BASE_NAMESPACES};
use serde::Deserialize;
use std::collections::BTreeSet;
use std::path::Path;

pub(super) const MAX_TRUST_FILE_BYTES: u64 = 256 * 1024;

/// Same shape as `pack_trust_root` in the configuration of a node. Public keys only.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustFile {
    version: u64,
    base_keys: Vec<String>,
    base_threshold: u8,
    #[serde(default)]
    extension_keys: Vec<String>,
    extension_threshold: u8,
    #[serde(default)]
    reserved_namespaces: Vec<String>,
}

fn public_key(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut key = [0; 32];
    for (byte, pair) in key.iter_mut().zip(text.as_bytes().chunks(2)) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(key)
}

pub(in crate::edge_api) fn read_trust_root(path: &Path) -> Result<TrustStore, &'static str> {
    let size = std::fs::metadata(path).map_err(|_| "cannot be read")?.len();
    if size > MAX_TRUST_FILE_BYTES {
        return Err("is too large");
    }
    let text = std::fs::read(path).map_err(|_| "cannot be read")?;
    let file: TrustFile =
        serde_json::from_slice(&text).map_err(|_| "is not valid JSON of the expected shape")?;
    let keys = |keys: &[String]| -> Option<Vec<_>> { keys.iter().map(|k| public_key(k)).collect() };
    let mut reserved: BTreeSet<String> = BASE_NAMESPACES.iter().map(|n| (*n).into()).collect();
    reserved.extend(file.reserved_namespaces);
    let root = TrustRoot::new(TrustRootSpec {
        version: file.version,
        base_keys: keys(&file.base_keys).ok_or("contains an invalid key")?,
        base_threshold: file.base_threshold,
        extension_keys: keys(&file.extension_keys).ok_or("contains an invalid key")?,
        extension_threshold: file.extension_threshold,
        reserved_namespaces: reserved.into_iter().collect(),
    })
    .map_err(|_| "is not a valid trust root")?;
    Ok(TrustStore::new(root))
}

pub(super) enum TrustState {
    InMemory(TrustStore),
    Persisted(TrustRootLedger),
}

impl TrustState {
    pub(super) fn store(&self) -> &TrustStore {
        match self {
            Self::InMemory(store) => store,
            Self::Persisted(ledger) => ledger.store(),
        }
    }

    pub(super) fn version(&self) -> u64 {
        self.store().root().version()
    }

    pub(super) fn apply_rotation(&mut self, signed: &[u8]) -> Result<u64, TrustRootLedgerError> {
        match self {
            Self::InMemory(store) => {
                store.rotate(signed)?;
                Ok(store.root().version())
            }
            Self::Persisted(ledger) => ledger.apply_rotation(signed),
        }
    }
}
