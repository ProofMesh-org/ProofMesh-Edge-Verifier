use super::manifest::{open_toc_envelope, ParsedManifest, SignatureRecord};
use super::{read_regular_no_symlink, Result, MAX_KEYS};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::Deserialize;
use std::collections::BTreeSet;
use std::path::Path;

const MAX_NAMESPACES: usize = 32;
const BASE_NAMESPACES: [&str; 5] = ["Init", "Std", "Lean", "Lake", "Mathlib"];
const MAX_TRUST_FILE_BYTES: u64 = 256 * 1024;

// ----------------------------------------------------------------- TrustRoot & .ltoc verifier
// Byte-exact mirror of `crates/pmev-cas/src/packfile.rs` and
// `crates/pmev-server/src/edge_api/packs.rs::read_trust_root`.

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

pub(super) struct VerifiedTrustRoot {
    base: Vec<VerifyingKey>,
    base_threshold: u8,
    extension: Vec<VerifyingKey>,
    extension_threshold: u8,
    reserved_namespaces: Vec<String>,
}

fn decode_key_hex(text: &str) -> Result<[u8; 32]> {
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("trust root contains an invalid public key".into());
    }
    let mut key = [0u8; 32];
    hex::decode_to_slice(text, &mut key)
        .map_err(|_| "trust root contains an invalid public key".to_owned())?;
    Ok(key)
}

fn fold(text: &str) -> String {
    text.chars()
        .flat_map(char::to_uppercase)
        .flat_map(char::to_lowercase)
        .collect()
}

pub(super) fn read_trust_root(path: &Path) -> Result<VerifiedTrustRoot> {
    let bytes = read_regular_no_symlink(path, MAX_TRUST_FILE_BYTES)?;
    let file: TrustFile = serde_json::from_slice(&bytes)
        .map_err(|_| format!("{}: invalid trust root JSON", path.display()))?;
    if file.version == 0 {
        return Err("trust root version must be >= 1".into());
    }
    let total = file.base_keys.len() + file.extension_keys.len();
    if file.base_keys.is_empty() || total > MAX_KEYS {
        return Err("trust root has invalid key count".into());
    }
    if !(1..=file.base_keys.len()).contains(&usize::from(file.base_threshold))
        || !(1..=total).contains(&usize::from(file.extension_threshold))
    {
        return Err("trust root has invalid threshold".into());
    }
    let mut keys: Vec<VerifyingKey> = Vec::with_capacity(total);
    for hex_key in file.base_keys.iter().chain(&file.extension_keys) {
        let raw = decode_key_hex(hex_key)?;
        let key = VerifyingKey::from_bytes(&raw)
            .ok()
            .filter(|k| !k.is_weak())
            .ok_or_else(|| "trust root contains a weak or invalid Ed25519 key".to_owned())?;
        if keys.contains(&key) {
            return Err("trust root contains duplicate public keys".into());
        }
        keys.push(key);
    }
    let mut reserved: BTreeSet<String> = BASE_NAMESPACES.iter().map(|n| (*n).to_owned()).collect();
    reserved.extend(file.reserved_namespaces);
    let reserved_namespaces: Vec<String> = reserved.into_iter().collect();
    let names_ok = reserved_namespaces.len() <= MAX_NAMESPACES
        && reserved_namespaces.iter().all(|name| {
            (1..=64).contains(&name.len())
                && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        });
    if !names_ok {
        return Err("trust root has invalid reserved_namespaces".into());
    }
    let extension = keys.split_off(file.base_keys.len());
    Ok(VerifiedTrustRoot {
        base: keys,
        base_threshold: file.base_threshold,
        extension,
        extension_threshold: file.extension_threshold,
        reserved_namespaces,
    })
}

fn count_valid(keys: &[VerifyingKey], message: &[u8], signatures: &[SignatureRecord]) -> usize {
    keys.iter()
        .filter(|key| {
            signatures.iter().any(|(signer, sig)| {
                signer == key.as_bytes()
                    && key
                        .verify_strict(message, &Signature::from_bytes(sig))
                        .is_ok()
            })
        })
        .count()
}

impl VerifiedTrustRoot {
    fn is_reserved(&self, module: &str) -> bool {
        let first = fold(module.split('.').next().unwrap_or_default());
        self.reserved_namespaces
            .iter()
            .any(|name| fold(name) == first)
    }

    /// Verify Ed25519 signatures, threshold, key scope (D13), and full `.ltoc` invariants (D7).
    pub(super) fn open_manifest(&self, signed: &[u8]) -> Result<ParsedManifest> {
        let (signatures, body, domain, is_v2) = open_toc_envelope(signed)?;
        let message = [domain, body].concat();
        let base_valid = count_valid(&self.base, &message, &signatures);
        let is_base = base_valid >= usize::from(self.base_threshold);
        if !is_base {
            let ext_valid = count_valid(&self.extension, &message, &signatures);
            let total_valid = base_valid + ext_valid;
            let needed = usize::from(self.extension_threshold);
            if total_valid < needed {
                return Err(format!(
                    "untrusted manifest: {total_valid} valid trusted signatures, {needed} required"
                ));
            }
        }
        let manifest = ParsedManifest::decode(body, is_v2)?;
        if !is_base {
            if manifest.epoch == 0 {
                return Err("malformed .ltoc: extension epoch must be positive".into());
            }
            if let Some(m) = manifest.modules.iter().find(|m| self.is_reserved(&m.name)) {
                return Err(format!(
                    "extension signing keys are not allowed to issue reserved namespace module `{}`",
                    m.name
                ));
            }
        }
        Ok(manifest)
    }
}
