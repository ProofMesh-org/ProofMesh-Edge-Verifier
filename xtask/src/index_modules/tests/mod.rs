use super::cli::{resolve_r2_url, run};
use super::manifest::{
    open_toc_envelope, ParsedManifest, BASE_WINDOW, FILE_RECORD, MAX_GROUP_RAW_LEN, PAGE,
    TOC_DOMAIN, TOC_MAGIC,
};
use super::*;
use ed25519_dalek::{Signer, SigningKey};
use std::path::PathBuf;
use tempfile::TempDir;

const TC: &str = "leanprover/lean4:v4.36.0";

fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn pub_hex(key: &SigningKey) -> String {
    hex::encode(key.verifying_key().to_bytes())
}

fn write_trust_root(dir: &Path, base: &[&SigningKey], ext: &[&SigningKey]) -> PathBuf {
    let doc = serde_json::json!({
        "version": 1,
        "base_keys": base.iter().map(|k| pub_hex(k)).collect::<Vec<_>>(),
        "base_threshold": 1,
        "extension_keys": ext.iter().map(|k| pub_hex(k)).collect::<Vec<_>>(),
        "extension_threshold": 1,
    });
    let path = dir.join("trust_root.json");
    fs::write(&path, serde_json::to_vec_pretty(&doc).unwrap()).unwrap();
    path
}

struct TestFileSpec {
    kind: FileKind,
    raw_len: u64,
    hash: [u8; 32],
    base_addr: u64,
}

struct TestModSpec<'a> {
    name: &'a str,
    layout: ModuleLayout,
    files: Vec<TestFileSpec>,
}

fn build_signed_ltoc(
    pack_id: &str,
    toolchain: &str,
    epoch: u64,
    lcas_root: [u8; 32],
    modules: &[TestModSpec<'_>],
    signers: &[&SigningKey],
) -> Vec<u8> {
    let mut next_offset = 0u64;
    let mut encoded_mods = Vec::new();
    for m in modules {
        let mut m_files = Vec::new();
        for f in &m.files {
            let offset = next_offset;
            let stored_len = f.raw_len; // Codec::Raw
            next_offset = (offset + stored_len).next_multiple_of(PAGE);
            m_files.push((f, offset, stored_len));
        }
        encoded_mods.push((m, m_files));
    }
    let lcas_len = next_offset;

    let mut body = Vec::new();
    for label in [pack_id, toolchain] {
        body.push(label.len() as u8);
        body.extend_from_slice(label.as_bytes());
    }
    body.extend_from_slice(&epoch.to_le_bytes());
    body.extend_from_slice(&lcas_len.to_le_bytes());
    body.extend_from_slice(&lcas_root);
    body.push(0); // no dictionary
    body.extend_from_slice(&(encoded_mods.len() as u32).to_le_bytes());
    for (m, files) in encoded_mods {
        body.extend_from_slice(&(m.name.len() as u16).to_le_bytes());
        body.extend_from_slice(m.name.as_bytes());
        body.push(match m.layout {
            ModuleLayout::Plain => 0,
            ModuleLayout::WithSidecars => 1,
        });
        body.push(files.len() as u8);
        for (f, offset, stored_len) in files {
            body.push(match f.kind {
                FileKind::Olean => 0,
                FileKind::OleanServer => 1,
                FileKind::OleanPrivate => 2,
                FileKind::Ir => 3,
                FileKind::IrSig => 4,
            });
            body.push(0); // Codec::Raw
            body.extend_from_slice(&offset.to_le_bytes());
            body.extend_from_slice(&stored_len.to_le_bytes());
            body.extend_from_slice(&f.raw_len.to_le_bytes());
            body.extend_from_slice(&f.hash);
            body.extend_from_slice(&f.base_addr.to_le_bytes());
        }
    }

    let message = [TOC_DOMAIN, &body].concat();
    let mut out = Vec::new();
    out.extend_from_slice(&TOC_MAGIC);
    out.extend_from_slice(&(signers.len() as u16).to_le_bytes());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    for key in signers {
        out.extend_from_slice(&key.verifying_key().to_bytes());
        out.extend_from_slice(&key.sign(&message).to_bytes());
    }
    out.extend_from_slice(&body);
    out
}

// Keep the original index_modules::tests::* paths for test filters.
include!("manifests.rs");
include!("indexing.rs");
include!("rejections.rs");
