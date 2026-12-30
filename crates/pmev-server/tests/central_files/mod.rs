//! The files of a central review as an operator would lay them out: a Lean installation
//! reduced to its programs and `Init`, both kernels, signed manifests and the JSON file
//! that names them all.

use ed25519_dalek::SigningKey;
use pmev_cas::packfile::{
    sign_manifest, Codec, FileEntry, FileKind, Manifest, ModuleEntry, ModuleLayout,
};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

const MIB: u64 = 1 << 20;

/// A path from the environment. Missing tools must never look like success.
pub fn setting(name: &str) -> PathBuf {
    std::env::var_os(name).expect(name).into()
}

pub fn sha256(path: &Path) -> String {
    let mut hasher = Sha256::new();
    let mut file = File::open(path).unwrap();
    io::copy(&mut file, &mut hasher).unwrap();
    hex::encode(hasher.finalize())
}

/// Files below `root` by relative path with `/`, sorted, matching `statement_compiler::walk`
/// (does not follow symlinked directories).
fn files(root: &Path) -> Vec<(String, PathBuf)> {
    let mut found = Vec::new();
    let mut open = vec![(String::new(), root.to_owned())];
    while let Some((prefix, dir)) = open.pop() {
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let kind = entry.file_type().unwrap();
            let name = format!("{prefix}{}", entry.file_name().to_str().unwrap());
            if kind.is_dir() && !kind.is_symlink() {
                open.push((format!("{name}/"), path));
            } else {
                found.push((name, path));
            }
        }
    }
    found.sort();
    found
}

fn is_native(relative: &str) -> bool {
    let lowered = relative.to_ascii_lowercase();
    let name = lowered.rsplit('/').next().unwrap_or(&lowered);
    lowered.starts_with("bin/")
        || [".exe", ".dll", ".so", ".dylib"]
            .iter()
            .any(|end| name.ends_with(end))
        || name.contains(".so.")
}

fn copy(from: &Path, to: &Path) {
    fs::create_dir_all(to.parent().unwrap()).unwrap();
    fs::copy(from, to).unwrap();
}

include!("install.rs");
include!("mathlib.rs");
