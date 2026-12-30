//! Builds, signs and checks base packs. Driven by `deploy/scripts/cook_base_pack.py`.
//!
//! ```text
//! pmev-pack build [--codec s11|s4|off] OUT PREFIX TOOLCHAIN EPOCH LEVEL RAW_LIMIT JOBS [KEY_FILE...] < modules
//! pmev-pack root OUT.draft VERSION BASE_THRESHOLD EXTENSION_THRESHOLD base=KEY... [extension=KEY...] [reserve=NAME...]
//! pmev-pack show PATH
//! pmev-pack sign [--yes] KEY_FILE OUT_DIR PATH
//! pmev-pack message OUT DRAFT
//! pmev-pack attach OUT_DIR DRAFT PUBLIC_KEY SIGNATURE
//! pmev-pack merge OUT_DIR TRUST_ROOT PART_DIR...
//! pmev-pack unpack PACKS OUT THRESHOLD PUBLIC_KEY...
//! pmev-pack delta OUT TRUST_ROOT BASE.ltoc TARGET.ltoc LEVEL KEY_FILE...
//! pmev-pack public KEY_FILE
//! ```
//!
//! Releases are signed in steps, so that no machine ever holds two private keys. `build` without
//! keys writes `NAME.draft` files, which no worker accepts. Each holder runs `sign`, which shows
//! what is about to be signed and writes `NAME.part`. `merge` combines the parts and writes `NAME`
//! only if every signature belongs to TRUST_ROOT and the threshold is met. Trust roots go through
//! the same steps; for the first one, TRUST_ROOT is `-`. PATH is one file, or a directory of drafts.
//! `message` and `attach` serve signers that keep the key in hardware (plain Ed25519).
//!
//! `build` with keys signs at once. That is for local tests only.
//!
//! Each input line of `build` is tab separated: a module name, then the paths of all its relocated
//! files. Modules are packed in import order, up to RAW_LIMIT uncompressed bytes per pack. Every
//! pack becomes `ID.lcas`, `ID.obao` and `ID.ltoc` (or `ID.ltoc.draft`); `packs.tsv` lists them.
//!
//! `unpack` repeats offline what a worker does after downloading: it checks signatures, the bao
//! tree and every content hash. PACKS/packs.tsv stands in for the values sent by the server.
//!
//! A key file holds the 32-byte Ed25519 seed as 64 hex digits, alone or in the format written by
//! `xtask release keygen`.
#![forbid(unsafe_code)]

mod build;
mod extract;
mod signing;

use std::error::Error;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

use blake3::Hash;
use ed25519_dalek::SigningKey;

use build::build;
use extract::{delta, unpack};
use signing::{attach, describe, draft_root, load_document, load_documents, merge, sign};

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

const INDEX: &str = "packs.tsv";
const DRAFT: &str = ".draft";
const PART: &str = ".part";
/// First line of the key files written by `xtask release keygen`.
const KEY_HEADER: &str = "pmev-release-key-v1";

fn read_bounded(path: &Path, max: u64) -> Result<Vec<u8>> {
    let name = path.display();
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| file.take(max + 1).read_to_end(&mut bytes))
        .map_err(|e| format!("{name}: {e}"))?;
    if bytes.len() as u64 > max {
        return Err(format!("{name}: larger than {max} bytes").into());
    }
    Ok(bytes)
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .and_then(|mut file| file.write_all(bytes))
        .map_err(|e| format!("{}: {e}", path.display()).into())
}

fn key_bytes(hex: &str) -> Result<[u8; 32]> {
    // Never echo the input: it may be a private key.
    Ok(*Hash::from_hex(hex.trim())
        .map_err(|_| "a key must be 64 hex digits")?
        .as_bytes())
}

fn signing_key(path: &str) -> Result<SigningKey> {
    let text = String::from_utf8(read_bounded(Path::new(path), 256)?);
    let text = text.map_err(|_| "a key must be 64 hex digits")?;
    let text = text.trim();
    let seed = text.strip_prefix(KEY_HEADER).unwrap_or(text);
    Ok(SigningKey::from_bytes(&key_bytes(seed)?))
}

const USAGE: &str = "usage:
  pmev-pack build [--codec s11|s4|off] OUT PREFIX TOOLCHAIN EPOCH LEVEL RAW_LIMIT JOBS [KEY_FILE...] < modules
  pmev-pack root OUT.draft VERSION BASE_THRESHOLD EXTENSION_THRESHOLD base=KEY...
            [extension=KEY...] [reserve=NAME...]
  pmev-pack show PATH
  pmev-pack sign [--yes] KEY_FILE OUT_DIR PATH
  pmev-pack message OUT DRAFT
  pmev-pack attach OUT_DIR DRAFT PUBLIC_KEY SIGNATURE
  pmev-pack merge OUT_DIR TRUST_ROOT|- PART_DIR...
  pmev-pack unpack PACKS OUT THRESHOLD PUBLIC_KEY...
  pmev-pack delta OUT TRUST_ROOT BASE.ltoc TARGET.ltoc LEVEL KEY_FILE...
  pmev-pack public KEY_FILE";

fn main() -> Result<()> {
    run(&std::env::args().skip(1).collect::<Vec<_>>())
}

fn run(args: &[String]) -> Result<()> {
    match args.split_first() {
        Some((command, rest)) if command == "build" => build(rest),
        Some((command, rest)) if command == "delta" => delta(rest),
        Some((command, rest)) if command == "unpack" => unpack(rest),
        Some((command, rest)) if command == "root" => draft_root(rest),
        Some((command, rest)) if command == "sign" => sign(rest),
        Some((command, rest)) if command == "attach" => attach(rest),
        Some((command, rest)) if command == "merge" => merge(rest),
        Some((command, [path])) if command == "show" => {
            print!("{}", describe(&load_documents(Path::new(path), DRAFT)?));
            Ok(())
        }
        Some((command, [out, draft])) if command == "message" => {
            let (_, document) = load_document(Path::new(draft))?;
            write_new(Path::new(out), &document.signing_bytes())
        }
        Some((command, [key])) if command == "public" => {
            let public = signing_key(key)?.verifying_key().to_bytes();
            println!("{}", Hash::from_bytes(public));
            Ok(())
        }
        _ => Err(USAGE.into()),
    }
}

#[cfg(test)]
mod tests;
