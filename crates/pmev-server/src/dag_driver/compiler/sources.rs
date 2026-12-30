//! Stage upstream oleans and encode dependency sources for edge dispatch.

use super::{map_output_read_error, read_regular, CompileError};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use pmev_contract::edge_v2::{SourceModule, MAX_EDGE_SOURCE_BYTES};
use pmev_contract::lane::valid_module_name;
use pmev_contract::pm_v1::is_valid_sha256_hex;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

const MAX_DIR_DEPTH: usize = 32;

const ZSTD_LEVEL: i32 = 3;

pub(super) fn stage_upstream_oleans(
    dest: &Path,
    dirs: &[PathBuf],
    max_file_bytes: u64,
) -> Result<(), CompileError> {
    for dir in dirs {
        let meta = fs::symlink_metadata(dir).map_err(|err| {
            CompileError::Inconclusive(format!("cannot inspect upstream olean dir: {err}"))
        })?;
        if !meta.is_dir() {
            return Err(CompileError::Inconclusive(
                "upstream olean path is not a regular directory".into(),
            ));
        }
        copy_olean_tree(dir, dir, dest, 0, max_file_bytes)?;
    }
    Ok(())
}

fn copy_olean_tree(
    root: &Path,
    current: &Path,
    dest: &Path,
    depth: usize,
    max_file_bytes: u64,
) -> Result<(), CompileError> {
    if depth > MAX_DIR_DEPTH {
        return Err(CompileError::Inconclusive(
            "upstream olean directory is nested too deep".into(),
        ));
    }
    let entries = fs::read_dir(current).map_err(|err| {
        CompileError::Inconclusive(format!("cannot read upstream olean directory: {err}"))
    })?;
    for entry in entries {
        let entry = entry.map_err(|err| {
            CompileError::Inconclusive(format!("cannot list upstream olean entry: {err}"))
        })?;
        let path = entry.path();
        let file_type = entry.file_type().map_err(|err| {
            CompileError::Inconclusive(format!("cannot inspect upstream olean entry: {err}"))
        })?;
        if file_type.is_symlink() {
            return Err(CompileError::Inconclusive(
                "refusing symlink in upstream olean directory".into(),
            ));
        }
        if file_type.is_dir() {
            copy_olean_tree(root, &path, dest, depth + 1, max_file_bytes)?;
        } else if file_type.is_file() {
            let file_name = entry.file_name();
            let is_olean = file_name.to_str().is_some_and(|name| {
                name.ends_with(".olean")
                    || name.ends_with(".olean.server")
                    || name.ends_with(".olean.private")
            });
            if !is_olean {
                continue;
            }
            let rel = path.strip_prefix(root).map_err(|_| {
                CompileError::Inconclusive("upstream olean path escaped its root".into())
            })?;
            let bytes = read_regular(&path, max_file_bytes)
                .map_err(|err| map_output_read_error("upstream olean", err))?;
            let target = dest.join(rel);
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).map_err(|err| {
                    CompileError::Inconclusive(format!(
                        "cannot create upstream olean parent: {err}"
                    ))
                })?;
            }
            if target.exists() {
                let existing = read_regular(&target, max_file_bytes)
                    .map_err(|err| map_output_read_error("staged upstream olean", err))?;
                if existing != bytes {
                    return Err(CompileError::Inconclusive(
                        "conflicting upstream olean artifact for the same module".into(),
                    ));
                }
            } else {
                fs::write(&target, &bytes).map_err(|err| {
                    CompileError::Inconclusive(format!("cannot stage upstream olean: {err}"))
                })?;
            }
        }
    }
    Ok(())
}

pub(super) fn join_lean_path(
    extra: &Path,
    base: &std::ffi::OsStr,
) -> Result<OsString, CompileError> {
    let mut paths = vec![extra.to_path_buf()];
    paths.extend(std::env::split_paths(base));
    std::env::join_paths(paths)
        .map_err(|_| CompileError::Inconclusive("cannot join LEAN_PATH".into()))
}

pub(in crate::dag_driver) fn encode_source_module(
    module_name: &str,
    source: &str,
    expected_public_olean_blake3: &str,
) -> Result<SourceModule, String> {
    if !valid_module_name(module_name) {
        return Err("invalid module name".into());
    }
    if !is_valid_sha256_hex(expected_public_olean_blake3) {
        return Err("invalid expected_public_olean_blake3".into());
    }
    if source.len() > MAX_EDGE_SOURCE_BYTES {
        return Err("module source exceeds MAX_EDGE_SOURCE_BYTES".into());
    }
    let compressed = zstd::bulk::compress(source.as_bytes(), ZSTD_LEVEL)
        .map_err(|err| format!("zstd compress failed: {err}"))?;
    if compressed.len() > MAX_EDGE_SOURCE_BYTES {
        return Err("compressed module source exceeds MAX_EDGE_SOURCE_BYTES".into());
    }
    Ok(SourceModule {
        module: module_name.to_owned(),
        source_zst_b64: STANDARD.encode(compressed),
        expected_public_olean_blake3: expected_public_olean_blake3.to_owned(),
    })
}
