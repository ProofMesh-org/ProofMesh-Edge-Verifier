use super::{CentralConfig, CentralEnvironment, LibraryDir};
use crate::edge_api::EdgeConfig;
use pmev_cas::packfile::{ExpectedPack, TrustStore, VerifiedManifest};
use pmev_cas::Hash;
use pmev_contract::pm_v1::is_valid_sha256_hex;
use std::io::Read;
use std::path::Path;

const MAX_CONFIG_BYTES: u64 = 4 * 1024 * 1024;
const MAX_MANIFEST_BYTES: u64 = 256 * 1024 * 1024;

fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|file| file.take(limit + 1).read_to_end(&mut bytes))
        .map_err(|error| format!("{}: {error}", path.display()))?;
    if bytes.len() as u64 > limit {
        return Err(format!("{} is too large", path.display()));
    }
    Ok(bytes)
}

impl CentralEnvironment {
    pub(super) fn check(&self) -> Result<(), &'static str> {
        let programs = [&self.exporter, &self.replay]
            .into_iter()
            .chain(self.sieve.as_ref());
        let mut paths = programs
            .clone()
            .map(|program| &program.program)
            .chain([&self.lean])
            .chain(self.library.iter().map(|root| &root.dir))
            .chain(
                self.library
                    .iter()
                    .flat_map(|r| r.manifests.iter().map(|m| &m.file)),
            );
        if !paths.all(|path| path.is_absolute()) {
            return Err("contains a path that is not absolute");
        }
        let mut digests = programs
            .map(|program| &program.sha256)
            .chain(self.native.values());
        if !digests.all(|digest| is_valid_sha256_hex(digest)) {
            return Err("contains an invalid sha256");
        }
        if self.native.is_empty() || self.library.is_empty() || self.preload.is_empty() {
            return Err("needs native, library and preload");
        }
        let limits = &self.resources;
        if !(1..=64).contains(&limits.workers)
            || !(1..=64).contains(&limits.effective_sieve_workers())
            || !(1..=64).contains(&limits.effective_replay_workers())
            || !(1..=64).contains(&limits.effective_compiler_parallel())
            || !(1..=256).contains(&limits.kernel_threads)
            || !(256..=1 << 20).contains(&limits.kernel_memory_mb)
            || !limits
                .kernel_recycle_memory_mb
                .is_none_or(|mb| (256..=limits.kernel_memory_mb).contains(&mb))
            || !limits
                .kernel_recycle_growth_mb
                .is_none_or(|mb| mb == 0 || (64..=limits.kernel_memory_mb).contains(&mb))
            || !(256..=1 << 20).contains(&limits.compiler_memory_mb)
            || !(1..=86_400).contains(&limits.startup_secs)
            || !(1..=86_400).contains(&limits.check_secs)
            || !(1..=10_000).contains(&limits.proofs_per_process.get())
        {
            return Err("has resources out of range");
        }
        Ok(())
    }
}

/// Only the shape is checked here. The files are read in the background, see [`super::run`].
pub fn read_config(path: &Path, edge: &EdgeConfig) -> Result<CentralConfig, String> {
    let text = read_bounded(path, MAX_CONFIG_BYTES).map_err(|_| "cannot be read")?;
    let config: CentralConfig = serde_json::from_slice(&text).map_err(|error| {
        // The message of serde could quote a file that was named by mistake.
        let (line, column) = (error.line(), error.column());
        format!("is not valid JSON of the expected shape (line {line}, column {column})")
    })?;
    if edge.pack_trust.is_none() {
        return Err("requires PM_VERIFY_EDGE_PACK_TRUST_ROOT".into());
    }
    for (id, environment) in &config {
        if !edge.environments.contains_key(id) {
            return Err(format!(
                "names environment {id}, which nodes are not offered"
            ));
        }
        environment
            .check()
            .map_err(|reason| format!("{reason} (environment {id})"))?;
    }
    Ok(config)
}

pub(super) fn manifests(
    root: &LibraryDir,
    toolchain: &str,
    trust: &TrustStore,
) -> Result<Vec<VerifiedManifest>, String> {
    root.manifests
        .iter()
        .map(|entry| {
            let signed = read_bounded(&entry.file, MAX_MANIFEST_BYTES)?;
            let expected = ExpectedPack {
                pack_id: &entry.pack_id,
                bao_root: Hash::from_hex(&entry.bao_root).map_err(|error| error.to_string())?,
                lcas_len: entry.size,
                toolchain,
                modules: &[],
            };
            trust
                .verify_manifest(&signed, &expected)
                .map_err(|error| format!("manifest of pack {}: {error}", entry.pack_id))
        })
        .collect()
}
