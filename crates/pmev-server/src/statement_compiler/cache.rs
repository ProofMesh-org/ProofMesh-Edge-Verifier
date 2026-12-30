use std::collections::HashMap;
use std::sync::PoisonError;

use pmev_arbiter::kernel_pool::KProof;
use pmev_contract::kproof_meta::SUBMISSION_MODULE;
use sha2::{Digest, Sha256};

use super::{CenterCompiler, LeanInstall};

/// SHA-256 over fields that cannot run into each other.
pub(super) struct Fields(Sha256);

impl Fields {
    pub(super) fn new(domain: &[u8]) -> Self {
        let mut fields = Self(Sha256::new());
        fields.add(domain);
        fields
    }

    pub(super) fn add(&mut self, bytes: &[u8]) {
        self.0.update((bytes.len() as u64).to_le_bytes());
        self.0.update(bytes);
    }

    pub(super) fn finish(self) -> [u8; 32] {
        self.0.finalize().into()
    }
}

impl CenterCompiler {
    pub(super) fn key(
        &self,
        install: &LeanInstall,
        environment_id: &str,
        source: &str,
    ) -> [u8; 32] {
        let mut key = Fields::new(b"pmev-frozen-statement-v1");
        key.add(&install.identity);
        key.add(environment_id.as_bytes());
        key.add(SUBMISSION_MODULE.as_bytes());
        key.add(&self.limits.memory_bytes.to_le_bytes());
        for arg in self.lean_args() {
            key.add(arg.as_encoded_bytes());
        }
        // Set apart from the arguments, whose number may change.
        key.add(b"source");
        key.add(source.as_bytes());
        key.finish()
    }

    pub(super) fn cached(&self, key: &[u8; 32]) -> Option<KProof> {
        self.cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(key)
    }
}

/// Successful exports, bounded by their total size. Failures are not kept.
pub(super) struct Cache {
    pub(super) entries: HashMap<[u8; 32], (KProof, u64)>,
    pub(super) bytes: usize,
    limit: usize,
    clock: u64,
}

impl Cache {
    /// Charged on top of the bytes, so that tiny entries cannot pile up either.
    const OVERHEAD: usize = 256;

    pub(super) fn new(limit: usize) -> Self {
        Self {
            entries: HashMap::new(),
            bytes: 0,
            limit,
            clock: 0,
        }
    }

    pub(super) fn cost(proof: &KProof) -> usize {
        proof.bytes().len().saturating_add(Self::OVERHEAD)
    }

    pub(super) fn get(&mut self, key: &[u8; 32]) -> Option<KProof> {
        self.clock += 1;
        let (proof, used) = self.entries.get_mut(key)?;
        *used = self.clock;
        Some(proof.clone())
    }

    pub(super) fn insert(&mut self, key: [u8; 32], proof: KProof) {
        let cost = Self::cost(&proof);
        if cost > self.limit || self.entries.contains_key(&key) {
            return;
        }
        while self.bytes.saturating_add(cost) > self.limit {
            let oldest = self.entries.iter().min_by_key(|(_, (_, used))| *used);
            let Some(oldest) = oldest.map(|(key, _)| *key) else {
                break;
            };
            if let Some((gone, _)) = self.entries.remove(&oldest) {
                self.bytes -= Self::cost(&gone);
            }
        }
        self.clock += 1;
        self.bytes += cost;
        self.entries.insert(key, (proof, self.clock));
    }
}
