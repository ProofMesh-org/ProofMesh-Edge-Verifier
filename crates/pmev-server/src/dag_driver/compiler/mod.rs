//! Sandbox compilation and export of definitions, seals and frozen statements.

mod diagnostics;
mod pipeline;
mod sandbox;
mod sources;

use super::files::read_regular;
use super::{CompileError, LOG_TARGET};
use diagnostics::map_output_read_error;
pub(super) use sources::encode_source_module;

use crate::statement_compiler::{CompileGate, CompilerLimits, LeanInstall, Runner};
use pmev_contract::edge_v2::SourceModule;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

const WORK_PREFIX: &str = "pmev-dag-compile-";
pub(super) const OLEAN_OUT: &str = "module.olean";
const OLEAN_SERVER_OUT: &str = "module.olean.server";
const OLEAN_PRIVATE_OUT: &str = "module.olean.private";
pub(super) const KPROOF_OUT: &str = "module.kproof";

#[derive(Debug, Clone)]
pub struct DefinitionCompileRequest {
    pub environment_id: String,
    pub module_name: String,
    /// Complete Lean source with manifest-generated `import` header.
    pub assembled_source: String,
    /// Read-only directories holding center-compiled upstream `.olean` trees.
    pub upstream_olean_dirs: Vec<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledModule {
    /// Relative module paths (e.g. `Big/Defs.olean` and optional `.olean.server`/`.olean.private`)
    /// mapped to their exact compiled bytes.
    pub olean_files: BTreeMap<String, Vec<u8>>,
    /// Lowercase hex BLAKE3 digest of the primary public `.olean` file.
    pub public_olean_blake3: String,
    /// Raw `.kproof` exported directly from the center-compiled `.olean`.
    pub raw_kproof_bytes: Vec<u8>,
    /// Complete Lean source to ship to downstream edge workers via [`SourceModule`].
    pub source_for_edge: String,
}

impl CompiledModule {
    /// Encodes the compiled definition source as an `edge_v2` [`SourceModule`].
    pub fn to_source_module(&self, module_name: &str) -> Result<SourceModule, String> {
        encode_source_module(
            module_name,
            &self.source_for_edge,
            &self.public_olean_blake3,
        )
    }
}

#[derive(Debug, Clone)]
pub struct SealCompileRequest {
    pub environment_id: String,
    pub module_name: String,
    pub imports: BTreeSet<String>,
    pub deps: Vec<String>,
    pub signatures: Vec<String>,
    /// Verified theorem type digests (`constant_name -> 64-hex SHA-256`) from D39 review.
    pub expected_theorem_type_digests: BTreeMap<String, String>,
    /// Read-only directories holding center-compiled upstream `.olean` trees.
    pub upstream_olean_dirs: Vec<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledSeal {
    /// Relative module paths (e.g. `Big/A.olean` and optional sidecars) mapped to bytes.
    pub olean_files: BTreeMap<String, Vec<u8>>,
    /// Lowercase hex BLAKE3 digest of the primary public `.olean` file.
    pub public_olean_blake3: String,
    /// Raw `.kproof` exported from the center-compiled seal `.olean`, used by
    /// `dag_closure::assemble` for downstream proof modules.
    pub seal_kproof_bytes: Vec<u8>,
    /// Axiom-only Lean source shipped to downstream edge workers via [`SourceModule`].
    pub seal_source: String,
    /// Verified theorem signature digests extracted from `seal_kproof_bytes`.
    pub theorem_type_digests: BTreeMap<String, String>,
}

impl CompiledSeal {
    /// Encodes the generated seal source as an `edge_v2` [`SourceModule`].
    pub fn to_source_module(&self, module_name: &str) -> Result<SourceModule, String> {
        encode_source_module(module_name, &self.seal_source, &self.public_olean_blake3)
    }
}

#[derive(Debug, Clone)]
pub struct StatementCompileRequest {
    pub environment_id: String,
    /// The same Lean module path used for the edge proof, from the center's plan.
    pub module_name: String,
    /// Complete frozen statement source (`FrozenStatement::source`).
    pub frozen_source: String,
    /// Read-only directories holding center-compiled upstream `.olean` trees.
    pub upstream_olean_dirs: Vec<PathBuf>,
}

/// Compiles DAG `definitions` modules, `axiom`-only proof seals, and frozen statements at
/// the center. Implementations run in the sandbox in production and can be replaced by
/// deterministic fakes in unit/integration tests.
pub trait DagCompiler: Send + Sync {
    fn compile_definition(
        &self,
        req: DefinitionCompileRequest,
    ) -> Result<CompiledModule, CompileError>;

    fn compile_seal(&self, req: SealCompileRequest) -> Result<CompiledSeal, CompileError>;

    fn compile_statement(&self, req: StatementCompileRequest) -> Result<Vec<u8>, CompileError>;
}

/// Center-side sandboxed Lean compiler & `kproof-export` runner for DAG-L2 modules.
pub struct SandboxDagCompiler {
    installs: BTreeMap<String, Arc<LeanInstall>>,
    work: PathBuf,
    limits: CompilerLimits,
    sandbox: Box<dyn Runner>,
    stop: Arc<AtomicBool>,
    gate: Arc<CompileGate>,
}
