//! Real closure samples, a statement compiler stub and scripted kernel verdicts.

use crate::dag_driver::files::sha256_hex;
use crate::dag_driver::kproof::find_exact_constant;
use crate::dag_driver::review::{ClosureKernels, OfficialVerdict, SieveVerdict};
use crate::dag_driver::{
    ClosureReviewRequest, CompileError, CompiledModule, CompiledSeal, DagCompiler,
    DefinitionCompileRequest, SealCompileRequest, StatementCompileRequest, UpstreamDefinition,
    UpstreamProof,
};
use pmev_arbiter::kernel_pool::{KernelFailure, KernelFailureKind, StagedProof};
use pmev_arbiter::official_replay::ReplayFailure;
use pmev_contract::kproof_meta::dag::KproofDag;
use pmev_contract::kproof_meta::SUBMISSION_MODULE;
use pmev_contract::pm_v1::{LeanPayload, Request};
use pmev_scheduler::dag_l2::MODULE_CAPABILITY;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

pub(super) const SAMPLE_DEFS: &[u8] =
    include_bytes!("../../../../pmev-arbiter/src/dag_closure/samples/center_defs.kproof.bin");
pub(super) const SAMPLE_SEAL_A: &[u8] =
    include_bytes!("../../../../pmev-arbiter/src/dag_closure/samples/center_a.kproof.bin");
const SAMPLE_SEAL_B: &[u8] =
    include_bytes!("../../../../pmev-arbiter/src/dag_closure/samples/center_b.kproof.bin");
pub(super) const SAMPLE_STATEMENT: &[u8] =
    include_bytes!("../../../../pmev-arbiter/src/dag_closure/samples/center_statement.kproof.bin");
pub(super) const SAMPLE_A: &[u8] =
    include_bytes!("../../../../pmev-arbiter/src/dag_closure/samples/a.kproof.bin");
pub(super) const SAMPLE_A_OTHER: &[u8] =
    include_bytes!("../../../../pmev-arbiter/src/dag_closure/samples/a_other_type.kproof.bin");
pub(super) const SAMPLE_A_SORRY: &[u8] =
    include_bytes!("../../../../pmev-arbiter/src/dag_closure/samples/a_sorry.kproof.bin");
const SAMPLE_B: &[u8] =
    include_bytes!("../../../../pmev-arbiter/src/dag_closure/samples/b.kproof.bin");
pub(super) const SAMPLE_ROOT: &[u8] =
    include_bytes!("../../../../pmev-arbiter/src/dag_closure/samples/root.kproof.bin");

pub(super) fn digest_of_constant(bytes: &[u8], name: &str) -> String {
    let dag = KproofDag::parse(bytes).unwrap();
    let constant = find_exact_constant(&dag, name).unwrap();
    hex::encode(dag.digests().signature(constant))
}

pub(super) struct StubCompiler {
    pub(super) statement_kproof: Vec<u8>,
}

impl DagCompiler for StubCompiler {
    fn compile_definition(
        &self,
        _: DefinitionCompileRequest,
    ) -> Result<CompiledModule, CompileError> {
        unreachable!()
    }

    fn compile_seal(&self, _: SealCompileRequest) -> Result<CompiledSeal, CompileError> {
        unreachable!()
    }

    fn compile_statement(&self, _: StatementCompileRequest) -> Result<Vec<u8>, CompileError> {
        Ok(self.statement_kproof.clone())
    }
}

#[derive(Clone)]
pub(super) enum FakeKernelOutcome {
    Accept(Vec<&'static str>),
    Refuse(KernelFailureKind, &'static str),
    NotChecked(KernelFailureKind, &'static str),
}

pub(super) struct FakeClosureKernels {
    pub(super) sieve: Option<FakeKernelOutcome>,
    pub(super) official: FakeKernelOutcome,
}

impl ClosureKernels for FakeClosureKernels {
    fn check(
        &self,
        proof: &StagedProof,
        roots: &[String],
        _: &[String],
    ) -> Option<Result<SieveVerdict, KernelFailure>> {
        Some(match self.sieve.as_ref()? {
            FakeKernelOutcome::Accept(axioms) => Ok(SieveVerdict {
                sha256: proof.sha256().to_owned(),
                roots: roots.to_vec(),
                used_axioms: axioms.iter().map(|s| (*s).to_owned()).collect(),
            }),
            FakeKernelOutcome::Refuse(kind, msg) | FakeKernelOutcome::NotChecked(kind, msg) => {
                Err(KernelFailure {
                    kind: *kind,
                    detail: (*msg).into(),
                })
            }
        })
    }

    fn replay(
        &self,
        proof: &StagedProof,
        roots: &[String],
        _: &[String],
    ) -> Result<OfficialVerdict, ReplayFailure> {
        match &self.official {
            FakeKernelOutcome::Accept(_) => Ok(OfficialVerdict {
                sha256: proof.sha256().to_owned(),
                roots: roots.to_vec(),
            }),
            FakeKernelOutcome::Refuse(kind, msg) => Err(ReplayFailure::Refused(KernelFailure {
                kind: *kind,
                detail: (*msg).into(),
            })),
            FakeKernelOutcome::NotChecked(kind, msg) => {
                Err(ReplayFailure::NotChecked(KernelFailure {
                    kind: *kind,
                    detail: (*msg).into(),
                }))
            }
        }
    }
}

pub(super) fn root_closure_request(
    dir: &Path,
    a_bytes: &[u8],
    root_bytes: &[u8],
) -> ClosureReviewRequest {
    let root_sha = sha256_hex(root_bytes);
    let submitted_path = dir.join(&root_sha);
    fs::write(&submitted_path, root_bytes).unwrap();
    let source = "import Big.Defs\nimport Big.A\nimport Big.B\n\
                  theorem Big.Main.goal (t : Big.Tree) : 0 < Big.size (.node t t) := by\n  \
                  exact Big.B.main t t\n";
    let payload = LeanPayload {
        request: Request {
            schema_version: 1,
            request_id: "dag-mod-root".into(),
            project_id: "proj".into(),
            bench_id: "lean4".into(),
            manifest_version: "m1".into(),
            work_id: "w1".into(),
            work_version: 1,
            delivery_id: "d1".into(),
            capability: MODULE_CAPABILITY.into(),
            environment_id: "env-dag".into(),
            content_sha256: sha256_hex(source.as_bytes()),
        },
        source: source.into(),
        signatures: vec!["theorem Big.Main.goal (t : Big.Tree) : 0 < Big.size (.node t t)".into()],
        allowed_imports: Some(BTreeSet::from([
            "Big.Defs".into(),
            "Big.A".into(),
            "Big.B".into(),
        ])),
        required_modules: BTreeSet::new(),
        target_module: Some("Big.Main".into()),
        allow_sorry: false,
        submitter_member_id: Some("member-sub".into()),
    };
    let expected_upstream = BTreeMap::from([
        (
            "Big.A.main".into(),
            digest_of_constant(SAMPLE_SEAL_A, "Big.A.main"),
        ),
        (
            "Big.B.main".into(),
            digest_of_constant(SAMPLE_SEAL_B, "Big.B.main"),
        ),
    ]);
    ClosureReviewRequest {
        environment_id: "env-dag".into(),
        parent_request_id: "dag-parent-1".into(),
        // The pinned closure samples were exported by Lean --stdin. This
        // identifier is the root module of that fixture, not its namespace.
        module_name: SUBMISSION_MODULE.into(),
        module_payload: payload,
        worker_id: "draft-0123456789ab".into(),
        submitted_kproof_path: submitted_path,
        submitted_kproof_sha256: root_sha,
        direct_deps: vec!["Big.A".into(), "Big.B".into()],
        external_imports: BTreeSet::from(["Init".into()]),
        upstream_definitions: vec![UpstreamDefinition {
            module_name: "Big.Defs".into(),
            deps: vec![],
            imports: BTreeSet::from(["Init".into()]),
            raw_kproof_bytes: SAMPLE_DEFS.to_vec(),
        }],
        upstream_proofs: vec![
            UpstreamProof {
                module_name: "Big.A".into(),
                deps: vec!["Big.Defs".into()],
                imports: BTreeSet::from(["Init".into()]),
                theorems: vec!["Big.A.main".into()],
                raw_kproof_bytes: a_bytes.to_vec(),
                seal_kproof_bytes: SAMPLE_SEAL_A.to_vec(),
            },
            UpstreamProof {
                module_name: "Big.B".into(),
                deps: vec!["Big.A".into()],
                imports: BTreeSet::from(["Init".into()]),
                theorems: vec!["Big.B.main".into()],
                raw_kproof_bytes: SAMPLE_B.to_vec(),
                seal_kproof_bytes: SAMPLE_SEAL_B.to_vec(),
            },
        ],
        upstream_olean_dirs: vec![],
        expected_upstream_theorems: expected_upstream,
    }
}
