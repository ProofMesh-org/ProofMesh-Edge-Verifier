use pmev_contract::kproof_meta::dag::{Constant, ConstantKind, KproofDag, Name};
use pmev_contract::kproof_meta::SUBMISSION_MODULE;
use std::collections::HashMap;

use super::{
    Candidate, FrozenStatement, KProof, LeanPayload, LockError, StatementCompiler, VerifiedLocks,
};
use crate::guard_v2::FrozenTarget;
use std::sync::Arc;

/// The locks of D16. Private, so that no caller can replace them by something weaker.
pub(super) trait StatementGate: Send + Sync {
    fn rebuild(
        &self,
        _environment: &str,
        _source: &super::GuardedSource,
    ) -> Result<KProof, String> {
        Err("full submission compilation unavailable".into())
    }

    fn lock(
        &self,
        payload: &LeanPayload,
        frozen: &FrozenStatement,
        proof: &KProof,
        cache: &VerifiedLocks,
    ) -> Result<Candidate, LockError>;
}

/// Blocks while the center compiles the frozen statements.
pub(super) struct CompiledStatements(pub(super) Arc<dyn StatementCompiler>);

impl StatementGate for CompiledStatements {
    fn rebuild(&self, environment: &str, source: &super::GuardedSource) -> Result<KProof, String> {
        self.0.compile_submission(environment, source)
    }

    fn lock(
        &self,
        payload: &LeanPayload,
        frozen: &FrozenStatement,
        proof: &KProof,
        cache: &VerifiedLocks,
    ) -> Result<Candidate, LockError> {
        // Anti-flood preflight (<0.5 ms) BEFORE invoking CenterCompiler (4–28 s of Lean):
        // reject malformed DAGs, axiom/unsafe/sorryAx injections, and wrong-theorem replays
        // (e.g., 466 B `1 = 1` flood payloads) with zero Lean compiler burn. Every check
        // here is a strict necessary subset of `Frozen::lock()`, guaranteeing 0% false rejects.
        preflight_check_proof(proof.bytes(), &frozen.targets)?;
        let central = self
            .0
            .compile(&payload.request.environment_id, SUBMISSION_MODULE, frozen)
            .map_err(LockError::Unconfirmed)?;
        cache.prepare(payload, frozen, proof, &central)
    }
}

/// Lightweight read-only `.kproof` DAG preflight executed before `StatementCompiler::compile`.
/// Strictly mirrors the target/declaration invariants of `statement_lock::Frozen::lock`
/// without touching any frozen file.
fn preflight_check_proof(edge: &[u8], targets: &[FrozenTarget]) -> Result<(), LockError> {
    if targets.is_empty() {
        return Err(LockError::Unconfirmed("there are no targets".into()));
    }
    let dag = KproofDag::parse(edge).map_err(|e| LockError::Refused(e.to_string()))?;
    for constant in dag.constants() {
        if constant.is_axiom() {
            return Err(LockError::Refused(format!(
                "{} is an axiom",
                dag.display(constant.name)
            )));
        }
        if !constant.is_safe() {
            return Err(LockError::Refused(format!(
                "{} is unsafe or partial",
                dag.display(constant.name)
            )));
        }
    }
    if let Some(sorry) = dag.find_name(&[Name::Str(0, "sorryAx")]) {
        if dag.referenced_names().contains(&sorry) {
            return Err(LockError::Refused("the file uses sorry".into()));
        }
    }
    let by_name: HashMap<u32, &Constant> = dag
        .constants()
        .iter()
        .map(|constant| (constant.name, constant))
        .collect();
    for target in targets {
        let parts: Vec<Name<'_>> = target
            .constant
            .split('.')
            .map(|part| Name::Str(0, part))
            .collect();
        let goal = dag
            .find_name(&parts)
            .and_then(|id| by_name.get(&id).copied())
            .ok_or_else(|| LockError::Refused(format!("{} is not declared", target.constant)))?;
        if !goal.is_theorem() {
            return Err(LockError::Refused(format!(
                "{} is not a theorem",
                target.constant
            )));
        }
        let expected_id = dag
            .find_name(&[
                Name::Str(0, "_private"),
                Name::Str(0, SUBMISSION_MODULE),
                Name::Num(0, &[0]),
                Name::Str(0, &target.expected_type),
            ])
            .ok_or_else(|| LockError::Refused(format!("{} is missing", target.expected_type)))?;
        let expected = by_name
            .get(&expected_id)
            .copied()
            .filter(|constant| matches!(constant.kind, ConstantKind::Definition { .. }))
            .ok_or_else(|| LockError::Refused(format!("{} is missing", target.expected_type)))?;
        let mut goal_levels = goal.level_params.clone();
        let mut expected_levels = expected.level_params.clone();
        goal_levels.sort_unstable();
        expected_levels.sort_unstable();
        if goal_levels != expected_levels {
            return Err(LockError::Refused(format!(
                "{} has other universe parameters than its statement",
                target.constant
            )));
        }
    }
    Ok(())
}
