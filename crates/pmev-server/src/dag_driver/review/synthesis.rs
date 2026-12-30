//! Verify upstream signatures and assemble the closure for kernel review.

use super::{ClosureReviewRequest, UpstreamProof};
use crate::dag_driver::kproof::find_exact_constant;

use pmev_arbiter::dag_closure::{assemble, merge, ClosureError, ClosureModule, ModuleKind};
use pmev_contract::kproof_meta::dag::KproofDag;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

pub(super) fn collect_external_imports(req: &ClosureReviewRequest) -> Vec<String> {
    let mut imports = req.external_imports.clone();
    for def in &req.upstream_definitions {
        imports.extend(def.imports.iter().cloned());
    }
    for proof in &req.upstream_proofs {
        imports.extend(proof.imports.iter().cloned());
    }
    imports.into_iter().collect()
}

pub(super) fn verify_upstream_theorem_digests(
    upstream_proofs: &[UpstreamProof],
    expected_upstream_theorems: &BTreeMap<String, String>,
) -> Result<(), String> {
    let mut seen = BTreeSet::new();
    for proof in upstream_proofs {
        let seal_dag = KproofDag::parse(&proof.seal_kproof_bytes).map_err(|err| {
            format!(
                "upstream seal .kproof of {} is unreadable: {err}",
                proof.module_name
            )
        })?;
        let raw_dag = KproofDag::parse(&proof.raw_kproof_bytes).map_err(|err| {
            format!(
                "upstream raw .kproof of {} is unreadable: {err}",
                proof.module_name
            )
        })?;
        let seal_digests = seal_dag.digests();
        let raw_digests = raw_dag.digests();
        for theorem in &proof.theorems {
            let Some(expected) = expected_upstream_theorems.get(theorem) else {
                return Err(format!(
                    "upstream theorem {theorem} missing from expected assumptions"
                ));
            };
            let seal_const = find_exact_constant(&seal_dag, theorem).ok_or_else(|| {
                format!(
                    "upstream seal {} missing axiom {theorem}",
                    proof.module_name
                )
            })?;
            if !seal_const.is_axiom() || !seal_const.is_safe() {
                return Err(format!(
                    "upstream seal {} declaration {theorem} is not a safe axiom",
                    proof.module_name
                ));
            }
            if hex::encode(seal_digests.signature(seal_const)) != *expected {
                return Err(format!(
                    "upstream seal {} type digest mismatch for {theorem}",
                    proof.module_name
                ));
            }
            let raw_const = find_exact_constant(&raw_dag, theorem).ok_or_else(|| {
                format!(
                    "upstream raw proof {} missing theorem {theorem}",
                    proof.module_name
                )
            })?;
            if !raw_const.is_theorem() {
                return Err(format!(
                    "upstream raw proof {} declaration {theorem} is not a theorem",
                    proof.module_name
                ));
            }
            if hex::encode(raw_digests.signature(raw_const)) != *expected {
                return Err(format!(
                    "upstream raw proof {} type digest mismatch for {theorem}",
                    proof.module_name
                ));
            }
            seen.insert(theorem.as_str());
        }
    }
    if seen.len() != expected_upstream_theorems.len() {
        return Err("upstream proof set does not match expected upstream theorems".into());
    }
    Ok(())
}

/// Assembles every proof module with its exact transitive upstream center exports and merges
/// the full DAG closure for `req.module_name` into a single axiom-free `.kproof`.
pub(super) fn synthesize_closure(
    req: &ClosureReviewRequest,
    submitted_raw: &[u8],
    target_theorems: &[String],
) -> Result<Vec<u8>, ClosureError> {
    // Map each upstream module name to its direct deps and its center export (raw defs or seal).
    let mut deps_map: HashMap<&str, &[String]> = HashMap::new();
    let mut center_export: HashMap<&str, &[u8]> = HashMap::new();
    let mut topo_names: Vec<&str> = Vec::new();
    for def in &req.upstream_definitions {
        deps_map.insert(def.module_name.as_str(), &def.deps);
        center_export.insert(def.module_name.as_str(), def.raw_kproof_bytes.as_slice());
        topo_names.push(def.module_name.as_str());
    }
    for proof in &req.upstream_proofs {
        deps_map.insert(proof.module_name.as_str(), &proof.deps);
        center_export.insert(
            proof.module_name.as_str(),
            proof.seal_kproof_bytes.as_slice(),
        );
        topo_names.push(proof.module_name.as_str());
    }

    let transitive_exports = |direct: &[String]| -> Result<Vec<&[u8]>, ClosureError> {
        let mut needed: HashSet<&str> = HashSet::new();
        let mut stack: Vec<&str> = direct.iter().map(String::as_str).collect();
        while let Some(name) = stack.pop() {
            if needed.insert(name) {
                let Some(next) = deps_map.get(name) else {
                    return Err(ClosureError::Graph(format!(
                        "missing upstream dependency {name}"
                    )));
                };
                stack.extend(next.iter().map(String::as_str));
            }
        }
        let mut out = Vec::with_capacity(needed.len());
        for name in &topo_names {
            if needed.contains(name) {
                if let Some(&bytes) = center_export.get(name) {
                    out.push(bytes);
                }
            }
        }
        Ok(out)
    };

    let mut assembled_upstream: Vec<Vec<u8>> = Vec::with_capacity(req.upstream_proofs.len());
    for proof in &req.upstream_proofs {
        let upstream_slices = transitive_exports(&proof.deps)?;
        assembled_upstream.push(assemble(&proof.raw_kproof_bytes, &upstream_slices)?);
    }
    let target_upstream_slices = transitive_exports(&req.direct_deps)?;
    let assembled_target = assemble(submitted_raw, &target_upstream_slices)?;

    let mut modules: Vec<ClosureModule<'_>> =
        Vec::with_capacity(req.upstream_definitions.len() + req.upstream_proofs.len() + 1);
    for def in &req.upstream_definitions {
        modules.push(ClosureModule {
            name: def.module_name.as_str(),
            deps: def.deps.iter().map(String::as_str).collect(),
            kind: ModuleKind::Definitions,
            kproof: def.raw_kproof_bytes.as_slice(),
        });
    }
    for (proof, assembled) in req.upstream_proofs.iter().zip(&assembled_upstream) {
        modules.push(ClosureModule {
            name: proof.module_name.as_str(),
            deps: proof.deps.iter().map(String::as_str).collect(),
            kind: ModuleKind::Proof {
                theorems: proof.theorems.iter().map(String::as_str).collect(),
            },
            kproof: assembled.as_slice(),
        });
    }
    modules.push(ClosureModule {
        name: req.module_name.as_str(),
        deps: req.direct_deps.iter().map(String::as_str).collect(),
        kind: ModuleKind::Proof {
            theorems: target_theorems.iter().map(String::as_str).collect(),
        },
        kproof: assembled_target.as_slice(),
    });
    merge(&modules, &req.module_name)
}
