//! Check the full closure against its statement lock and both kernel verdicts.

use super::synthesis::{
    collect_external_imports, synthesize_closure, verify_upstream_theorem_digests,
};
use super::{
    ArbiterDagClosureReviewer, ClosureReviewRequest, ClosureVerdict, DagClosureReviewer,
    CLOSURE_LIMIT_DETAIL, LOG_TARGET,
};
use crate::dag_driver::{extract_theorem_digests, CompileError, StatementCompileRequest};

use pmev_arbiter::dag_closure::ClosureError;
use pmev_arbiter::guard_v2::{guard, GuardInput, ALLOWED_AXIOMS};
use pmev_arbiter::kernel_pool::{KProof, KProofError, KernelFailure, KernelFailureKind};
use pmev_arbiter::official_replay::ReplayFailure;
use pmev_arbiter::statement_lock::{Frozen, LockError};
use pmev_contract::pm_v1::{sanitize_detail, FailureClass};
use sha2::{Digest, Sha256};
use std::io;

impl DagClosureReviewer for ArbiterDagClosureReviewer {
    fn review_closure(&self, req: ClosureReviewRequest) -> ClosureVerdict {
        let limit = self.config.effective_limit();
        if req.environment_id != self.config.environment_id
            || req.module_payload.request.environment_id != self.config.environment_id
        {
            return ClosureVerdict::Inconclusive {
                detail: "module belongs to another environment".into(),
            };
        }
        if let Err(err) = req.module_payload.validate() {
            return ClosureVerdict::Inconclusive {
                detail: format!("invalid module payload: {err}"),
            };
        }

        // 1. Run text guard on the center's authoritative module payload to obtain the
        //    frozen statement and target constants. Because this depends strictly on the
        //    center's stored source (never on the worker's `.kproof`), a `ProofRejected`
        //    result is deterministic for all workers.
        let guarded = match guard(&GuardInput::from_payload(&req.module_payload)) {
            Ok(guarded) => guarded,
            Err(rejection) if rejection.class == FailureClass::ProofRejected => {
                return ClosureVerdict::SourceGuardRejected {
                    detail: rejection.detail,
                };
            }
            Err(rejection) => {
                return ClosureVerdict::Inconclusive {
                    detail: rejection.detail,
                };
            }
        };
        let frozen_stmt = match guarded.frozen_statement() {
            Ok(frozen) => frozen,
            Err(err) => {
                return ClosureVerdict::Inconclusive {
                    detail: format!("cannot freeze module statements: {}", err.detail),
                };
            }
        };

        // 2. Open and hash-verify the submitted raw module `.kproof` (O_NOFOLLOW | O_NONBLOCK).
        let submitted = match KProof::open(&req.submitted_kproof_path, &req.submitted_kproof_sha256)
        {
            Ok(proof) => proof,
            Err(KProofError::Io(_, err))
                if err.kind() == io::ErrorKind::FileTooLarge
                    || err.to_string().contains("too large") =>
            {
                return ClosureVerdict::ResourceLimit {
                    detail: CLOSURE_LIMIT_DETAIL.into(),
                };
            }
            Err(KProofError::Malformed(why)) => {
                return ClosureVerdict::InvalidCertificate {
                    detail: sanitize_detail(&format!(
                        "submitted module .kproof is malformed: {why}"
                    ))
                    .unwrap_or_else(|| "submitted module .kproof is malformed".into()),
                };
            }
            Err(KProofError::WrongDigest) => {
                return ClosureVerdict::InvalidCertificate {
                    detail: "submitted module .kproof differs from announced digest".into(),
                };
            }
            Err(err) => {
                return ClosureVerdict::Inconclusive {
                    detail: format!("cannot read submitted module .kproof: {err}"),
                };
            }
        };
        if submitted.bytes().len() as u64 > limit {
            return ClosureVerdict::ResourceLimit {
                detail: CLOSURE_LIMIT_DETAIL.into(),
            };
        }

        // 3. Defense-in-depth D39 check: verify every upstream proof's raw & seal exports match
        //    the previously reviewed theorem signature digests.
        if let Err(detail) =
            verify_upstream_theorem_digests(&req.upstream_proofs, &req.expected_upstream_theorems)
        {
            return ClosureVerdict::Inconclusive { detail };
        }

        // 4. Assemble each proof module with its exact transitive upstream center exports
        //    (definitions raw `.kproof` + upstream proof seal `.kproof`) and synthesize the
        //    axiom-free full closure via `pmev_arbiter::dag_closure::merge`.
        let merged = match synthesize_closure(&req, submitted.bytes(), &guarded.target_constants) {
            Ok(bytes) => bytes,
            Err(ClosureError::TooLarge(_)) => {
                return ClosureVerdict::ResourceLimit {
                    detail: CLOSURE_LIMIT_DETAIL.into(),
                };
            }
            Err(err) => {
                tracing::warn!(
                    target: LOG_TARGET,
                    parent_request_id = %req.parent_request_id,
                    module = %req.module_name,
                    %err,
                    "DAG closure synthesis failed"
                );
                return ClosureVerdict::InvalidCertificate {
                    detail: sanitize_detail(&format!("closure synthesis failed: {err}"))
                        .unwrap_or_else(|| "closure synthesis failed".into()),
                };
            }
        };
        if merged.len() as u64 > limit {
            return ClosureVerdict::ResourceLimit {
                detail: CLOSURE_LIMIT_DETAIL.into(),
            };
        }

        // 5. Compile the module's frozen statement at the center with upstream `.olean`s
        //    read-only in `LEAN_PATH`.
        let statement_kproof = match self.compiler.compile_statement(StatementCompileRequest {
            environment_id: req.environment_id.clone(),
            module_name: req.module_name.clone(),
            frozen_source: frozen_stmt.source.clone(),
            upstream_olean_dirs: req.upstream_olean_dirs.clone(),
        }) {
            Ok(bytes) => bytes,
            Err(CompileError::Shutdown) => return ClosureVerdict::Shutdown,
            Err(CompileError::ResourceLimit(detail)) => {
                return ClosureVerdict::ResourceLimit { detail };
            }
            Err(CompileError::SourceRejected(detail) | CompileError::Inconclusive(detail)) => {
                return ClosureVerdict::Inconclusive {
                    detail: format!("center statement compilation failed: {detail}"),
                };
            }
        };

        // 6. Statement lock (D16 + D39): `Frozen::from_kproofs` reads ONLY the center-compiled
        //    statement `.kproof` and center-compiled RAW definition `.kproof` files — NEVER the
        //    synthesized closure!
        let center_def_kproofs: Vec<&[u8]> = req
            .upstream_definitions
            .iter()
            .map(|d| d.raw_kproof_bytes.as_slice())
            .collect();
        let frozen_lock = match Frozen::from_module_kproofs(
            &statement_kproof,
            &center_def_kproofs,
            &frozen_stmt.targets,
            &req.module_name,
        ) {
            Ok(frozen) => frozen,
            Err(LockError::Unconfirmed(why) | LockError::Refused(why)) => {
                return ClosureVerdict::Inconclusive {
                    detail: format!("cannot build DAG statement lock: {why}"),
                };
            }
        };
        let locked = match frozen_lock.lock(&merged) {
            Ok(locked) => locked,
            Err(LockError::Refused(why)) => {
                return ClosureVerdict::InvalidCertificate {
                    detail: sanitize_detail(&format!("closure failed statement lock: {why}"))
                        .unwrap_or_else(|| "closure failed statement lock".into()),
                };
            }
            Err(LockError::Unconfirmed(why)) => {
                return ClosureVerdict::Inconclusive {
                    detail: sanitize_detail(&format!("statement lock unconfirmed: {why}"))
                        .unwrap_or_else(|| "statement lock unconfirmed".into()),
                };
            }
        };
        if locked.kernel_bytes.len() as u64 > limit {
            return ClosureVerdict::ResourceLimit {
                detail: CLOSURE_LIMIT_DETAIL.into(),
            };
        }
        let merged_sha: [u8; 32] = Sha256::digest(&merged).into();
        if locked.source_sha256 != merged_sha
            || !guarded
                .target_constants
                .iter()
                .all(|target| locked.roots.contains(target))
        {
            return ClosureVerdict::Inconclusive {
                detail: "statement lock answered for another closure".into(),
            };
        }

        // 7. Stage the locked axiom-free closure and run BOTH kernels (`sieve` and official
        //    `kproof-replay`) on the exact same bytes with empty `assumed` set and only
        //    standard axioms.
        let kernel_kproof = match KProof::from_bytes(locked.kernel_bytes) {
            Ok(proof) => proof,
            Err(err) => {
                return ClosureVerdict::Inconclusive {
                    detail: format!("locked closure is unusable: {err}"),
                };
            }
        };
        let staged = match self.staging.stage(&kernel_kproof) {
            Ok(staged) => staged,
            Err(err) => {
                return ClosureVerdict::Inconclusive {
                    detail: format!("cannot stage DAG closure for kernels: {err}"),
                };
            }
        };
        let external_imports = collect_external_imports(&req);

        let refutes = |kind| {
            matches!(
                kind,
                KernelFailureKind::ProofRejected | KernelFailureKind::NotAllowed
            )
        };
        let sieve = self
            .kernels
            .check(&staged, &locked.roots, &external_imports);
        let Some(sieve) = sieve else {
            // Official-only mode (D46): `official_replay` enforces `ALLOWED_AXIOMS` on every
            // accepted reply; verify exact staged bytes, roots, and target theorem digests.
            return match self
                .kernels
                .replay(&staged, &locked.roots, &external_imports)
            {
                Ok(second) => {
                    let bytes_sha = kernel_kproof.sha256();
                    if second.sha256 != bytes_sha || second.roots != locked.roots {
                        return ClosureVerdict::Inconclusive {
                            detail: "official kernel confirmation does not match staged closure"
                                .into(),
                        };
                    }
                    match extract_theorem_digests(kernel_kproof.bytes(), &guarded.target_constants)
                    {
                        Ok(theorem_type_digests) => ClosureVerdict::Passed {
                            closure_sha256: bytes_sha.to_owned(),
                            theorem_type_digests,
                            raw_module_kproof_sha256: req.submitted_kproof_sha256,
                        },
                        Err(detail) => ClosureVerdict::Inconclusive { detail },
                    }
                }
                Err(ReplayFailure::NotChecked(failure)) => {
                    classify_single_kernel_failure("official", &failure)
                }
                Err(ReplayFailure::Refused(failure)) if refutes(failure.kind) => {
                    if !req.upstream_proofs.is_empty() {
                        tracing::warn!(
                            target: LOG_TARGET,
                            parent_request_id = %req.parent_request_id,
                            module = %req.module_name,
                            official = %failure,
                            "DAG module rejected in official-only closure after upstream passed"
                        );
                    }
                    let detail = sanitize_detail(&format!("official: {failure}"))
                        .unwrap_or_else(|| "official kernel rejected closure".into());
                    ClosureVerdict::Rejected { detail }
                }
                Err(ReplayFailure::Refused(failure)) => {
                    classify_single_kernel_failure("official", &failure)
                }
            };
        };
        if let Err(failure) = &sieve {
            if !refutes(failure.kind) {
                return classify_single_kernel_failure("sieve", failure);
            }
        }
        let official = self
            .kernels
            .replay(&staged, &locked.roots, &external_imports);

        match (&sieve, &official) {
            (_, Err(ReplayFailure::NotChecked(failure))) => {
                classify_single_kernel_failure("official", failure)
            }
            (Ok(first), Ok(second)) => {
                let bytes_sha = kernel_kproof.sha256();
                let axioms_ok = first
                    .used_axioms
                    .iter()
                    .all(|axiom| ALLOWED_AXIOMS.contains(&axiom.as_str()));
                let consistent = first.sha256 == bytes_sha
                    && second.sha256 == bytes_sha
                    && first.roots == locked.roots
                    && second.roots == locked.roots
                    && axioms_ok;
                if !consistent {
                    return ClosureVerdict::Inconclusive {
                        detail: "kernel confirmations do not match the staged closure".into(),
                    };
                }
                match extract_theorem_digests(kernel_kproof.bytes(), &guarded.target_constants) {
                    Ok(theorem_type_digests) => ClosureVerdict::Passed {
                        closure_sha256: bytes_sha.to_owned(),
                        theorem_type_digests,
                        raw_module_kproof_sha256: req.submitted_kproof_sha256,
                    },
                    Err(detail) => ClosureVerdict::Inconclusive { detail },
                }
            }
            (Err(first), Err(ReplayFailure::Refused(second))) => {
                if first.kind == second.kind {
                    if !req.upstream_proofs.is_empty() {
                        tracing::warn!(
                            target: LOG_TARGET,
                            parent_request_id = %req.parent_request_id,
                            module = %req.module_name,
                            sieve = %first,
                            official = %second,
                            "DAG module rejected in full closure after upstream modules passed"
                        );
                    }
                    let detail = sanitize_detail(&format!("sieve: {first}; official: {second}"))
                        .unwrap_or_else(|| "both kernels rejected closure".into());
                    ClosureVerdict::Rejected { detail }
                } else {
                    let detail = sanitize_detail(&format!(
                        "kernels disagreed on rejection reason; sieve: {first}; official: {second}"
                    ))
                    .unwrap_or_else(|| "inconclusive kernel refusal".into());
                    ClosureVerdict::Inconclusive { detail }
                }
            }
            (Ok(_), Err(ReplayFailure::Refused(second))) => {
                self.record_disagreement(&kernel_kproof, &req, "accepted", &second.to_string())
            }
            (Err(first), Ok(_)) => {
                self.record_disagreement(&kernel_kproof, &req, &first.to_string(), "accepted")
            }
        }
    }
}

fn classify_single_kernel_failure(kernel: &str, failure: &KernelFailure) -> ClosureVerdict {
    let detail = sanitize_detail(&format!("{kernel}: {failure}"))
        .unwrap_or_else(|| format!("{kernel} failed"));
    if failure.kind == KernelFailureKind::Memory {
        ClosureVerdict::ResourceLimit { detail }
    } else {
        ClosureVerdict::Inconclusive { detail }
    }
}
