//! Persist a successful proof review before retiring its module job.

use super::{DagDriver, DagDriverError, ReviewedProof};
use crate::dag_driver::files::{read_verified_kproof, sha256_hex};
use crate::dag_driver::{CompileError, SealCompileRequest, LOG_TARGET};

use pmev_contract::pm_v1::{is_valid_sha256_hex, FailureClass};
use pmev_scheduler::dag_l2::{Certificate, Progress, ProgressError};
use std::collections::{BTreeMap, BTreeSet};

impl DagDriver {
    pub(super) fn seal_reviewed_proof(
        &self,
        proof: ReviewedProof<'_>,
        progress: &mut Progress,
        revision: &mut u64,
    ) -> Result<(), DagDriverError> {
        let ReviewedProof {
            request_id,
            plan,
            module,
            order,
            mod_req_id,
            lease_ref,
            worker_id,
            kproof_sha256,
            submitted_path,
            upstream_olean_dirs,
            closure_sha256,
            theorem_type_digests,
            raw_module_kproof_sha256,
            now,
        } = proof;
        let module_name = &module.module_name;
        if !is_valid_sha256_hex(&closure_sha256) || raw_module_kproof_sha256 != kproof_sha256 {
            let _ = progress.fail(
                plan,
                module_name,
                FailureClass::Environment,
                "closure reviewer returned inconsistent digest",
            );
            *revision = self.save_progress(request_id, *revision, progress, now)?;
            let _ = self
                .store
                .conclude_dag_module(&self.config.lane_id, mod_req_id, now)?;
            return Ok(());
        }
        // Strict crash-safe order (`docs/DAG_L2.md` §4):
        // 1. Read & verify submitted raw `.kproof` and persist atomically to disk.
        let raw_bytes = match read_verified_kproof(&submitted_path, kproof_sha256) {
            Ok(bytes) => bytes,
            Err(detail) => {
                let _ = progress.fail(plan, module_name, FailureClass::Environment, &detail);
                *revision = self.save_progress(request_id, *revision, progress, now)?;
                let _ = self
                    .store
                    .conclude_dag_module(&self.config.lane_id, mod_req_id, now)?;
                return Ok(());
            }
        };

        let is_root = module_name == &plan.root().module_name;
        let artifact_sha256 = if is_root {
            // D39: root module's full-closure review closes the DAG directly.
            self.persist_root_proof_artifact(
                request_id,
                module_name,
                &closure_sha256,
                &raw_module_kproof_sha256,
                &raw_bytes,
            )?;
            closure_sha256.clone()
        } else {
            // 2. Non-root proof: compile axiom-only seal module at the center
            //    and persist its artifacts atomically before `save_dag`.
            let seal_res = self.compiler.compile_seal(SealCompileRequest {
                environment_id: self.config.environment_id.clone(),
                module_name: module_name.clone(),
                imports: module.imports.clone(),
                deps: module.deps.clone(),
                signatures: module.signatures.clone(),
                expected_theorem_type_digests: theorem_type_digests.clone(),
                upstream_olean_dirs,
            });
            let after_seal = self.now();
            let seal = match seal_res {
                Ok(seal) => seal,
                Err(CompileError::Shutdown) => {
                    // Audit HIGH #6: stop cleanly without mutating Progress or
                    // consuming a verification attempt.
                    let _ = self.store.postpone_verification(
                        &lease_ref,
                        worker_id,
                        "server is shutting down",
                        after_seal,
                    );
                    return Ok(());
                }
                Err(CompileError::Inconclusive(detail)) => {
                    // Leave in `VerifyingCentral` so subsequent passes retry
                    // until `begin_verification` returns `GaveUp`.
                    tracing::warn!(
                        target: LOG_TARGET,
                        lane = %self.config.lane_id,
                        request_id,
                        module = %module_name,
                        %detail,
                        "inconclusive seal compilation; will retry on next pass"
                    );
                    return Ok(());
                }
                Err(CompileError::ResourceLimit(detail)) => {
                    self.clear_module_confirmations(mod_req_id);
                    let _ = progress.fail(plan, module_name, FailureClass::ResourceLimit, &detail);
                    *revision = self.save_progress(request_id, *revision, progress, after_seal)?;
                    let _ = self.store.conclude_dag_module(
                        &self.config.lane_id,
                        mod_req_id,
                        after_seal,
                    )?;
                    return Ok(());
                }
                Err(CompileError::SourceRejected(detail)) => {
                    // A seal is center-generated for a verified proof; never blame
                    // the submitter if center sealing fails.
                    self.clear_module_confirmations(mod_req_id);
                    let _ = progress.fail(
                        plan,
                        module_name,
                        FailureClass::Environment,
                        &format!("center seal compilation failed: {detail}"),
                    );
                    *revision = self.save_progress(request_id, *revision, progress, after_seal)?;
                    let _ = self.store.conclude_dag_module(
                        &self.config.lane_id,
                        mod_req_id,
                        after_seal,
                    )?;
                    return Ok(());
                }
            };
            if seal.theorem_type_digests != theorem_type_digests
                || !is_valid_sha256_hex(&seal.public_olean_blake3)
            {
                self.clear_module_confirmations(mod_req_id);
                let _ = progress.fail(
                    plan,
                    module_name,
                    FailureClass::Environment,
                    "compiled seal theorem digests do not match verified proof",
                );
                *revision = self.save_progress(request_id, *revision, progress, after_seal)?;
                let _ =
                    self.store
                        .conclude_dag_module(&self.config.lane_id, mod_req_id, after_seal)?;
                return Ok(());
            }
            let seal_artifact_sha = sha256_hex(&seal.seal_kproof_bytes);
            self.persist_proof_seal_artifact(
                request_id,
                module_name,
                &seal_artifact_sha,
                &raw_module_kproof_sha256,
                &raw_bytes,
                &seal,
            )?;
            seal_artifact_sha
        };

        // 3. Record sealed proof in `Progress` (`assumed` strictly empty per D39)
        //    and commit `store.save_dag` BEFORE retiring the module job!
        let done_at = self.now();
        // Persisting large artifacts can itself run past the deadline. seal()
        // makes a root verdict terminal, so this check must precede it.
        if self.check_and_expire_deadline(request_id, plan, progress, revision, done_at)? {
            return Ok(());
        }
        let cert = Certificate {
            module_name: module_name.clone(),
            artifact_sha256,
            dependencies: order.dependencies.clone(),
            theorems: theorem_type_digests,
            axioms: BTreeSet::new(),
            assumed: BTreeMap::new(),
        };
        match progress.seal(plan, &cert) {
            Ok(()) => {
                if is_root && progress.awaits_closure() {
                    let _ = progress.close_from_root(plan, &cert);
                }
                self.metrics.reviewed("passed");
            }
            Err(ProgressError::Conflict) => {}
            Err(err) => {
                let _ = progress.fail(
                    plan,
                    module_name,
                    FailureClass::Environment,
                    &format!("cannot record sealed module: {err}"),
                );
            }
        }
        self.clear_module_confirmations(mod_req_id);
        *revision = self.save_progress(request_id, *revision, progress, done_at)?;
        // 4. Retire the internal `lean4:dag-module` job only AFTER `save_dag`.
        let _ = self
            .store
            .conclude_dag_module(&self.config.lane_id, mod_req_id, done_at)?;
        Ok(())
    }
}
