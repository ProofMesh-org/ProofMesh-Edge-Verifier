//! Handle submitted module reports and apply the central review verdict.

mod seal;

use super::{ClosureVerdict, ConfirmationState, DagDriver, DagDriverError};

use pmev_contract::edge_v2::LeaseRef;
use pmev_contract::pm_v1::{is_valid_sha256_hex, FailureClass, LeanPayload, Outcome};
use pmev_scheduler::dag_l2::{Module, Order, Plan, Progress};
use pmev_store::{CentralAttempt, JobRecord, LeaseRecord, StoreError};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::PoisonError;

// Carry the original review inputs and timestamp through sealing without reloading the job.
struct ReviewedProof<'a> {
    request_id: &'a str,
    plan: &'a Plan,
    module: &'a Module,
    order: &'a Order,
    mod_req_id: &'a str,
    lease_ref: LeaseRef,
    worker_id: &'a str,
    kproof_sha256: &'a str,
    submitted_path: PathBuf,
    upstream_olean_dirs: Vec<PathBuf>,
    closure_sha256: String,
    theorem_type_digests: BTreeMap<String, String>,
    raw_module_kproof_sha256: String,
    now: u64,
}

impl DagDriver {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_submitted_proof(
        &self,
        request_id: &str,
        parent: &LeanPayload,
        plan: &Plan,
        module: &Module,
        order: &Order,
        mod_req_id: &str,
        mod_job: &JobRecord,
        lease: &LeaseRecord,
        progress: &mut Progress,
        revision: &mut u64,
    ) -> Result<(), DagDriverError> {
        let now = self.now();
        let module_name = &module.module_name;
        let lease_ref = lease.lease.lease_ref();
        let worker_id = &lease.lease.worker_id;
        match lease.reported_outcome {
            Some(Outcome::Failed) => {
                // `Store::submit` only moves `WorkerReport::Failed` into `VerifyingCentral`
                // once confirmation thresholds (D33 / D41) are satisfied.
                let detail = lease
                    .reported_detail
                    .as_deref()
                    .unwrap_or("edge proof rejected");
                self.clear_module_confirmations(mod_req_id);
                let _ = progress.fail(plan, module_name, FailureClass::ProofRejected, detail);
                *revision = self.save_progress(request_id, *revision, progress, now)?;
                let _ = self
                    .store
                    .conclude_dag_module(&self.config.lane_id, mod_req_id, now)?;
            }
            Some(Outcome::InfraFault) => {
                let class = lease
                    .reported_failure_class
                    .unwrap_or(FailureClass::Environment);
                let detail = lease
                    .reported_detail
                    .as_deref()
                    .unwrap_or("module execution failed");
                self.clear_module_confirmations(mod_req_id);
                let _ = progress.fail(plan, module_name, class, detail);
                *revision = self.save_progress(request_id, *revision, progress, now)?;
                let _ = self
                    .store
                    .conclude_dag_module(&self.config.lane_id, mod_req_id, now)?;
            }
            Some(Outcome::Passed) => {
                let Some(kproof_sha256) = lease.kproof_sha256.as_deref() else {
                    let _ = progress.fail(
                        plan,
                        module_name,
                        FailureClass::Environment,
                        "submitted pass is missing kproof_sha256",
                    );
                    *revision = self.save_progress(request_id, *revision, progress, now)?;
                    let _ =
                        self.store
                            .conclude_dag_module(&self.config.lane_id, mod_req_id, now)?;
                    return Ok(());
                };
                if !is_valid_sha256_hex(kproof_sha256) {
                    let _ = progress.fail(
                        plan,
                        module_name,
                        FailureClass::Environment,
                        "submitted kproof_sha256 is malformed",
                    );
                    *revision = self.save_progress(request_id, *revision, progress, now)?;
                    let _ =
                        self.store
                            .conclude_dag_module(&self.config.lane_id, mod_req_id, now)?;
                    return Ok(());
                }

                // Count the central review attempt BEFORE invoking kernels so a crashing
                // certificate cannot trigger an infinite crash loop (mirrors `CentralReview`).
                match self.store.begin_verification(&lease_ref, worker_id, now) {
                    Ok(CentralAttempt::Begun { .. }) => {}
                    Ok(CentralAttempt::GaveUp) => {
                        return self.dispute_module_or_fail(
                            request_id,
                            plan,
                            module_name,
                            mod_req_id,
                            &lease_ref,
                            worker_id,
                            FailureClass::Environment,
                            "the center could not review the DAG module certificate",
                            progress,
                            revision,
                        );
                    }
                    Err(StoreError::StaleLease(_)) => return Ok(()),
                    Err(err) => return Err(err.into()),
                }

                let review_req = match self.build_closure_review_request(
                    request_id,
                    parent,
                    plan,
                    module,
                    order,
                    progress,
                    worker_id,
                    kproof_sha256,
                ) {
                    Ok(req) => req,
                    Err(err) => {
                        let _ = progress.fail(
                            plan,
                            module_name,
                            FailureClass::Environment,
                            &format!("cannot prepare closure review: {err}"),
                        );
                        *revision = self.save_progress(request_id, *revision, progress, now)?;
                        let _ = self.store.conclude_dag_module(
                            &self.config.lane_id,
                            mod_req_id,
                            now,
                        )?;
                        return Ok(());
                    }
                };
                let submitted_path = review_req.submitted_kproof_path.clone();
                let upstream_olean_dirs = review_req.upstream_olean_dirs.clone();
                let member_lower = lease.member_id.to_ascii_lowercase();
                let is_central = self.config.central_members.contains(&member_lower);

                // Loading upstream artifacts can consume the remaining budget.
                if self.check_and_expire_deadline(
                    request_id,
                    plan,
                    progress,
                    revision,
                    self.now(),
                )? {
                    return Ok(());
                }
                let verdict = self.reviewer.review_closure(review_req);
                let now = self.now();
                if self.check_and_expire_deadline(request_id, plan, progress, revision, now)? {
                    return Ok(());
                }
                match verdict {
                    ClosureVerdict::Shutdown => {
                        let _ = self.store.postpone_verification(
                            &lease_ref,
                            worker_id,
                            "server is shutting down",
                            now,
                        );
                        return Ok(());
                    }
                    ClosureVerdict::Passed {
                        closure_sha256,
                        theorem_type_digests,
                        raw_module_kproof_sha256,
                    } => {
                        self.seal_reviewed_proof(
                            ReviewedProof {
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
                            },
                            progress,
                            revision,
                        )?;
                    }
                    ClosureVerdict::SourceGuardRejected { detail } => {
                        self.clear_module_confirmations(mod_req_id);
                        let _ =
                            progress.fail(plan, module_name, FailureClass::ProofRejected, &detail);
                        *revision = self.save_progress(request_id, *revision, progress, now)?;
                        let _ = self.store.conclude_dag_module(
                            &self.config.lane_id,
                            mod_req_id,
                            now,
                        )?;
                        self.metrics.reviewed("rejected");
                    }
                    ClosureVerdict::Rejected { detail } => {
                        // Audit CRITICAL #1 (D33 / D41): a single untrusted worker submitting a
                        // forged or invalid `.kproof` MUST NEVER fail the DAG! Require either a
                        // central member or two distinct members (and hand off to `center_only`
                        // when a center machine can run the job).
                        let second_member = if is_central {
                            None
                        } else {
                            let conf = self
                                .confirmations
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner);
                            conf.rejections
                                .get(mod_req_id)
                                .filter(|first| !first.eq_ignore_ascii_case(&member_lower))
                                .cloned()
                        };
                        if is_central {
                            self.clear_module_confirmations(mod_req_id);
                            let _ = progress.fail(
                                plan,
                                module_name,
                                FailureClass::ProofRejected,
                                &detail,
                            );
                            *revision = self.save_progress(request_id, *revision, progress, now)?;
                            let _ = self.store.conclude_dag_module(
                                &self.config.lane_id,
                                mod_req_id,
                                now,
                            )?;
                            self.metrics.reviewed("rejected");
                        } else if let Some(first_member) = second_member {
                            if self.center_decides(mod_job, [&first_member, &member_lower]) {
                                match self
                                    .store
                                    .reject_evidence_for_center(&lease_ref, worker_id, &detail, now)
                                {
                                    Ok(()) => {
                                        self.metrics.reviewed("invalid");
                                        self.wake.notify_waiters();
                                    }
                                    Err(StoreError::StaleLease(_)) => {}
                                    Err(err) => return Err(err.into()),
                                }
                            } else {
                                self.clear_module_confirmations(mod_req_id);
                                let _ = progress.fail(
                                    plan,
                                    module_name,
                                    FailureClass::ProofRejected,
                                    &detail,
                                );
                                *revision =
                                    self.save_progress(request_id, *revision, progress, now)?;
                                let _ = self.store.conclude_dag_module(
                                    &self.config.lane_id,
                                    mod_req_id,
                                    now,
                                )?;
                                self.metrics.reviewed("rejected");
                            }
                        } else {
                            match self
                                .store
                                .reject_evidence(&lease_ref, worker_id, &detail, now)
                            {
                                Ok(()) => {
                                    let mut conf = self
                                        .confirmations
                                        .lock()
                                        .unwrap_or_else(PoisonError::into_inner);
                                    ConfirmationState::record_bounded(
                                        &mut conf.rejections,
                                        mod_req_id,
                                        member_lower,
                                    );
                                    self.metrics.reviewed("invalid");
                                    self.wake.notify_waiters();
                                }
                                Err(StoreError::StaleLease(_)) => {}
                                Err(err) => return Err(err.into()),
                            }
                        }
                    }
                    ClosureVerdict::InvalidCertificate { detail } => {
                        // Audit CRITICAL #1: malformed / wrong-statement / sorry `.kproof` from
                        // an untrusted worker bars that member and requeues the module. Two
                        // distinct members (or a central member) settle as Environment fault
                        // (or route to `center_only` if center can run).
                        let second_member = if is_central {
                            None
                        } else {
                            let conf = self
                                .confirmations
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner);
                            conf.invalid_certificates
                                .get(mod_req_id)
                                .filter(|first| !first.eq_ignore_ascii_case(&member_lower))
                                .cloned()
                        };
                        if is_central {
                            self.clear_module_confirmations(mod_req_id);
                            let _ = progress.fail(
                                plan,
                                module_name,
                                FailureClass::Environment,
                                &detail,
                            );
                            *revision = self.save_progress(request_id, *revision, progress, now)?;
                            let _ = self.store.conclude_dag_module(
                                &self.config.lane_id,
                                mod_req_id,
                                now,
                            )?;
                            self.metrics.reviewed("invalid");
                        } else if let Some(first_member) = second_member {
                            if self.center_decides(mod_job, [&first_member, &member_lower]) {
                                match self
                                    .store
                                    .reject_evidence_for_center(&lease_ref, worker_id, &detail, now)
                                {
                                    Ok(()) => {
                                        self.metrics.reviewed("invalid");
                                        self.wake.notify_waiters();
                                    }
                                    Err(StoreError::StaleLease(_)) => {}
                                    Err(err) => return Err(err.into()),
                                }
                            } else {
                                self.clear_module_confirmations(mod_req_id);
                                let _ = progress.fail(
                                    plan,
                                    module_name,
                                    FailureClass::Environment,
                                    &detail,
                                );
                                *revision =
                                    self.save_progress(request_id, *revision, progress, now)?;
                                let _ = self.store.conclude_dag_module(
                                    &self.config.lane_id,
                                    mod_req_id,
                                    now,
                                )?;
                                self.metrics.reviewed("invalid");
                            }
                        } else {
                            match self
                                .store
                                .reject_evidence(&lease_ref, worker_id, &detail, now)
                            {
                                Ok(()) => {
                                    let mut conf = self
                                        .confirmations
                                        .lock()
                                        .unwrap_or_else(PoisonError::into_inner);
                                    ConfirmationState::record_bounded(
                                        &mut conf.invalid_certificates,
                                        mod_req_id,
                                        member_lower,
                                    );
                                    self.metrics.reviewed("invalid");
                                    self.wake.notify_waiters();
                                }
                                Err(StoreError::StaleLease(_)) => {}
                                Err(err) => return Err(err.into()),
                            }
                        }
                    }
                    ClosureVerdict::ResourceLimit { detail } => {
                        // Audit CRITICAL #1 anti-DoS: a single untrusted worker inflating a
                        // `.kproof` past 256 MiB / kernel OOM cannot kill the DAG alone.
                        let confirmed = is_central || {
                            let conf = self
                                .confirmations
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner);
                            conf.resource_limits
                                .get(mod_req_id)
                                .is_some_and(|first| !first.eq_ignore_ascii_case(&member_lower))
                        };
                        if confirmed {
                            self.clear_module_confirmations(mod_req_id);
                            let _ = progress.fail(
                                plan,
                                module_name,
                                FailureClass::ResourceLimit,
                                &detail,
                            );
                            *revision = self.save_progress(request_id, *revision, progress, now)?;
                            let _ = self.store.conclude_dag_module(
                                &self.config.lane_id,
                                mod_req_id,
                                now,
                            )?;
                            self.metrics.reviewed("unfinished");
                        } else {
                            {
                                let mut conf = self
                                    .confirmations
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner);
                                ConfirmationState::record_bounded(
                                    &mut conf.resource_limits,
                                    mod_req_id,
                                    member_lower,
                                );
                            }
                            self.dispute_module_or_fail(
                                request_id,
                                plan,
                                module_name,
                                mod_req_id,
                                &lease_ref,
                                worker_id,
                                FailureClass::ResourceLimit,
                                &detail,
                                progress,
                                revision,
                            )?;
                        }
                    }
                    ClosureVerdict::Inconclusive { detail } => {
                        // Audit CRITICAL #1 (D40): dispute & requeue to another member on first
                        // occurrence; only fail the DAG once `dispute_evidence` settles
                        // (second distinct member disputed or attempts exhausted).
                        self.dispute_module_or_fail(
                            request_id,
                            plan,
                            module_name,
                            mod_req_id,
                            &lease_ref,
                            worker_id,
                            FailureClass::Environment,
                            &detail,
                            progress,
                            revision,
                        )?;
                    }
                }
            }
            Some(Outcome::NotRun) | None => {}
        }
        Ok(())
    }
}
