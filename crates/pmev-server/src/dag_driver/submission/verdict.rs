//! Apply a closure verdict, including confirmation by distinct members.

use super::{DagDriver, DagDriverError, ReviewContext, ReviewedProof};
use crate::dag_driver::{ClosureVerdict, ConfirmationState};
use pmev_contract::pm_v1::FailureClass;
use pmev_scheduler::dag_l2::Progress;
use pmev_store::StoreError;
use std::sync::PoisonError;

impl DagDriver {
    pub(super) fn apply_closure_verdict(
        &self,
        verdict: ClosureVerdict,
        context: ReviewContext<'_>,
        progress: &mut Progress,
        revision: &mut u64,
    ) -> Result<(), DagDriverError> {
        let ReviewContext {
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
            mod_job,
            member_lower,
            is_central,
            now,
        } = context;
        let module_name = &module.module_name;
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
                let _ = progress.fail(plan, module_name, FailureClass::ProofRejected, &detail);
                *revision = self.save_progress(request_id, *revision, progress, now)?;
                let _ = self
                    .store
                    .conclude_dag_module(&self.config.lane_id, mod_req_id, now)?;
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
                    let _ = progress.fail(plan, module_name, FailureClass::ProofRejected, &detail);
                    *revision = self.save_progress(request_id, *revision, progress, now)?;
                    let _ =
                        self.store
                            .conclude_dag_module(&self.config.lane_id, mod_req_id, now)?;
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
                    let _ = progress.fail(plan, module_name, FailureClass::Environment, &detail);
                    *revision = self.save_progress(request_id, *revision, progress, now)?;
                    let _ =
                        self.store
                            .conclude_dag_module(&self.config.lane_id, mod_req_id, now)?;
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
                        let _ =
                            progress.fail(plan, module_name, FailureClass::Environment, &detail);
                        *revision = self.save_progress(request_id, *revision, progress, now)?;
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
                    let _ = progress.fail(plan, module_name, FailureClass::ResourceLimit, &detail);
                    *revision = self.save_progress(request_id, *revision, progress, now)?;
                    let _ =
                        self.store
                            .conclude_dag_module(&self.config.lane_id, mod_req_id, now)?;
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
        Ok(())
    }
}
