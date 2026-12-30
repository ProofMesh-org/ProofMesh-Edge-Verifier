//! Handle submitted module reports and apply the central review verdict.

mod seal;
mod verdict;

use super::{DagDriver, DagDriverError};

use pmev_contract::edge_v2::LeaseRef;
use pmev_contract::pm_v1::{is_valid_sha256_hex, FailureClass, LeanPayload, Outcome};
use pmev_scheduler::dag_l2::{Module, Order, Plan, Progress};
use pmev_store::{CentralAttempt, JobRecord, LeaseRecord, StoreError};
use std::collections::BTreeMap;
use std::path::PathBuf;

// Preserve the inputs and timestamp from the completed closure review.
struct ReviewContext<'a> {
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
    mod_job: &'a JobRecord,
    member_lower: String,
    is_central: bool,
    now: u64,
}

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
                self.apply_closure_verdict(
                    verdict,
                    ReviewContext {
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
                    },
                    progress,
                    revision,
                )?;
            }
            Some(Outcome::NotRun) | None => {}
        }
        Ok(())
    }
}
