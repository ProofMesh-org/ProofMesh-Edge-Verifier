//! Sign and settle parent DAGs, retire internal jobs and commit progress.

use super::{DagDriver, DagDriverError};

use pmev_arbiter::receipt_signer::receipt_worker_id;
use pmev_contract::pm_v1::{
    is_valid_sha256_hex, sanitize_detail, FailureClass, LeanPayload, Outcome, Receipt, Request,
};
use pmev_scheduler::dag_l2::{module_task_id, DagOutcome, Plan, Progress, Role, DAG_CAPABILITY};
use pmev_store::{CompletionStatus, Store, StoreError, Verdict};

impl DagDriver {
    pub(super) fn finish_dag(
        &self,
        request_id: &str,
        parent: &LeanPayload,
        plan: &Plan,
        progress: &Progress,
        now: u64,
    ) -> Result<(), DagDriverError> {
        let Some(outcome) = progress.outcome(plan) else {
            return Ok(());
        };
        // Never sign anything other than the outer `lean4:dag-l2` job.
        if parent.request.capability != DAG_CAPABILITY {
            return Err(DagDriverError::Config(
                "refusing to sign non-DAG capability",
            ));
        }
        // Terminal progress is durable. Keep the parent discoverable until every
        // child has released its lease, including after a partial retirement.
        self.retire_all_modules(parent, plan, progress, now)?;
        let lease = self.store.settle_dag(
            &self.config.lane_id,
            request_id,
            &self.config.canonical_worker_id,
            now,
        )?;
        let mut exec_lease = lease.execution_lease();
        exec_lease.worker_id = receipt_worker_id(
            &parent.request.capability,
            &lease.worker_id,
            &self.config.canonical_worker_id,
        )
        .to_owned();

        match outcome {
            DagOutcome::Complete => {
                if let Some(closure_sha256) = progress
                    .closure_sha256(plan)
                    .filter(|s| is_valid_sha256_hex(s))
                {
                    let receipt = Receipt::from_request_and_lease(
                        &parent.request,
                        &exec_lease,
                        Outcome::Passed,
                        None,
                        true,
                        None,
                    );
                    let signed = self.signer.issue(&receipt)?;
                    self.signer.persist(&signed)?;
                    match self.store.complete_dag_passed(
                        &lease.lease_ref(),
                        &lease.worker_id,
                        signed,
                        closure_sha256,
                        now,
                    ) {
                        Ok(CompletionStatus::Completed | CompletionStatus::Replayed)
                        | Err(StoreError::AlreadySettled) => {}
                        Err(err) => return Err(DagDriverError::Store(err)),
                    }
                } else {
                    let receipt = Receipt::from_request_and_lease(
                        &parent.request,
                        &exec_lease,
                        Outcome::InfraFault,
                        Some(FailureClass::Environment),
                        false,
                        Some("missing verified full-closure certificate digest".into()),
                    );
                    let signed = self.signer.issue(&receipt)?;
                    self.signer.persist(&signed)?;
                    complete_non_passed(&self.store, &lease, signed, now)?;
                }
            }
            DagOutcome::Rejected { module } => {
                let detail = match progress.detail(plan, &module) {
                    Some(reason) => sanitize_detail(&format!("module {module} rejected: {reason}")),
                    None => sanitize_detail(&format!("module {module} was rejected")),
                };
                let receipt = Receipt::from_request_and_lease(
                    &parent.request,
                    &exec_lease,
                    Outcome::Failed,
                    Some(FailureClass::ProofRejected),
                    true,
                    detail,
                );
                let signed = self.signer.issue(&receipt)?;
                self.signer.persist(&signed)?;
                complete_non_passed(&self.store, &lease, signed, now)?;
            }
            DagOutcome::Fault { module, class } => {
                let raw_detail = match module {
                    Some(ref m) => match progress.detail(plan, m) {
                        Some(reason) => format!("module {m} fault: {reason}"),
                        None => format!("module {m} failed ({class:?})"),
                    },
                    None if class == FailureClass::Timeout => {
                        "DAG overall deadline exceeded".into()
                    }
                    None => format!("DAG closure review fault ({class:?})"),
                };
                let receipt = Receipt::from_request_and_lease(
                    &parent.request,
                    &exec_lease,
                    Outcome::InfraFault,
                    Some(class),
                    false,
                    sanitize_detail(&raw_detail),
                );
                let signed = self.signer.issue(&receipt)?;
                self.signer.persist(&signed)?;
                complete_non_passed(&self.store, &lease, signed, now)?;
            }
        }

        Ok(())
    }

    pub(super) fn settle_corrupt(
        &self,
        request: &Request,
        detail: &str,
        now: u64,
    ) -> Result<(), DagDriverError> {
        if request.capability != DAG_CAPABILITY {
            return Err(DagDriverError::Config(
                "refusing to sign non-DAG capability",
            ));
        }
        for child in self
            .store
            .bound_dag_modules(self.lane_id(), &request.request_id)?
        {
            self.store
                .conclude_dag_child(self.lane_id(), &request.request_id, &child, now)?;
            self.clear_module_confirmations(&child);
        }
        let lease = self.store.settle_dag(
            &self.config.lane_id,
            &request.request_id,
            &self.config.canonical_worker_id,
            now,
        )?;
        let mut exec_lease = lease.execution_lease();
        exec_lease.worker_id = receipt_worker_id(
            &request.capability,
            &lease.worker_id,
            &self.config.canonical_worker_id,
        )
        .to_owned();
        let receipt = Receipt::from_request_and_lease(
            request,
            &exec_lease,
            Outcome::InfraFault,
            Some(FailureClass::Environment),
            false,
            sanitize_detail(detail),
        );
        let signed = self.signer.issue(&receipt)?;
        self.signer.persist(&signed)?;
        complete_non_passed(&self.store, &lease, signed, now)?;
        Ok(())
    }

    fn retire_all_modules(
        &self,
        parent: &LeanPayload,
        plan: &Plan,
        progress: &Progress,
        now: u64,
    ) -> Result<(), DagDriverError> {
        for module in plan.modules() {
            if module.role != Role::Proof {
                continue;
            }
            let Some(order) = progress.order(plan, &module.module_name) else {
                continue;
            };
            let mod_req_id = module_task_id(parent, &order);
            self.store.conclude_dag_child(
                self.lane_id(),
                &parent.request.request_id,
                &mod_req_id,
                now,
            )?;
            self.clear_module_confirmations(&mod_req_id);
        }
        Ok(())
    }

    pub(super) fn save_progress(
        &self,
        request_id: &str,
        expected_revision: u64,
        progress: &Progress,
        now: u64,
    ) -> Result<u64, DagDriverError> {
        Ok(self.store.save_dag(
            &self.config.lane_id,
            request_id,
            expected_revision,
            progress.to_json(),
            now,
        )?)
    }
}

fn complete_non_passed(
    store: &Store,
    lease: &pmev_store::JobLease,
    signed: pmev_contract::pm_v1::SignedReceipt,
    now: u64,
) -> Result<(), DagDriverError> {
    match store.complete(
        &lease.lease_ref(),
        &lease.worker_id,
        Verdict::Signed(signed),
        now,
    ) {
        Ok(CompletionStatus::Completed | CompletionStatus::Replayed)
        | Err(StoreError::AlreadySettled) => Ok(()),
        Err(err) => Err(DagDriverError::Store(err)),
    }
}
