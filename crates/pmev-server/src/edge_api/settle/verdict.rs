//! Sign and persist one eligible terminal verdict.

use super::{is_dag, Settler};
use crate::now_ms;
use pmev_arbiter::receipt_signer::receipt_worker_id;
use pmev_contract::pm_v1::{FailureClass, Outcome, Receipt};
use pmev_store::{PendingVerification, StoreError, Verdict};

impl Settler {
    pub(super) fn settle(&self, item: &PendingVerification) -> Result<(), StoreError> {
        let (class, trusted) = match item.reported_outcome {
            Outcome::Failed => (FailureClass::ProofRejected, true),
            Outcome::InfraFault => {
                let class = item.reported_failure_class;
                (class.unwrap_or(FailureClass::Environment), false)
            }
            Outcome::Passed | Outcome::NotRun => return Ok(()),
        };
        let job = self
            .store
            .job(&item.lane_id, &item.lease.request_id)?
            .ok_or(StoreError::UnknownJob)?;
        // DAG jobs (`lean4:dag-l2` and `lean4:dag-module`) are owned by `DagDriver`.
        // `lean4:dag-module` must never be signed; `DagDriver` retires it via
        // `store.conclude_dag_module`.
        if is_dag(&job.request) {
            return Ok(());
        }
        let Some(keys) = self.lanes.get(&item.lane_id).cloned() else {
            return Err(StoreError::Invalid("lane is not configured"));
        };
        let mut lease = item.lease.execution_lease();
        let mut detail = item.reported_detail.clone();
        if self.store.is_pilot(&item.lease.lease_id)? {
            lease.worker_id = keys
                .canonical_worker
                .clone()
                .ok_or(StoreError::Invalid("missing pilot signing identity"))?;
            if item.reported_outcome == Outcome::Failed {
                let id = match self.store.formal_decision(&item.lease.lease_id)? {
                    Some(Some(id)) => id,
                    Some(None) => return Ok(()),
                    None => {
                        // Startup recovery does only local work. A dedicated
                        // background dispatcher contacts the Host.
                        self.store.freeze_formal(
                            &item.lease.lease_ref(),
                            &item.lease.worker_id,
                            None,
                        )?;
                        return Ok(());
                    }
                };
                detail = Some(
                    pmev_contract::pm_v1::decision_detail(&id, detail.as_deref())
                        .ok_or(StoreError::Invalid("invalid formal decision"))?,
                );
            }
        } else if let Some(canonical) = &keys.canonical_worker {
            lease.worker_id =
                receipt_worker_id(&job.request.capability, &item.lease.worker_id, canonical)
                    .to_owned();
        }
        let receipt = Receipt::from_request_and_lease(
            &job.request,
            &lease,
            item.reported_outcome,
            Some(class),
            trusted,
            detail,
        );
        let signed = keys
            .signer
            .sign(&receipt)
            .map_err(|_| StoreError::Invalid("receipt cannot be signed"))?;
        // A newer lease can win while this page waits. Only persist the
        // sidecar after the writer has checked the exact lease and receipt.
        self.store.complete_with_sidecar(
            &item.lease.lease_ref(),
            &item.lease.worker_id,
            Verdict::Signed(signed),
            now_ms(),
            move |signed| {
                keys.signer
                    .persist(signed)
                    .map_err(|_| StoreError::Invalid("receipt cannot be saved"))
            },
        )?;
        if let Some(waiters) = &self.status_waiters {
            waiters.notify_request(&item.lease.request_id);
        }
        Ok(())
    }
}
