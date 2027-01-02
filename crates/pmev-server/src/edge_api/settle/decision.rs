//! Only the Host may select the lease that can settle a pilot job.
use crate::config::CallbackConfig;
use crate::edge_api::formal::{center_scope, decide, request_sha256, DecisionRequest};
use crate::edge_api::FinalReview;
use crate::http_util::{stopped, BlockingGate};
use crate::now_ms;
use pmev_contract::pm_v1::Request;
use pmev_store::{FormalPurpose, JobLease, Store, StoreError};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{watch, Notify};

impl super::Settler {
    /// The store remembers unresolved requests. A slow or failed callback
    /// takes only this slot, and retries after the other frozen leases.
    pub(in crate::edge_api) async fn run_decisions(
        self: Arc<Self>,
        settle: Arc<Notify>,
        review: Option<Arc<dyn FinalReview>>,
        wake: Arc<Notify>,
        mut shutdown: watch::Receiver<bool>,
    ) {
        let gate = BlockingGate::new(1, Duration::from_secs(5));
        let mut cursor = None;
        let mut failed = false;
        while !*shutdown.borrow() {
            let this = self.clone();
            let result = gate
                .run(move || {
                    let answer = this.decide_next(&mut cursor);
                    Ok((cursor, answer))
                })
                .await;
            let delay = match result {
                Ok((after, Ok(Some(request_id)))) => {
                    cursor = after;
                    if let Some(review) = &review {
                        review.notify();
                    }
                    if let Some(waiters) = &self.status_waiters {
                        waiters.notify_request(&request_id);
                    }
                    settle.notify_one();
                    wake.notify_waiters();
                    continue;
                }
                Ok((_, Ok(None))) => {
                    // A later, successful lease must not mask an unresolved
                    // one. Resume issuing only after a complete clean sweep.
                    if !failed {
                        if let Some(review) = &review {
                            review.set_decisions_healthy(true);
                        }
                    }
                    failed = false;
                    cursor = None;
                    Duration::from_secs(1)
                }
                other => {
                    failed = true;
                    if let Some(review) = &review {
                        review.set_decisions_healthy(false);
                    }
                    cursor = other.ok().and_then(|(after, _)| after);
                    tracing::warn!("formal decision unresolved, keeping the lease frozen");
                    Duration::from_secs(5)
                }
            };
            tokio::select! {
                () = stopped(&mut shutdown) => return,
                () = tokio::time::sleep(delay) => {}
            }
        }
    }

    fn decide_next(&self, cursor: &mut Option<String>) -> Result<Option<String>, StoreError> {
        let Some((lane_id, lease, digest)) = self.store.next_formal_decision(cursor.as_deref())?
        else {
            return Ok(None);
        };
        *cursor = Some(lease.lease_id.clone());
        let job = self
            .store
            .job(&lane_id, &lease.request_id)?
            .ok_or(StoreError::UnknownJob)?;
        authorize_decision(
            &self.store,
            self.callback.as_ref(),
            &lane_id,
            &job.request,
            &lease,
            digest.as_deref(),
        )?;
        Ok(Some(lease.request_id))
    }
}

/// Recheck the exact frozen lease before network I/O. A lost reply leaves
/// the lease frozen for the identical retry.
fn authorize_decision(
    store: &Store,
    callback: Option<&CallbackConfig>,
    lane_id: &str,
    request: &Request,
    lease: &JobLease,
    certificate: Option<&str>,
) -> Result<(), StoreError> {
    let callback = callback.ok_or(StoreError::Invalid("missing formal callback"))?;
    let reference = lease.lease_ref();
    let binding = store.freeze_formal(&reference, &lease.worker_id, certificate)?;
    let (member_id, scope, permit_id, generation) = match binding {
        Some(binding) => {
            let permit = binding.permit;
            if binding.purpose != FormalPurpose::Work
                || permit.worker_id != lease.worker_id
                || permit.environment_id != request.environment_id
                || certificate.is_none()
            {
                return Err(StoreError::VerdictNotPermitted("invalid computation grant"));
            }
            (
                permit.member_id,
                permit.scope,
                Some(permit.permit_id),
                permit.generation,
            )
        }
        None => {
            // Use the immutable execution identity, never the receipt alias
            // or an updated worker profile, even after a restart.
            let record = store
                .lease_history(lane_id, &lease.request_id)?
                .into_iter()
                .find(|r| r.active && r.lease.lease_ref() == reference)
                .ok_or(StoreError::StaleLease("missing center lease"))?;
            (
                record.member_id,
                center_scope(&request.environment_id),
                None,
                0,
            )
        }
    };
    let input = DecisionRequest {
        request_id: request.request_id.clone(),
        request_sha256: request_sha256(request),
        worker_id: lease.worker_id.clone(),
        member_id,
        scope,
        permit_id,
        generation,
        lease_id: lease.lease_id.clone(),
        lease_epoch: lease.epoch,
        attempt: lease.attempt,
        certificate_sha256: certificate.map(str::to_owned),
        passed: certificate.is_some(),
    };
    let answer = decide(callback, &input).map_err(StoreError::Invalid)?;
    if answer.retired {
        return store.retire_formal(&reference, &lease.worker_id, certificate, now_ms());
    }
    let decision_id = answer.approved.then_some(answer.decision_id);
    store.decide_formal(
        &reference,
        &lease.worker_id,
        certificate,
        decision_id.as_deref(),
        now_ms(),
    )
}
