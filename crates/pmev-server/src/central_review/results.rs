//! Record review outcomes, resolve disputes and persist signed receipts.

use super::{lock, pause, CentralReview, State, Work, LOG_TARGET};
use crate::now_ms;
use pmev_arbiter::final_review::{Basis, Review};
use pmev_contract::pm_v1::FailureClass;
use pmev_store::{JobLease, StoreError};

/// How often the store or the receipt directory may fail to take one result, before the
/// thread is freed and the certificate is reviewed again later.
const MAX_RECORDINGS: u32 = 10;
/// Reviews of one certificate without a verdict of the kernels before another member has
/// to try, see decision D40.
const MAX_INCONCLUSIVE: u32 = 2;
/// First rejections kept until another member confirms them.
const MAX_REJECTIONS: usize = 1_024;

impl CentralReview {
    pub(super) fn record_results(&self, state: &mut State) -> Result<(), StoreError> {
        for (request_id, (work, review)) in std::mem::take(&mut state.deferred) {
            match self.store.formal_decision(&work.lease.lease_id)? {
                Some(None) => {
                    state.deferred.insert(request_id, (work, review));
                }
                Some(Some(_)) => {
                    state.results.push((review, 0));
                    state.reviewing.insert(request_id, work);
                }
                None => {} // denied and sent to the center, or retired
            }
        }
        let new = std::mem::take(&mut *lock(&self.inbox.results));
        state
            .results
            .extend(new.into_iter().map(|review| (review, 0)));
        for (review, tries) in std::mem::take(&mut state.results) {
            let request_id = review.request().request_id.clone();
            let Some(work) = state.reviewing.remove(&request_id) else {
                continue;
            };
            match self.record(state, &work, review.clone()) {
                // Someone else settled it meanwhile.
                Ok(()) | Err(StoreError::StaleLease(_) | StoreError::AlreadySettled) => {}
                Err(error @ StoreError::DatabaseCorrupt(_)) => return Err(error),
                Err(_) if tries + 1 < MAX_RECORDINGS => {
                    tracing::warn!(target: LOG_TARGET, lane = %work.lane_id, "cannot record a review yet");
                    state.results.push((review, tries + 1));
                    state.reviewing.insert(request_id, work);
                }
                Err(_) => {
                    tracing::error!(target: LOG_TARGET, lane = %work.lane_id, "cannot record a review");
                    pause(state, work.lease.lease_id, work.attempt);
                }
            }
        }
        Ok(())
    }

    pub(super) fn record(
        &self,
        state: &mut State,
        work: &Work,
        mut review: Review,
    ) -> Result<(), StoreError> {
        if review.request() != &work.request
            || review.worker_id() != work.lease.worker_id
            || review.kproof_sha256() != work.kproof_sha256
        {
            return Err(StoreError::StaleLease(
                "review does not match the assignment",
            ));
        }
        let key = (work.lane_id.clone(), work.lease.request_id.clone());
        if self.store.is_pilot(&work.lease.lease_id)? {
            state.rejections.remove(&key);
            if let Some(refusal) = review.refusal() {
                // Even Guard and kernel rejections cannot turn a restricted
                // certificate into a vote. Only an independent center run
                // can report a definitive failure for this job.
                if review.certificate_is_invalid()
                    && self.store.formal_lease(&work.lease.lease_id)?.is_some()
                {
                    self.store.reject_evidence_for_center(
                        &work.lease.lease_ref(),
                        &work.lease.worker_id,
                        &refusal.detail,
                        now_ms(),
                    )?;
                    self.wake.notify_waiters();
                    self.metrics.reviewed("invalid");
                } else {
                    self.dispute(&work.lease, &refusal.detail)?;
                    self.metrics.reviewed(if review.kernels_disagree() {
                        "disagreement"
                    } else {
                        "unfinished"
                    });
                }
                return Ok(());
            }
            let keys = self
                .lanes
                .get(&work.lane_id)
                .ok_or(StoreError::Invalid("lane is not configured"))?;
            if !keys.pilot || keys.canonical_worker.is_none() {
                return Err(StoreError::Invalid("missing pilot signing identity"));
            }
            let Some(Some(id)) = self.store.formal_decision(&work.lease.lease_id)? else {
                self.store.freeze_formal(
                    &work.lease.lease_ref(),
                    &work.lease.worker_id,
                    Some(&work.kproof_sha256),
                )?;
                // The store is the queue. Excess results and results lost on
                // restart are re-reviewed after the Host's durable approval.
                if state.deferred.len() < MAX_REJECTIONS {
                    state
                        .deferred
                        .insert(work.lease.request_id.clone(), (work.clone(), review));
                }
                return Ok(());
            };
            self.complete(work, review, Some(id))?;
            self.metrics.reviewed("passed");
            return Ok(());
        }
        let Some(refusal) = review.refusal().cloned() else {
            self.complete(work, review, None)?;
            state.rejections.remove(&key);
            self.metrics.reviewed("passed");
            return Ok(());
        };
        let lease = work.lease.lease_ref();
        let worker_id = &work.lease.worker_id;
        if review.kernels_disagree() {
            self.dispute(&work.lease, &refusal.detail)?;
            self.metrics.reviewed("disagreement");
            return Ok(());
        }
        if review.needs_confirmation() {
            // The review knows workers only, and one member may have several.
            let member = self.member(work)?;
            // A machine of the center decides immediately on kernel-refuted proofs
            // (decision D41), even when running first (`trusted_only`), after a server
            // restart, or after `state.rejections` evicted an earlier entry. Never bar
            // or penalize a central member for a genuine kernel refutation.
            if self.is_central(&member) {
                review.confirm_by_center();
                self.complete(work, review, None)?;
                state.rejections.remove(&key);
                self.metrics.reviewed("rejected");
                return Ok(());
            }
            if let Some((first, rejection)) = state.rejections.get(&key) {
                if !first.eq_ignore_ascii_case(&member) && review.confirm(rejection) {
                    // Both may have sent a bad proof on purpose. See decision D41.
                    if self.center_decides(work, [first, &member])? {
                        self.store.reject_evidence_for_center(
                            &lease,
                            worker_id,
                            &refusal.detail,
                            now_ms(),
                        )?;
                        self.metrics.reviewed("invalid");
                        self.wake.notify_waiters();
                        return Ok(());
                    }
                    self.complete(work, review, None)?;
                    state.rejections.remove(&key);
                    self.metrics.reviewed("rejected");
                    return Ok(());
                }
            }
            self.reject(work, &refusal.detail)?;
            if state.rejections.len() >= MAX_REJECTIONS {
                // Any of them; its job then takes one more member.
                if let Some(old) = state.rejections.keys().next().cloned() {
                    state.rejections.remove(&old);
                }
            }
            state.rejections.insert(key, (member, review));
            return Ok(());
        }
        if review.certificate_is_invalid() {
            return self.reject(work, &refusal.detail);
        }
        if refusal.basis == Basis::Guard && refusal.class == FailureClass::ProofRejected {
            self.complete(work, review, None)?;
            state.rejections.remove(&key);
            self.metrics.reviewed("rejected");
            return Ok(());
        }
        tracing::warn!(target: LOG_TARGET,
            lane = %work.lane_id,
            attempt = work.attempt,
            reason = %refusal.detail,
            "a central review could not be finished"
        );
        self.metrics.reviewed("unfinished");
        if !review.is_inconclusive() {
            // The certificate had no part in it, so this attempt does not count.
            let ended =
                self.store
                    .postpone_verification(&lease, worker_id, &refusal.detail, now_ms())?;
            if ended.is_none() {
                pause(state, work.lease.lease_id.clone(), work.attempt);
            }
        } else if work.attempt >= MAX_INCONCLUSIVE {
            self.dispute(&work.lease, &refusal.detail)?;
        } else {
            pause(state, work.lease.lease_id.clone(), work.attempt);
        }
        Ok(())
    }

    /// Nothing is proved against the member, but the job goes to another one. See
    /// decisions D34 and D40.
    pub(super) fn dispute(&self, lease: &JobLease, detail: &str) -> Result<(), StoreError> {
        let reference = lease.lease_ref();
        self.store
            .dispute_evidence(&reference, &lease.worker_id, detail, now_ms())?;
        self.wake.notify_waiters();
        Ok(())
    }

    /// The certificate is worthless. The job goes to another member.
    fn reject(&self, work: &Work, detail: &str) -> Result<(), StoreError> {
        let lease = work.lease.lease_ref();
        self.store
            .reject_evidence(&lease, &work.lease.worker_id, detail, now_ms())?;
        self.metrics.reviewed("invalid");
        self.wake.notify_waiters();
        Ok(())
    }

    fn complete(
        &self,
        work: &Work,
        review: Review,
        decision: Option<String>,
    ) -> Result<(), StoreError> {
        let keys = self
            .lanes
            .get(&work.lane_id)
            .cloned()
            .ok_or(StoreError::Invalid("lane is not configured"))?;
        let lease = work.lease.execution_lease();
        // A late review must not overwrite another lease's receipt. Only sign
        // once the writer has fenced this lease and its exact certificate.
        self.store.complete_certificate(
            &work.lease.lease_ref(),
            &work.lease.worker_id,
            &work.kproof_sha256,
            now_ms(),
            move || {
                let canonical = keys.canonical_worker.as_deref().unwrap_or(&lease.worker_id);
                let signed = review
                    .sign_with_decision(&keys.signer, &lease, canonical, decision.as_deref())
                    .map_err(|_| StoreError::Invalid("receipt cannot be signed"))?;
                keys.signer
                    .persist(&signed)
                    .map_err(|_| StoreError::Invalid("receipt cannot be stored"))?;
                Ok(signed)
            },
        )?;
        if let Some(waiters) = self.status_waiters.get() {
            waiters.notify_request(&work.lease.request_id);
        }
        Ok(())
    }

    pub(super) fn is_central(&self, member: &str) -> bool {
        let lower = member.to_ascii_lowercase();
        self.center
            .get()
            .is_some_and(|center| center.members.contains(&lower))
    }

    /// Whether a machine of the center should try the job before it fails.
    fn center_decides(&self, work: &Work, refused: [&str; 2]) -> Result<bool, StoreError> {
        let Some(center) = self.center.get() else {
            return Ok(false);
        };
        // It had its turn, and is barred from this job.
        if refused.into_iter().any(|m| self.is_central(m)) {
            return Ok(false);
        }
        let job = self
            .store
            .job(&work.lane_id, &work.lease.request_id)?
            .ok_or(StoreError::UnknownJob)?;
        let tier = job.schedule.min_memory_tier;
        Ok((center.can_run)(&job.request.environment_id, tier))
    }

    fn member(&self, work: &Work) -> Result<String, StoreError> {
        self.store
            .lease_history(&work.lane_id, &work.lease.request_id)?
            .into_iter()
            .find(|record| record.lease.lease_id == work.lease.lease_id)
            .map(|record| record.member_id)
            .ok_or(StoreError::UnknownJob)
    }
}
