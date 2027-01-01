//! A local certificate exam precedes any business dispatch. Later audits
//! require a distinct signed origin and a genuine eligible business pick.
use super::draft::{sample::Sample, scope};
use super::{
    dispatch, judge, now_ms, CanaryDesk, DispatchTarget, LaneCanaries, OsRandom, StoreError,
    TrustRecord, WorkerRecord, MAX_AGE_MS,
};
use pmev_contract::{edge_v2::TrustState, pm_v1::Outcome, tier::HOME_SMALL_LEAF_ESTIMATE_MB};
use pmev_scheduler::stealth_canary::{CanaryJudgement, DispatchedCanary};
use pmev_store::{
    ClaimFilter, ClaimedJob, FormalPermit, FormalProgress, FormalPurpose, ReportedCanary,
};

#[cfg(test)]
mod tests;

pub(crate) fn formal_scope(draft_scope: &str) -> String {
    crate::edge_api::sha256_hex(format!("formal-v1\n{draft_scope}").as_bytes())
}

pub(crate) fn formal_ready(p: &FormalProgress) -> bool {
    p.positive > 0 && p.negative > 0
}

fn scoped_trust(p: &FormalProgress, custody_failed: u32, spot_audit_failed: u32) -> TrustRecord {
    TrustRecord {
        canary_passed: p.caught,
        custody_failed,
        spot_audit_failed,
        canary_due: p.audit_due,
        ..Default::default()
    }
}

/// Promotion changes sampling frequency only. Current permit, draft and
/// device health remain mandatory at every claim and capacity observation.
pub(crate) fn formal_promoted(p: &FormalProgress, worker: &WorkerRecord) -> bool {
    worker.trust_state == TrustState::Probation
        && formal_ready(p)
        && p.approved > 0
        && scoped_trust(p, worker.custody_failed, worker.spot_audit_failed).qualifies_for_active()
}

impl CanaryDesk {
    /// Current local promotion status for a center operator. This reports
    /// no audit debt, timing, sample or assessment details to the worker.
    pub fn formal_promoted(&self, permit: &FormalPermit) -> Result<bool, StoreError> {
        if self.capacity_reports.audit_unavailable()
            || !self.store.formal_eligible(permit, now_ms())?
            || self.check_formal_scope(permit).is_err()
        {
            return Ok(false);
        }
        let worker = self
            .store
            .worker(&permit.worker_id)?
            .ok_or(StoreError::UnknownWorker)?;
        Ok(formal_promoted(
            &self.store.formal_progress(permit)?,
            &worker,
        ))
    }

    /// Called only with an eligible business job in hand. A lack of
    /// independent stock preserves the debt. Errors abort the entire pick.
    pub(in crate::edge_api) fn pick_restricted(
        &self,
        permit: &FormalPermit,
        memory_cap_mb: u32,
        memory_class: Option<pmev_contract::edge_v2::MemoryClass>,
        pick: Option<&crate::scheduling::Pick>,
    ) -> Result<Option<String>, StoreError> {
        let fingerprint = self.check_formal_scope(permit)?;
        let worker = self
            .store
            .worker(&permit.worker_id)?
            .ok_or(StoreError::UnknownWorker)?;
        let progress = self.store.formal_progress(permit)?;
        if !formal_ready(&progress)
            || worker.trust_state != TrustState::Probation
            || !worker
                .profile
                .member_id
                .eq_ignore_ascii_case(&permit.member_id)
            || self.capacity_reports.audit_unavailable()
        {
            return Err(StoreError::RevisionConflict);
        }
        let mut trust = scoped_trust(&progress, worker.custody_failed, worker.spot_audit_failed);
        if formal_promoted(&progress, &worker) {
            trust.state = TrustState::Active;
        }
        let mut random = OsRandom::default();
        let audit = trust.wants_canary(&mut random);
        if random.broken {
            return Err(StoreError::Busy);
        }
        if !audit {
            return Ok(None);
        }
        if !progress.audit_due {
            self.store.set_formal_audit_due(permit, true)?;
        }
        let mut canaries = LaneCanaries {
            restricted: Some(super::AuditWindow {
                memory_class,
                pick,
                retry_later: false,
            }),
            store: &self.store,
            lane_id: "L1",
            memory_cap_mb,
            assigned: false,
        };
        let target = DispatchTarget {
            worker_id: &permit.worker_id,
            member_id: &permit.member_id,
            capability: "lean4:l1",
            environment_id: &permit.environment_id,
            environment_fingerprint: &fingerprint,
        };
        let pick = dispatch(&mut canaries, target, &mut random, now_ms(), MAX_AGE_MS)?;
        if random.broken {
            return Err(StoreError::Busy);
        }
        let Some(pick) = pick else {
            self.need_restricted_sample(permit, &worker, memory_cap_mb, memory_class);
            return Ok(None);
        };
        if canaries.assigned {
            self.metrics.canary_assigned("L1");
            self.stock_poke.notify_one();
        }
        Ok(Some(pick.task().request.request_id.clone()))
    }

    fn check_formal_scope(&self, permit: &FormalPermit) -> Result<String, StoreError> {
        let env = &permit.environment_id;
        let fingerprint = self.fingerprint(env).ok_or(StoreError::RevisionConflict)?;
        if !self
            .review
            .as_ref()
            .is_some_and(|r| r.formal_ready(env) && r.decisions_healthy())
            || permit.scope != formal_scope(&scope(env, &fingerprint))
            || permit.expires_at_ms <= now_ms()
            || self
                .capacity_reports
                .draft_scope()
                .as_deref()
                .map(formal_scope)
                .as_ref()
                != Some(&permit.scope)
        {
            return Err(StoreError::RevisionConflict);
        }
        Ok(fingerprint)
    }

    /// Never wait for Lean on a poll. A miss wakes the bounded stock task
    /// even if the business queue and the entire signed history are empty.
    pub(in crate::edge_api) fn formal_probe(
        &self,
        filter: &ClaimFilter,
        permit: &FormalPermit,
        slots: u32,
    ) -> Result<Option<ClaimedJob>, StoreError> {
        self.formal_probe_with_clock(filter, permit, slots, now_ms)
    }

    fn formal_probe_with_clock(
        &self,
        filter: &ClaimFilter,
        permit: &FormalPermit,
        slots: u32,
        issue_time: impl FnOnce() -> u64,
    ) -> Result<Option<ClaimedJob>, StoreError> {
        if slots == 0
            || filter.trusted
            || filter.lane_id != "L1"
            || filter.worker_id != permit.worker_id
            || filter.memory_cap_mb < HOME_SMALL_LEAF_ESTIMATE_MB
            || !filter.environment_ids.contains(&permit.environment_id)
            || !filter.capabilities.iter().any(|c| c == "lean4:l1")
        {
            return Ok(None);
        }
        self.check_formal_scope(permit)?;
        let p = self.store.formal_progress(permit)?;
        if formal_ready(&p) {
            return Ok(None);
        }
        let negative = p.positive > 0;
        let env = &permit.environment_id;
        let Some(sample) = self.store.formal_probe_sample(
            Some(&permit.worker_id),
            env,
            &permit.scope,
            negative,
        )?
        else {
            self.request_formal_probe(negative);
            return Ok(None);
        };
        let payload = self.store.load_payload("L1", &sample.request_id)?;
        // Reports revalidate the sample at the persisted lease issue time.
        let issued_at = issue_time();
        if !Sample::decode(
            &sample.record,
            &sample.canary_id,
            &sample.request_id,
            &permit.scope,
            issued_at,
            true,
        )
        .is_some_and(|s| s.rejection.is_some() == negative && s.matches(&payload, env, "lean4:l1"))
        {
            self.store
                .withdraw_queued_probe(&sample.canary_id, now_ms())?;
            self.request_formal_probe(negative);
            return Ok(None);
        }
        self.check_formal_scope(permit)?;
        self.store.claim_formal(
            ClaimFilter {
                request_id: Some(sample.request_id),
                capabilities: vec!["lean4:l1".into()],
                ..filter.clone()
            },
            slots,
            permit,
            FormalPurpose::Probe,
            issued_at,
        )
    }

    pub(super) fn judge_formal_probe(
        &self,
        report: ReportedCanary,
        fingerprint: &str,
    ) -> Result<(), StoreError> {
        let expected = formal_scope(&scope(&report.environment_id, fingerprint));
        let withdraw = || {
            self.store
                .conclude_canary(&report.canary_id, now_ms())
                .map(drop)
        };
        let Some(sample) = Sample::decode(
            &report.record,
            &report.canary_id,
            &report.lease.request_id,
            &expected,
            report.lease_issued_at_ms,
            true,
        ) else {
            return withdraw();
        };
        let payload = self.store.load_payload("L1", &report.lease.request_id)?;
        if report.lane_id != "L1" || !sample.matches(&payload, &report.environment_id, "lean4:l1") {
            return withdraw();
        }
        let positive = sample.rejection.is_none();
        let mut order = None;
        let correct = if let Some(record) = sample.rejection {
            let Some(test) = DispatchedCanary::resume(
                record,
                report.worker_id.clone(),
                report.member_id.clone(),
            ) else {
                return withdraw();
            };
            match test.judge(report.outcome, fingerprint, report.submitted_at_ms) {
                CanaryJudgement::Caught => true,
                CanaryJudgement::FalsePass(v) => {
                    order = Some(judge::order(&v));
                    false
                }
                CanaryJudgement::Void | CanaryJudgement::Inconclusive => return withdraw(),
            }
        } else if report.outcome == Outcome::Passed {
            let (Some(sha), Some(size)) = (report.kproof_sha256.clone(), report.kproof_size_bytes)
            else {
                return withdraw();
            };
            // Missing or inconclusive kernels leave the lease and bytes
            // pending. No SQLite writer is held across compilation/replay.
            self.review
                .as_ref()
                .and_then(|r| r.review_probe(payload, report.worker_id.clone(), sha, size))
                .ok_or(StoreError::Busy)?
        } else {
            false
        };
        if self.fingerprint(&report.environment_id).as_deref() != Some(fingerprint) {
            return Err(StoreError::RevisionConflict);
        }
        let block = order.is_some();
        let worker = report.worker_id.clone();
        if self
            .store
            .settle_formal_probe(report, positive, correct, order, now_ms())?
            && block
        {
            self.capacity_reports.set_center_draining(&worker, true);
            if let Some(p2p) = &self.p2p {
                p2p.remove(&worker);
            }
        }
        Ok(())
    }
}
