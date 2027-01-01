use super::{lock, now_ms, parse, CanaryDesk, StoreError, TrustRecord, LOG_TARGET};
use pmev_scheduler::stealth_canary::{CanaryJudgement, CanaryViolation, DispatchedCanary};
use pmev_store::{QuarantineOrder, ReportedCanary, WorkerTrust};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

const JUDGED_PER_ROUND: u32 = 256;

pub(super) enum Disposition {
    Finished,
    Deferred,
}

pub(crate) fn trust_record(trust: &WorkerTrust) -> TrustRecord {
    TrustRecord {
        state: trust.state,
        canary_passed: trust.canary_passed,
        canary_failed: trust.canary_failed,
        custody_passed: trust.custody_passed,
        custody_failed: trust.custody_failed,
        spot_audit_passed: trust.spot_audit_passed,
        spot_audit_failed: trust.spot_audit_failed,
        canary_due: trust.canary_due,
        quarantined_by: trust.quarantined_by.clone(),
    }
}

pub(crate) fn write_back(record: TrustRecord, trust: &mut WorkerTrust) {
    *trust = WorkerTrust {
        state: record.state,
        canary_passed: record.canary_passed,
        canary_failed: record.canary_failed,
        custody_passed: record.custody_passed,
        custody_failed: record.custody_failed,
        spot_audit_passed: record.spot_audit_passed,
        spot_audit_failed: record.spot_audit_failed,
        canary_due: record.canary_due,
        quarantined_by: record.quarantined_by,
    };
}

impl CanaryDesk {
    // Keep blocked reports for the original checker. Make the forgotten
    // environment visible even after generation or its lane was disabled.
    fn warn_missing_checkers(&self, environments: &[String]) {
        {
            let mut last = lock(&self.last_pending_check);
            if last.is_some_and(|t| t.elapsed() < Duration::from_secs(60)) {
                return;
            }
            *last = Some(Instant::now());
        }
        match self.store.pending_canary_counts() {
            Ok(pending) => {
                for (environment, count) in pending {
                    if environments.binary_search(&environment).is_err() {
                        tracing::warn!(target: LOG_TARGET, %environment, count,
                            "submitted canaries await a trusted checker for this environment");
                    }
                }
            }
            Err(_) => tracing::warn!(target: LOG_TARGET, "cannot count pending canaries"),
        }
    }

    pub(super) fn judge_all(&self) {
        // Filter at the store, before LIMIT. A checker-less environment can
        // retain any number of submitted leases while the other lanes drain.
        let environments: Vec<_> = lock(&self.entries)
            .iter()
            .filter(|(_, entry)| !entry.fingerprint.trim().is_empty())
            .map(|(environment, _)| environment.clone())
            .collect();
        self.warn_missing_checkers(&environments);
        if environments.is_empty() {
            return;
        }
        let cursor = self.judge_cursor.load(Ordering::Relaxed);
        let reported =
            match self
                .store
                .reported_canaries_for(&environments, JUDGED_PER_ROUND, cursor)
            {
                Ok(reported) => reported,
                Err(_) => {
                    tracing::warn!(target: LOG_TARGET, "cannot list canary results");
                    return;
                }
            };
        let count = reported.len();
        let mut skipped = 0;
        for canary in reported {
            let Some(fingerprint) = self.fingerprint(&canary.environment_id) else {
                skipped += 1;
                continue;
            };
            match self.judge(canary, &fingerprint) {
                Ok(Disposition::Finished) => {}
                Ok(Disposition::Deferred) => skipped += 1,
                Err(_) => {
                    skipped += 1;
                    tracing::error!(target: LOG_TARGET, "cannot judge a canary");
                }
            }
        }
        // Settled rows disappear. Skip errors and reports waiting for their
        // original checker. A full page with no progress waits for the next
        // tick or an external wake before advancing to the following page.
        // Return to the oldest row after a clean page. A permanently nonzero
        // offset could starve a recovered row under sustained high load.
        let next_cursor = if skipped == 0 {
            0
        } else {
            cursor.saturating_add(skipped as u64)
        };
        self.judge_cursor.store(next_cursor, Ordering::Relaxed);
        if count == JUDGED_PER_ROUND as usize && skipped < count {
            self.judge_poke.notify_one();
        }
    }

    fn judge(
        &self,
        reported: ReportedCanary,
        fingerprint: &str,
    ) -> Result<Disposition, StoreError> {
        // Use the job kind, never a parse failure, to choose the ledger.
        if reported.is_draft_probe {
            return self.judge_probe(reported, fingerprint);
        }
        if reported.is_formal_probe {
            return self
                .judge_formal_probe(reported, fingerprint)
                .map(|()| Disposition::Finished);
        }
        let ReportedCanary {
            canary_id,
            record,
            worker_id,
            member_id,
            outcome,
            environment_id,
            lease,
            ..
        } = reported;
        let Some(canary) = parse(&record)
            .filter(|r| {
                r.canary_id == canary_id
                    && r.task.request.request_id == lease.request_id
                    && r.task.request.environment_id == environment_id
            })
            .and_then(|record| DispatchedCanary::resume(record, worker_id.clone(), member_id))
        else {
            tracing::error!(target: LOG_TARGET, "a reported canary is damaged and withdrawn");
            self.store.conclude_canary(&canary_id, now_ms())?;
            return Ok(Disposition::Finished);
        };
        let judgement = canary.judge(outcome, fingerprint, now_ms());
        let counter = match &judgement {
            CanaryJudgement::Caught => &self.metrics.canaries_caught,
            CanaryJudgement::FalsePass(_) => &self.metrics.canaries_false_pass,
            CanaryJudgement::Inconclusive | CanaryJudgement::Void => {
                if self.store.conclude_canary(&canary_id, now_ms())? {
                    self.metrics.canaries_void.add(1);
                }
                return Ok(Disposition::Finished);
            }
        };
        let is_false_pass = matches!(&judgement, CanaryJudgement::FalsePass(_));
        let settled = self
            .store
            .settle_canary(&canary_id, now_ms(), move |trust| {
                let mut record = trust_record(trust);
                let change = record.record_canary(&judgement);
                write_back(record, trust);
                match &judgement {
                    // `None` for a worker in quarantine already.
                    CanaryJudgement::FalsePass(violation) if change.is_some() => {
                        Some(order(violation))
                    }
                    _ => None,
                }
            })?;
        if settled {
            counter.add(1);
        }
        if is_false_pass {
            self.capacity_reports.set_center_draining(&worker_id, true);
            // Immediately remove quarantined worker from P2P seeder pool (D37 / Audit MEDIUM #7).
            if let Some(p2p) = &self.p2p {
                p2p.remove(&worker_id);
            }
        }
        Ok(Disposition::Finished)
    }
}

pub(super) fn order(violation: &CanaryViolation) -> QuarantineOrder {
    QuarantineOrder {
        worker_id: violation.worker_id().to_owned(),
        reason: CanaryViolation::REASON.to_owned(),
        canary_kind: Some(violation.mutation_kind().as_str().to_owned()),
        sample_request_id: Some(violation.sample_request_id().to_owned()),
    }
}
