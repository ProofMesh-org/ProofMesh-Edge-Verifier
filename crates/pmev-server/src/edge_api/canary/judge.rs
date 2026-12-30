use super::{now_ms, parse, CanaryDesk, StoreError, TrustRecord, LOG_TARGET};
use pmev_scheduler::stealth_canary::{CanaryJudgement, CanaryViolation, DispatchedCanary};
use pmev_store::{QuarantineOrder, ReportedCanary, WorkerTrust};

const JUDGED_PER_ROUND: u32 = 256;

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
    pub(super) fn judge_all(&self) {
        let reported = match self.store.reported_canaries(JUDGED_PER_ROUND) {
            Ok(reported) => reported,
            Err(_) => {
                tracing::warn!(target: LOG_TARGET, "cannot list canary results");
                return;
            }
        };
        for canary in reported {
            if self.judge(canary).is_err() {
                tracing::error!(target: LOG_TARGET, "cannot judge a canary");
            }
        }
    }

    fn judge(&self, reported: ReportedCanary) -> Result<(), StoreError> {
        let ReportedCanary {
            canary_id,
            record,
            worker_id,
            member_id,
            outcome,
            ..
        } = reported;
        let Some(canary) = parse(&record)
            .and_then(|record| DispatchedCanary::resume(record, worker_id.clone(), member_id))
        else {
            tracing::error!(target: LOG_TARGET, "a reported canary is damaged and withdrawn");
            return self.store.conclude_canary(&canary_id, now_ms()).map(drop);
        };
        // Without a checker nobody can say whether the environment is still the same.
        // The result waits.
        let Some(fingerprint) = self.fingerprint(&canary.task().request.environment_id) else {
            return Ok(());
        };
        let judgement = canary.judge(outcome, &fingerprint, now_ms());
        let counter = match &judgement {
            CanaryJudgement::Caught => &self.metrics.canaries_caught,
            CanaryJudgement::FalsePass(_) => &self.metrics.canaries_false_pass,
            CanaryJudgement::Inconclusive | CanaryJudgement::Void => {
                if self.store.conclude_canary(&canary_id, now_ms())? {
                    self.metrics.canaries_void.add(1);
                }
                return Ok(());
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
        Ok(())
    }
}

fn order(violation: &CanaryViolation) -> QuarantineOrder {
    QuarantineOrder {
        worker_id: violation.worker_id().to_owned(),
        reason: CanaryViolation::REASON.to_owned(),
        canary_kind: Some(violation.mutation_kind().as_str().to_owned()),
        sample_request_id: Some(violation.sample_request_id().to_owned()),
    }
}
