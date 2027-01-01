//! Admission exercises never enter the real-work canary inventory.
use super::super::{OsRandom, RandomSource, TrustedChecker, MAX_AGE_MS};
use crate::edge_api::sha256_hex;
use crate::now_ms;
use pmev_arbiter::guard_v2::{guard, GuardInput};
use pmev_contract::pm_v1::{
    is_valid_sha256_hex, LeanPayload, Request, DRAFT_CAPABILITY, SCHEMA_VERSION,
};
use pmev_contract::tier::HOME_SMALL_LEAF_ESTIMATE_MB;
use pmev_scheduler::stealth_canary::{
    forge, verify_baseline, CanaryRecord, ConfirmedCanary, EdgeTask, TaskSnapshot,
};
use pmev_store::{JobSchedule, NewCanary, NewJob};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::edge_api::canary) struct Sample {
    pub id: String,
    pub request_id: String,
    pub scope: String,
    pub confirmed_ms: u64,
    pub rejection: Option<CanaryRecord>,
    digest: String,
}

impl Sample {
    pub(super) fn matches_basic(&self, payload: &LeanPayload, environment: &str) -> bool {
        self.matches(payload, environment, DRAFT_CAPABILITY)
    }

    pub(in crate::edge_api::canary) fn matches(
        &self,
        payload: &LeanPayload,
        environment: &str,
        capability: &str,
    ) -> bool {
        payload.request.project_id == "local-admission"
            && payload.request.request_id == self.request_id
            && payload.request.environment_id == environment
            && payload.request.capability == capability
            && sha256_hex(payload.source.as_bytes()) == payload.request.content_sha256
            && payload
                .allowed_imports
                .as_ref()
                .is_some_and(|v| v.is_empty())
            && payload.required_modules.is_empty()
            && payload.target_module.is_none()
            && payload.submitter_member_id.is_none()
            && !payload.allow_sorry
            && self
                .rejection
                .as_ref()
                .is_none_or(|r| r.task.request == payload.request)
    }

    fn digest(&self) -> Option<String> {
        serde_json::to_vec(&(
            &self.id,
            &self.request_id,
            &self.scope,
            self.confirmed_ms,
            &self.rejection,
        ))
        .ok()
        .map(|bytes| sha256_hex(&bytes))
    }

    pub fn read(text: &str, id: &str, request_id: &str, scope: &str) -> Option<Self> {
        Self::read_at(text, id, request_id, scope, now_ms())
    }

    // While issuing stock use wall time. For a report use the persisted
    // center timestamp so a later outage cannot age out valid evidence.
    pub fn read_at(
        text: &str,
        id: &str,
        request_id: &str,
        scope: &str,
        at_ms: u64,
    ) -> Option<Self> {
        Self::decode(text, id, request_id, scope, at_ms, false)
    }

    pub(in crate::edge_api::canary) fn decode(
        text: &str,
        id: &str,
        request_id: &str,
        scope: &str,
        at_ms: u64,
        formal: bool,
    ) -> Option<Self> {
        Self::issued(text, id, request_id, at_ms, formal).filter(|s| s.scope == scope)
    }

    // Validate the original scope independently of the currently attached
    // checker. Only an intact report may wait for a different fingerprint.
    pub(super) fn read_issued(text: &str, id: &str, request_id: &str, at_ms: u64) -> Option<Self> {
        Self::issued(text, id, request_id, at_ms, false)
    }

    fn issued(text: &str, id: &str, request_id: &str, at_ms: u64, formal: bool) -> Option<Self> {
        let sample: Self = serde_json::from_str(text).ok()?;
        if sample.id != id
            || sample.request_id != request_id
            || !is_valid_sha256_hex(&sample.scope)
            || sample.digest != sample.digest()?
            || at_ms.checked_sub(sample.confirmed_ms)? > MAX_AGE_MS
        {
            return None;
        }
        if let Some(record) = &sample.rejection {
            if record.canary_id != id
                || record.task.request.request_id != request_id
                || record.task.request.capability
                    != if formal { "lean4:l1" } else { DRAFT_CAPABILITY }
                || record.confirmed_at_ms != sample.confirmed_ms
                || record.environment_fingerprint.trim().is_empty()
                || sample_scope(
                    formal,
                    &record.task.request.environment_id,
                    &record.environment_fingerprint,
                ) != sample.scope
            {
                return None;
            }
            ConfirmedCanary::from_record(record.clone())?;
        }
        Some(sample)
    }
}

fn baseline(environment: &str, rng: &mut OsRandom) -> TaskSnapshot {
    let nonce = format!("a{:016x}{:016x}", rng.next_u64(), rng.next_u64());
    let name = format!("Demo.lemma{nonce}");
    let (statement, proof) = match rng.next_u64() % 4 {
        0 => ("(p q : Prop) (h : p ∧ q) : p".to_owned(), "h.1".to_owned()),
        1 => ("(p q : Prop) (h : p ∧ q) : q".to_owned(), "h.2".to_owned()),
        _ => {
            let a = 2 + rng.next_u64() % 90;
            let b = 2 + rng.next_u64() % 90;
            (
                format!(": ({a} : Nat) + {b} = {}", a + b),
                format!("by exact Eq.refl {}", a + b),
            )
        }
    };
    let signature = format!("theorem {name} {statement}");
    let source = format!("{signature} := {proof}\n");
    TaskSnapshot {
        task: EdgeTask {
            request: Request {
                schema_version: SCHEMA_VERSION,
                request_id: format!("pmjob-{nonce}"),
                delivery_id: format!("vj_{nonce}"),
                project_id: "local-admission".into(),
                bench_id: "lean4".into(),
                manifest_version: "v1".into(),
                work_id: format!("work-{nonce}"),
                work_version: 1,
                capability: DRAFT_CAPABILITY.into(),
                environment_id: environment.into(),
                content_sha256: sha256_hex(source.as_bytes()),
            },
            source,
            signatures: vec![signature],
            allowed_imports: Some(Default::default()),
            required_modules: Default::default(),
            target_module: None,
            allow_sorry: false,
        },
        submitter_member_id: None,
    }
}

pub(super) fn make(
    environment: &str,
    checker: &mut dyn TrustedChecker,
    negative: bool,
    expected_scope: &str,
) -> Option<NewCanary> {
    make_for(environment, checker, negative, expected_scope, false)
}

fn sample_scope(formal: bool, environment: &str, fingerprint: &str) -> String {
    let draft = super::scope(environment, fingerprint);
    if formal {
        super::super::formal_scope(&draft)
    } else {
        draft
    }
}

pub(in crate::edge_api::canary) fn make_for(
    environment: &str,
    checker: &mut dyn TrustedChecker,
    negative: bool,
    expected_scope: &str,
    formal: bool,
) -> Option<NewCanary> {
    let mut rng = OsRandom::default();
    let fingerprint = checker.environment_fingerprint();
    if fingerprint.trim().is_empty()
        || sample_scope(formal, environment, &fingerprint) != expected_scope
    {
        return None;
    }
    let mut origin = baseline(environment, &mut rng);
    if formal {
        origin.task.request.capability = "lean4:l1".into();
    }
    let confirmed_ms = now_ms();
    let (id, task, rejection) = if negative {
        let variant = forge(&origin, checker, &mut rng, confirmed_ms, 2).ok()?;
        let record = variant.record().clone();
        (record.canary_id.clone(), record.task.clone(), Some(record))
    } else {
        verify_baseline(&origin, checker).ok()?;
        (
            format!("{:016x}{:016x}", rng.next_u64(), rng.next_u64()),
            origin.task,
            None,
        )
    };
    if rng.broken || checker.environment_fingerprint() != fingerprint {
        return None;
    }
    let mut sample = Sample {
        id: id.clone(),
        request_id: task.request.request_id.clone(),
        scope: expected_scope.to_owned(),
        confirmed_ms,
        rejection,
        digest: String::new(),
    };
    sample.digest = sample.digest()?;
    let payload = LeanPayload {
        request: task.request,
        source: task.source,
        signatures: task.signatures,
        allowed_imports: task.allowed_imports,
        required_modules: task.required_modules,
        target_module: task.target_module,
        allow_sorry: false,
        submitter_member_id: None,
    };
    guard(&GuardInput::from_payload(&payload)).ok()?;
    Some(NewCanary {
        canary_id: id,
        record: serde_json::to_string(&sample).ok()?,
        job: NewJob {
            lane_id: "L1".into(),
            payload,
            request_envelope: None,
            schedule: JobSchedule {
                est_peak_ram_mb: HOME_SMALL_LEAF_ESTIMATE_MB,
                timeout_secs: 90,
                max_attempts: 1,
                escalation_allowed: false,
                canary_kind: Some(
                    if formal {
                        "formal_probe"
                    } else {
                        "draft_probe"
                    }
                    .into(),
                ),
                ..JobSchedule::default()
            },
        },
    })
}

#[cfg(test)]
mod tests {
    use super::super::{scope, CanaryDesk, TARGET_PER_KIND};
    use super::*;
    use crate::edge_api::EdgeLane;
    use crate::metrics::Metrics;
    use pmev_contract::lane::LeanLane;
    use pmev_scheduler::stealth_canary::CheckVerdict;
    use pmev_store::Store;
    use std::sync::Arc;
    use std::time::Duration;
    use tempfile::TempDir;
    use tokio::sync::watch;

    const ENV: &str = "env-v1";

    struct Accept(&'static str, bool);

    impl TrustedChecker for Accept {
        fn environment_fingerprint(&self) -> String {
            self.0.into()
        }

        fn check(&mut self, _: &EdgeTask) -> CheckVerdict {
            if std::mem::take(&mut self.1) {
                return CheckVerdict::Inconclusive;
            }
            CheckVerdict::Accepted
        }
    }

    fn desk(dir: &TempDir) -> Arc<CanaryDesk> {
        let lane = EdgeLane {
            id: "L1".into(),
            kind: LeanLane::L1,
            capability: "lean4:l1".into(),
            environment: ENV.into(),
            drafts: true,
            private_packs: false,
        };
        let metrics = Arc::new(Metrics::default());
        Arc::new(
            CanaryDesk::new(
                Store::open(dir.path(), Default::default()).unwrap(),
                &[lane],
                Default::default(),
                metrics.clone(),
                metrics.capacity_reports(),
                Default::default(),
            )
            .with_draft_probation(true),
        )
    }

    #[test]
    fn only_matching_checker_can_enable_stock_and_waiters_are_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let desk = desk(&dir);
        let stock = desk.draft.as_ref().unwrap();
        desk.attach("other-env", Box::new(Accept("v1", false)));
        assert!(desk.capacity_reports.draft_scope().is_none());
        desk.attach(ENV, Box::new(Accept("v1", false)));
        assert_eq!(desk.capacity_reports.draft_scope(), Some(scope(ENV, "v1")));
        let tickets: Vec<_> = (0..10).map(|_| Arc::new(())).collect();
        stock.request(true, &tickets[0]);
        stock.request(true, &tickets[0]);
        assert_eq!(stock.target(true), 1);
        for ticket in &tickets {
            stock.request(true, ticket);
        }
        assert_eq!(stock.target(true), TARGET_PER_KIND);
        assert_eq!(stock.target(false), 0);
        drop(tickets);
        assert_eq!(stock.target(true), 0);
        let live = Arc::new(());
        stock.request(false, &live);
        desk.attach(ENV, Box::new(Accept("", false)));
        assert!(desk.capacity_reports.draft_scope().is_none());
        assert_eq!(stock.target(false), 0);
        assert!(desk.fill_draft(false).unwrap().is_none());
    }

    #[test]
    fn completed_sample_survives_the_gap_between_short_polls() {
        // Simulate the last poll expiring inside a slow kernel check.
        struct Delayed(Option<Arc<()>>);
        impl TrustedChecker for Delayed {
            fn environment_fingerprint(&self) -> String {
                "v1".into()
            }
            fn check(&mut self, _: &EdgeTask) -> CheckVerdict {
                drop(self.0.take().expect("no additional work without a poll"));
                CheckVerdict::Accepted
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let desk = desk(&dir);
        let ticket = Arc::new(());
        desk.attach(ENV, Box::new(Delayed(Some(ticket.clone()))));
        let stock = desk.draft.as_ref().unwrap();
        stock.request(false, &ticket);
        drop(ticket);
        assert_eq!(stock.target(false), 1);
        assert_eq!(desk.fill_draft(false).unwrap(), Some(1));
        assert_eq!(stock.target(false), 0);
        let current = scope(ENV, "v1");
        let ready = desk.available_samples(ENV, &current, false, 4).unwrap();
        assert_eq!(ready.len(), 1);
        let next = Arc::new(());
        stock.request(false, &next);
        assert_eq!(desk.fill_draft(false).unwrap(), Some(1));
        assert_eq!(
            desk.available_samples(ENV, &current, false, 4).unwrap(),
            ready
        );
    }

    #[test]
    fn delay_after_valid_submission_does_not_void_the_report() {
        let current = scope(ENV, "v1");
        let probe = make(ENV, &mut Accept("v1", false), false, &current).unwrap();
        let mut sample: Sample = serde_json::from_str(&probe.record).unwrap();
        let day = 24 * 60 * 60 * 1_000;
        sample.confirmed_ms = now_ms() - MAX_AGE_MS - day;
        sample.digest = sample.digest().unwrap();
        let text = serde_json::to_string(&sample).unwrap();
        let id = &sample.id;
        let request = &sample.request_id;
        let deadline = sample.confirmed_ms + MAX_AGE_MS;
        assert!(Sample::read(&text, id, request, &current).is_none());
        assert!(Sample::read_at(&text, id, request, &current, sample.confirmed_ms + day).is_some());
        assert!(Sample::read_at(&text, id, request, &current, deadline).is_some());
        assert!(Sample::read_at(&text, id, request, &current, deadline + 1).is_none());
        assert!(Sample::read_at(&text, id, request, &current, sample.confirmed_ms - 1).is_none());
    }

    mod scope_change {
        use super::*;

        fn valid(sample: &mut Sample) -> bool {
            // Keep the outer digest consistent to exercise the inner checks.
            sample.digest = sample.digest().unwrap();
            Sample::read_issued(
                &serde_json::to_string(sample).unwrap(),
                &sample.id,
                &sample.request_id,
                sample.confirmed_ms,
            )
            .is_some()
        }

        #[test]
        fn only_canonical_scopes_can_wait() {
            let original = scope(ENV, "v1");
            let probe = make(ENV, &mut Accept("v1", false), false, &original).unwrap();
            let mut sample: Sample = serde_json::from_str(&probe.record).unwrap();
            assert!(valid(&mut sample));
            for malformed in [
                String::new(),
                "0".repeat(63),
                "A".repeat(64),
                "g".repeat(64),
            ] {
                sample.scope = malformed;
                assert!(!valid(&mut sample));
            }
        }

        #[test]
        fn rejection_must_match_the_original_scope_and_seal() {
            struct RejectMutation(bool);
            impl TrustedChecker for RejectMutation {
                fn environment_fingerprint(&self) -> String {
                    "v1".into()
                }

                fn check(&mut self, _: &EdgeTask) -> CheckVerdict {
                    if std::mem::take(&mut self.0) {
                        CheckVerdict::Accepted
                    } else {
                        CheckVerdict::Rejected {
                            errors: vec!["type mismatch".into()],
                        }
                    }
                }
            }
            let original = scope(ENV, "v1");
            let probe = make(ENV, &mut RejectMutation(true), true, &original).unwrap();
            let mut sample: Sample = serde_json::from_str(&probe.record).unwrap();
            assert!(valid(&mut sample));
            sample.scope = scope(ENV, "v2");
            assert!(!valid(&mut sample));
            sample.scope = original;
            sample.rejection.as_mut().unwrap().seal.clear();
            assert!(!valid(&mut sample));
        }
    }

    #[test]
    fn larger_or_importing_stock_does_not_satisfy_a_basic_request() {
        let dir = tempfile::tempdir().unwrap();
        let desk = desk(&dir);
        desk.attach(ENV, Box::new(Accept("v1", false)));
        let current = scope(ENV, "v1");
        let mut checker = Accept("v1", false);
        let mut heavy = make(ENV, &mut checker, false, &current).unwrap();
        heavy.job.schedule.est_peak_ram_mb = 4096;
        let mut importing = make(ENV, &mut checker, false, &current).unwrap();
        importing.job.payload.allowed_imports = Some(["Mathlib.Data.Nat.Basic".into()].into());
        for sample in [heavy, importing] {
            assert!(desk.store.insert_canary(sample, now_ms()).unwrap());
        }
        let basic = || desk.available_samples(ENV, &current, false, 4).unwrap();
        assert!(basic().is_empty());
        let live = Arc::new(());
        desk.draft.as_ref().unwrap().request(false, &live);
        assert_eq!(desk.fill_draft(false).unwrap(), Some(1));
        assert_eq!(desk.fill_draft(false).unwrap(), Some(1));
        assert_eq!(basic().len(), 1);
        assert_eq!(
            desk.store
                .ready_canaries("L1", DRAFT_CAPABILITY, ENV, 8)
                .unwrap()
                .len(),
            3
        );
    }

    #[tokio::test]
    async fn retries_without_another_poll_then_stops_on_shutdown() {
        let dir = tempfile::tempdir().unwrap();
        let desk = desk(&dir);
        desk.attach(ENV, Box::new(Accept("v1", true)));
        let live = Arc::new(());
        let (stop, rx) = watch::channel(false);
        let handle = tokio::spawn(desk.clone().run_draft_stock(rx));
        // Consume the initial checker attachment notification before
        // requesting a single item. There are no dispatcher ticks here.
        assert_eq!(desk.draft_wake().await, 3);
        desk.draft.as_ref().unwrap().request(false, &live);
        let kinds = tokio::time::timeout(Duration::from_secs(5), desk.draft_wake())
            .await
            .unwrap();
        assert_eq!(kinds, 1);
        assert_eq!(desk.metrics.draft_probes_deferred.get(), 1);
        assert_eq!(
            desk.available_samples(ENV, &scope(ENV, "v1"), false, 4)
                .unwrap()
                .len(),
            1
        );
        stop.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .unwrap()
            .unwrap();
    }
}
