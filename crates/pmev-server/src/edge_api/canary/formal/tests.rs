//! Real SQLite, lease fencing and stock. The checker and replay kernel here
//! are deterministic doubles, including a center outage across restart.
use super::*;
use crate::edge_api::{canary::draft::sample, sha256_hex, EdgeLane, FinalReview};
use crate::metrics::Metrics;
use pmev_contract::{
    edge_v2::NatType,
    lane::LeanLane,
    pm_v1::{LeanPayload, DRAFT_CAPABILITY},
    tier::MemoryTier,
};
use pmev_scheduler::stealth_canary::{CheckVerdict, EdgeTask, TrustedChecker};
use pmev_store::{JobLease, Store, Submission, WorkerProfile, WorkerReport};
use std::sync::Arc;

const ENV: &str = "lean-test";
const WORKER: &str = "edge-a";
const MEMBER: &str = "member-a";
mod acquire_idle;
mod audits;
struct Checker;
impl TrustedChecker for Checker {
    fn environment_fingerprint(&self) -> String {
        "checker-v1".into()
    }
    fn check(&mut self, task: &EdgeTask) -> CheckVerdict {
        let line = task.source.trim();
        let valid = match line.split_once(" := by exact Eq.refl ") {
            Some((goal, proof)) => goal.ends_with(&format!(" = {proof}")),
            None => line.ends_with(": p := h.1") || line.ends_with(": q := h.2"),
        };
        if valid {
            CheckVerdict::Accepted
        } else {
            CheckVerdict::Rejected {
                errors: vec!["type mismatch".into()],
            }
        }
    }
}

struct Reviewer(Option<bool>);
impl FinalReview for Reviewer {
    fn notify(&self) {}
    fn decisions_healthy(&self) -> bool {
        true
    }
    fn formal_ready(&self, _: &str) -> bool {
        true
    }
    fn review_probe(
        &self,
        payload: LeanPayload,
        worker_id: String,
        sha: String,
        size: u64,
    ) -> Option<bool> {
        assert_eq!(payload.request.capability, "lean4:l1");
        assert!(matches!(worker_id.as_str(), WORKER | "edge-b"));
        assert_eq!(sha, sha256_hex(b"certificate"));
        assert_eq!(size, 11);
        self.0
    }
}

fn open(dir: &tempfile::TempDir, review: Option<bool>) -> CanaryDesk {
    let store = Store::open(dir.path(), Default::default()).unwrap();
    let lane = EdgeLane {
        id: "L1".into(),
        kind: LeanLane::L1,
        capability: "lean4:l1".into(),
        environment: ENV.into(),
        drafts: true,
        private_packs: false,
    };
    let metrics = Arc::new(Metrics::default());
    let desk = CanaryDesk::new(
        store,
        &[lane],
        Default::default(),
        metrics.clone(),
        metrics.capacity_reports(),
        Default::default(),
    )
    .with_draft_probation(true)
    .with_review(Some(Arc::new(Reviewer(review))));
    desk.attach(ENV, Box::new(Checker));
    desk
}

fn filter() -> ClaimFilter {
    ClaimFilter {
        lane_id: "L1".into(),
        worker_id: WORKER.into(),
        capabilities: vec!["lean4:l1".into()],
        ip_prefix_16: "203.0".into(),
        environment_ids: vec![ENV.into()],
        start_ttl_ms: 30_000,
        trusted: false,
        memory_cap_mb: 4096,
        request_id: None,
    }
}

fn submit(store: &Store, lease: &JobLease, report: WorkerReport) {
    store
        .start(&lease.lease_ref(), &lease.worker_id, 60_000, now_ms())
        .unwrap();
    let result = Submission {
        lease: lease.lease_ref(),
        worker_id: lease.worker_id.clone(),
        digest: sha256_hex(lease.request_id.as_bytes()),
        report,
    };
    assert!(!store.submit(result.clone(), now_ms()).unwrap().replayed);
    assert!(store.submit(result, now_ms()).unwrap().replayed);
}
fn rejected() -> WorkerReport {
    WorkerReport::Failed {
        detail: "type mismatch".into(),
        confirmations: 2,
    }
}
fn cert() -> WorkerReport {
    WorkerReport::KproofUploaded {
        sha256: sha256_hex(b"certificate"),
        size_bytes: 11,
    }
}

fn qualify_draft(desk: &CanaryDesk) -> FormalPermit {
    qualify_device(desk, WORKER, MEMBER)
}

fn draft_exam(desk: &CanaryDesk, worker: &str, negative: bool) -> JobLease {
    let store = &desk.store;
    let current = desk.capacity_reports.draft_scope().unwrap();
    let test = (0..64)
        .find_map(|_| sample::make_for(ENV, &mut Checker, negative, &current, false))
        .unwrap();
    // Direct store claims bypass the dispatcher. Issue at the sample's first valid instant.
    let issued_at = serde_json::from_str::<sample::Sample>(&test.record)
        .unwrap()
        .confirmed_ms;
    let f = ClaimFilter {
        worker_id: worker.into(),
        capabilities: vec![DRAFT_CAPABILITY.into()],
        request_id: Some(test.job.payload.request.request_id.clone()),
        ..filter()
    };
    assert!(store.insert_canary(test, issued_at).unwrap());
    let progress = store.draft_progress(worker).unwrap();
    store
        .claim_draft_probe(f, &progress, issued_at)
        .unwrap()
        .unwrap()
        .lease
}

fn qualify_device(desk: &CanaryDesk, worker: &str, member: &str) -> FormalPermit {
    let store = &desk.store;
    let profile = WorkerProfile {
        worker_id: worker.into(),
        member_id: member.into(),
        display_name: None,
        memory_tier: MemoryTier::T1_16G,
        total_ram_mb: 16_384,
        sandbox_cap_ram_mb: 8_192,
        zram_cap_mb: 0,
        cpu_logical_cores: 8,
        nat_type: NatType::Cone,
        uplink_kbps: 20_000,
        isp_region_tag: "test".into(),
        iroh_node_id: None,
    };
    store
        .register_worker_with_version(profile, Some("1.0.0"), now_ms())
        .unwrap();
    let current = desk.capacity_reports.draft_scope().unwrap();
    for negative in [true, false].into_iter().cycle().take(8) {
        let lease = draft_exam(desk, worker, negative);
        submit(
            store,
            &lease,
            if negative {
                rejected()
            } else {
                WorkerReport::DraftPassed { detail: None }
            },
        );
        desk.judge_all();
    }
    assert!(store.draft_progress(worker).unwrap().ready);
    let permit = FormalPermit {
        permit_id: format!("grant-{worker}"),
        worker_id: worker.into(),
        member_id: member.into(),
        generation: 1,
        scope: formal_scope(&current),
        environment_id: ENV.into(),
        expires_at_ms: now_ms() + 300_000,
    };
    assert!(store.record_formal_permit(&permit, now_ms()).unwrap());
    permit
}

fn exam(desk: &CanaryDesk, p: &FormalPermit, negative: bool) -> JobLease {
    let test = (0..64)
        .find_map(|_| sample::make_for(ENV, &mut Checker, negative, &p.scope, true))
        .unwrap();
    let issued_at = serde_json::from_str::<sample::Sample>(&test.record)
        .unwrap()
        .confirmed_ms;
    assert!(desk.store.insert_canary(test, issued_at).unwrap());
    assert!(desk
        .store
        .ready_canaries("L1", "lean4:l1", ENV, 1)
        .unwrap()
        .is_empty());
    let f = ClaimFilter {
        worker_id: p.worker_id.clone(),
        ..filter()
    };
    let lease = desk
        .formal_probe_with_clock(&f, p, 1, || issued_at)
        .unwrap()
        .unwrap()
        .lease;
    assert_eq!(lease.acquired_at_ms, issued_at);
    assert!(desk
        .store
        .outstanding_canary(&p.worker_id, "L1", "lean4:l1", ENV)
        .unwrap()
        .is_none());
    lease
}

#[test]
fn clock_rollback_before_formal_issue_replaces_the_unusable_exercise() {
    let dir = tempfile::tempdir().unwrap();
    let desk = open(&dir, Some(true));
    let p = qualify_draft(&desk);
    let test = sample::make_for(ENV, &mut Checker, false, &p.scope, true).unwrap();
    let sample: Sample = serde_json::from_str(&test.record).unwrap();
    assert!(desk.store.insert_canary(test, sample.confirmed_ms).unwrap());
    let initial = desk.store.formal_progress(&p).unwrap();
    assert!(desk
        .formal_probe_with_clock(&filter(), &p, 1, || sample.confirmed_ms - 86_400_000)
        .unwrap()
        .is_none());
    assert!(desk
        .store
        .lease_history("L1", &sample.request_id)
        .unwrap()
        .is_empty());
    assert_eq!(desk.store.formal_progress(&p).unwrap(), initial);
    assert_ne!(exam(&desk, &p, false).request_id, sample.request_id);
}

#[test]
fn isolated_exam_retains_the_certificate_until_replay_and_never_signs() {
    let dir = tempfile::tempdir().unwrap();
    let desk = open(&dir, None);
    let p = qualify_draft(&desk);
    assert!(desk.formal_probe(&filter(), &p, 1).unwrap().is_none());
    let lease = exam(&desk, &p, false);
    submit(&desk.store, &lease, cert());
    let sha = sha256_hex(b"certificate");
    desk.judge_all();
    assert!(desk.store.certificate_is_needed(&sha).unwrap());
    assert!(desk
        .store
        .pending_verifications(None, 10)
        .unwrap()
        .is_empty());
    assert_eq!(
        desk.store.formal_progress(&p).unwrap(),
        FormalProgress::default()
    );
    let mut mismatch = desk.store.reported_canaries(1).unwrap().pop().unwrap();
    assert!(mismatch.is_formal_probe);
    let id = mismatch.canary_id.clone();
    mismatch.kproof_size_bytes = Some(12);
    assert!(desk
        .store
        .settle_formal_probe(mismatch, true, true, None, now_ms())
        .is_err());
    assert!(desk.store.settle_canary(&id, now_ms(), |_| None).is_err());
    assert!(desk.store.certificate_is_needed(&sha).unwrap());
    drop(desk);
    let desk = open(&dir, Some(true));
    desk.judge_all();
    desk.judge_all();
    assert!(!desk.store.certificate_is_needed(&sha).unwrap());
    assert_eq!(desk.store.formal_progress(&p).unwrap().positive, 1);
    assert!(!desk.store.formal_eligible(&p, now_ms()).unwrap());
    let lease = exam(&desk, &p, true);
    submit(&desk.store, &lease, rejected());
    desk.judge_all();
    let q = desk.store.formal_progress(&p).unwrap();
    assert!(formal_ready(&q));
    assert_eq!((q.approved, q.caught, q.failed), (0, 0, 0));
    assert!(desk.store.formal_eligible(&p, now_ms()).unwrap());
    assert!(desk
        .store
        .canary_origins("L1", "lean4:l1", ENV, 10)
        .unwrap()
        .is_empty());
    assert!(desk
        .pick_restricted(&p, 4096, None, None)
        .unwrap()
        .is_none());
    assert!(desk.store.formal_progress(&p).unwrap().audit_due);
    let w = desk.store.worker(WORKER).unwrap().unwrap();
    assert_eq!((w.trust_state, w.canary_passed), (TrustState::Probation, 0));
    desk.store
        .register_worker_with_version(w.profile, Some("2.0.0"), now_ms())
        .unwrap();
    assert!(!desk.store.formal_eligible(&p, now_ms()).unwrap());
}

#[test]
fn rejected_certificate_cannot_clear_the_positive_exam_and_false_pass_quarantines() {
    let dir = tempfile::tempdir().unwrap();
    let desk = open(&dir, Some(false));
    let p = qualify_draft(&desk);
    let lease = exam(&desk, &p, false);
    submit(&desk.store, &lease, cert());
    desk.judge_all();
    let q = desk.store.formal_progress(&p).unwrap();
    assert_eq!((q.positive, q.negative, q.failed), (0, 0, 1));
    drop(desk);
    let desk = open(&dir, Some(true));
    let lease = exam(&desk, &p, false);
    submit(&desk.store, &lease, cert());
    desk.judge_all();
    let lease = exam(&desk, &p, true);
    submit(&desk.store, &lease, cert());
    desk.judge_all();
    assert_eq!(
        desk.store.worker(WORKER).unwrap().unwrap().trust_state,
        TrustState::Quarantined
    );
    assert_eq!(
        desk.store
            .due_quarantine_reports(now_ms(), 10)
            .unwrap()
            .len(),
        1
    );
    assert!(!desk.store.formal_eligible(&p, now_ms()).unwrap());
}

#[test]
fn promotion_needs_independent_checks_and_a_signed_win_even_at_the_score_boundary() {
    let dir = tempfile::tempdir().unwrap();
    let desk = open(&dir, Some(true));
    qualify_draft(&desk);
    let mut w = desk.store.worker(WORKER).unwrap().unwrap();
    w.canary_passed = 99;
    w.custody_passed = 99;
    w.spot_audit_passed = 99;
    let mut q = FormalProgress {
        positive: 1,
        negative: 1,
        caught: 3,
        approved: 1,
        ..Default::default()
    };
    assert_eq!(scoped_trust(&q, 0, 0).score(), 4.0 / 5.0);
    assert!(!formal_promoted(&q, &w));
    q.caught = 4;
    q.approved = 0;
    assert!(!formal_promoted(&q, &w));
    q.approved = 1;
    assert!(formal_promoted(&q, &w));
    w.custody_failed = 1;
    assert_eq!(scoped_trust(&q, 1, 0).score(), 5.0 / 9.0);
    assert!(!formal_promoted(&q, &w));
    q.caught = 15;
    assert_eq!(scoped_trust(&q, 1, 0).score(), 16.0 / 20.0);
    assert!(formal_promoted(&q, &w));
    w.spot_audit_failed = 1;
    assert!(!formal_promoted(&q, &w));
}

#[tokio::test]
async fn background_exercises_need_only_a_poll_and_fresh_checker() {
    let dir = tempfile::tempdir().unwrap();
    let desk = Arc::new(open(&dir, Some(true)));
    let p = qualify_draft(&desk);
    let (stop, rx) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(desk.clone().run_draft_stock(rx));
    for answer in [cert(), rejected()] {
        let claimed = tokio::time::timeout(std::time::Duration::from_secs(15), async {
            loop {
                if let Some(job) = desk.formal_probe(&filter(), &p, 1).unwrap() {
                    break job;
                }
                tokio::time::sleep(std::time::Duration::from_millis(40)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            claimed.job.schedule.canary_kind.as_deref(),
            Some("formal_probe")
        );
        assert_eq!(claimed.job.request.capability, "lean4:l1");
        submit(&desk.store, &claimed.lease, answer);
        desk.judge_all();
    }
    assert!(desk.store.formal_eligible(&p, now_ms()).unwrap());
    stop.send(true).unwrap();
    task.await.unwrap();
}

mod member_pool;
