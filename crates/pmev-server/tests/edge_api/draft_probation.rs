//! Real HTTP, authorization, leases, persistence and stock. The checker and
//! worker are test doubles here. See full_chain for the sandboxed Lean test.
use super::*;

mod admission;
mod regressions;
mod restricted;
mod retests;

struct Checker(&'static str);
impl TrustedChecker for Checker {
    fn environment_fingerprint(&self) -> String {
        self.0.into()
    }

    fn check(&mut self, task: &EdgeTask) -> CheckVerdict {
        assert_eq!(task.request.capability, DRAFT_CAPABILITY);
        if self.0 == "busy" {
            return CheckVerdict::Inconclusive;
        }
        check_sample(task)
    }
}

fn check_sample(task: &EdgeTask) -> CheckVerdict {
    let line = task.source.trim();
    let valid = if let Some((goal, proof)) = line.split_once(" := by exact Eq.refl ") {
        goal.ends_with(&format!(" = {proof}"))
    } else {
        line.ends_with(": p := h.1") || line.ends_with(": q := h.2")
    };
    if valid {
        CheckVerdict::Accepted
    } else {
        CheckVerdict::Rejected {
            errors: vec!["type mismatch".into()],
        }
    }
}

fn with_checker() -> EdgeHooks {
    with_checker_version("v1")
}

fn with_checker_version(version: &'static str) -> EdgeHooks {
    let mut hooks = EdgeHooks::default();
    hooks
        .checkers
        .insert(ENVIRONMENT.into(), Box::new(Checker(version)));
    hooks
}

async fn fresh() -> Rig {
    rig_with(with_checker(), |c| c.draft_probation = true).await
}

fn capacity() -> CapacityReport {
    CapacityReport {
        configured_slots: 1,
        effective_slots: 1,
        active_slots: 0,
        available_slots: 1,
        capabilities: [DRAFT_CAPABILITY.into()].into(),
        toolchains: [TOOLCHAIN.into()].into(),
        private_packs: false,
        capacity_reason: "ok".into(),
    }
}

fn mixed_capacity() -> CapacityReport {
    let mut report = capacity();
    report.capabilities.insert("lean4:l1".into());
    report
}

fn mixed_request(node: &Node<'_>) -> ClaimRequest {
    let mut request = claim_request(&node.worker_id, 6, "lean4:l1");
    request.capabilities.insert(DRAFT_CAPABILITY.into());
    request
}

async fn advertise(node: &Node<'_>, report: &CapacityReport) {
    let (reply, accepted) = node.heartbeat_report(true, Some(report)).await;
    assert_eq!(reply.0, 200, "{:?}", code(&reply));
    assert_eq!(accepted.as_deref(), Some(ACCEPT_CAPACITY_REPORT_VALUE));
    let stored = node
        .rig
        .capacity_reports
        .get(&node.worker_id, now_ms())
        .unwrap();
    assert_eq!(&stored.report, report);
}

fn pass() -> EdgeResult {
    EdgeResult::DraftPassed(DraftPassedReport { diagnostics: None })
}

async fn next(node: &Node<'_>) -> (LeaseRef, bool) {
    let answer = node.claim_for(20, DRAFT_CAPABILITY).await;
    assert_eq!(answer.0, 200, "{:?}", code(&answer));
    let assignment = ClaimAssignment::decode(&answer.1).unwrap();
    assert_eq!(
        assignment.execution_spec.delivery_mode,
        DeliveryMode::DraftDiagnostics
    );
    let lease = lease_of(&assignment);
    let (id, hidden) = node.rig.behind(&lease);
    assert!(hidden);
    assert!(node.rig.store.job_status("L1", &id).unwrap().is_none());
    let stored = node
        .rig
        .store
        .outstanding_canary(&node.worker_id, "L1", DRAFT_CAPABILITY, ENVIRONMENT)
        .unwrap()
        .unwrap();
    let record: Value = serde_json::from_str(&stored.record).unwrap();
    let negative = !record["rejection"].is_null();
    assert_eq!(node.start(&lease).await.0, 200);
    (lease, negative)
}

async fn answer(node: &Node<'_>, lease: &LeaseRef, result: EdgeResult) {
    let first = node.submit(lease, result.clone(), &[]).await;
    assert_eq!(first.0, 200, "{:?}", code(&first));
    node.rig
        .eventually("judged", |rig| {
            rig.store
                .outstanding_canary(&node.worker_id, "L1", DRAFT_CAPABILITY, ENVIRONMENT)
                .unwrap()
                .is_none()
        })
        .await;
    assert_eq!(node.submit(lease, result, &[]).await, first);
}

async fn complete_probe(node: &Node<'_>) {
    let (lease, negative) = next(node).await;
    let result = if negative {
        failed("type mismatch")
    } else {
        pass()
    };
    answer(node, &lease, result).await;
}

// Wait for the judge to process a later report in the same environment
// before checking that an earlier, mismatched report is still pending.
async fn judge_peer(rig: &Rig, number: u8) -> String {
    let peer = rig.stranger(number, "draft_verifier");
    advertise(&peer, &capacity()).await;
    complete_probe(&peer).await;
    let progress = rig.store.draft_progress(&peer.worker_id).unwrap();
    assert_eq!((progress.passed, progress.positive), (1, 0));
    progress.scope
}

fn draft(rig: &Rig, id: &str) {
    rig.enqueue_as(
        lean_payload(id, DRAFT_CAPABILITY, GOOD),
        JobSchedule::default(),
    );
}

async fn complete_draft(node: &Node<'_>, id: &str) {
    draft(node.rig, id);
    finish_draft(node, id).await;
}

async fn finish_draft(node: &Node<'_>, id: &str) {
    let reply = node.claim_for(6, DRAFT_CAPABILITY).await;
    assert_eq!(reply.0, 200, "{:?}", code(&reply));
    let lease = lease_of(&ClaimAssignment::decode(&reply.1).unwrap());
    assert_eq!(node.rig.behind(&lease), (id.to_owned(), false));
    assert_eq!(node.start(&lease).await.0, 200);
    let accepted = node.submit(&lease, pass(), &[]).await;
    assert_eq!(accepted.0, 200, "{:?}", code(&accepted));
    assert_eq!(node.submit(&lease, pass(), &[]).await, accepted);
    let view = node.rig.store.job_status("L1", id).unwrap().unwrap().view;
    assert!(view.signed.is_none() && view.draft_result.is_some());
}

fn registrations(rig: &Rig) -> u64 {
    rig.rendered()
        .lines()
        .find_map(|line| line.strip_prefix("pmev_edge_claims_queued_total "))
        .expect("missing dispatch registration count")
        .parse()
        .unwrap()
}

// A superseding poll can now cancel a waiter *before* the new poll's
// eligibility check. Wait for actual dispatch registration in this isolated
// rig so that the change always happens after the old eligibility snapshot.
async fn invalidate_poll(
    node: &Node<'_>,
    request: &ClaimRequest,
    id: &str,
    capability: &str,
    change: impl std::future::Future<Output = ()>,
) {
    let rig = node.rig;
    let before = registrations(rig);
    let poll = node.json(PATH_CLAIM, request);
    tokio::pin!(poll);
    tokio::select! {
        reply = &mut poll => panic!("poll exited before change: {:?}", code(&reply)),
        () = rig.eventually("poll queued", |r| registrations(r) > before) => {}
    }
    change.await;
    rig.enqueue_as(lean_payload(id, capability, GOOD), JobSchedule::default());
    assert_eq!(poll.await.0, 204, "{id}");
    rig.eventually("job returned without charging an attempt", |r| {
        let job = r.store.job("L1", id).unwrap().unwrap();
        job.state == InternalJobState::Queued
            && job.attempts == 0
            && r.store.active_leases(&node.worker_id, now_ms()) == Ok(0)
    })
    .await;
}

async fn qualify(node: &Node<'_>) {
    advertise(node, &capacity()).await;
    for _ in 0..8 {
        complete_probe(node).await;
    }
    assert!(
        node.rig
            .store
            .draft_progress(&node.worker_id)
            .unwrap()
            .ready
    );
}

#[tokio::test]
async fn cold_start_requires_both_polarities_then_serves_unsigned_work_only() {
    let rig = fresh().await;
    let node = rig.stranger(1, "draft_verifier");
    advertise(&node, &capacity()).await;
    rig.enqueue("formal");
    let mut negative_count = 0;
    for i in 1..=8 {
        if i == 2 {
            rig.enqueue_as(
                lean_payload("business", DRAFT_CAPABILITY, GOOD),
                JobSchedule::default(),
            );
        }
        let (lease, negative) = next(&node).await;
        if negative {
            negative_count += 1;
        }
        answer(
            &node,
            &lease,
            if negative {
                failed("type mismatch")
            } else {
                pass()
            },
        )
        .await;
        let p = rig.store.draft_progress(&node.worker_id).unwrap();
        assert_eq!((p.passed, p.positive), (negative_count, i - negative_count));
        assert_eq!(p.ready, i == 8);
        if i > 1 {
            assert_eq!(rig.state("business"), InternalJobState::Queued);
        }
    }
    assert_eq!(negative_count, 4);
    assert_eq!(node.claim_for(1, "lean4:l1").await.0, 204);
    finish_draft(&node, "business").await;
    assert_eq!(rig.state("formal"), InternalJobState::Queued);
    let w = rig.store.worker(&node.worker_id).unwrap().unwrap();
    assert_eq!(w.trust_state, TrustState::Probation);
    assert!(w.canary_due && w.canary_passed == 0);
    assert!(rig
        .rendered()
        .contains("pmev_draft_probes_promoted_total 1\n"));
    rig.canaries.attach(ENVIRONMENT, Box::new(Checker("v2")));
    let (lease, negative) = next(&node).await;
    assert!(negative);
    answer(&node, &lease, failed("rejected")).await;
    let p = rig.store.draft_progress(&node.worker_id).unwrap();
    assert_eq!((p.passed, p.positive, p.ready), (1, 0, false));
}

#[tokio::test]
async fn false_pass_is_local_and_blind_rejection_cannot_qualify() {
    let rig = fresh().await;
    let yes = rig.stranger(2, "draft_verifier");
    let no = rig.stranger(3, "draft_verifier");
    for node in [&yes, &no] {
        advertise(node, &capacity()).await;
    }
    let (lease, negative) = next(&yes).await;
    assert!(negative);
    answer(&yes, &lease, pass()).await;
    // Every pooled connection must see the very first committed assessment.
    for _ in 0..16 {
        assert!(rig.store.draft_progress(&yes.worker_id).unwrap().blocked);
    }
    assert!(rig
        .store
        .due_quarantine_reports(now_ms(), 10)
        .unwrap()
        .is_empty());
    rig.enqueue_as(
        lean_payload("user", DRAFT_CAPABILITY, GOOD),
        JobSchedule::default(),
    );
    assert_eq!(yes.claim_for(1, DRAFT_CAPABILITY).await.0, 204);
    for _ in 0..5 {
        let (lease, negative) = next(&no).await;
        answer(&no, &lease, failed("no")).await;
        let p = rig.store.draft_progress(&no.worker_id).unwrap();
        assert!(!p.ready);
        if !negative {
            assert_eq!((p.missed, p.passed), (1, 0));
            break;
        }
    }
    assert_eq!(rig.store.draft_progress(&no.worker_id).unwrap().missed, 1);
    assert_eq!(rig.state("user"), InternalJobState::Queued);
}

#[tokio::test]
async fn no_checker_capacity_or_compatible_environment_no_probe() {
    let rig = rig_with(EdgeHooks::default(), |c| c.draft_probation = true).await;
    let node = rig.stranger(4, "draft_verifier");
    advertise(&node, &capacity()).await;
    rig.enqueue_as(
        lean_payload("user", DRAFT_CAPABILITY, GOOD),
        JobSchedule::default(),
    );
    assert_eq!(node.claim_for(1, DRAFT_CAPABILITY).await.0, 204);
    rig.canaries.attach(ENVIRONMENT, Box::new(Checker("busy")));
    assert_eq!(node.claim_for(1, DRAFT_CAPABILITY).await.0, 204);
    rig.canaries.attach(ENVIRONMENT, Box::new(Checker("v1")));
    let mut req = claim_request(&node.worker_id, 1, DRAFT_CAPABILITY);
    req.toolchains = ["leanprover/lean4:v4.35.0".into()].into();
    assert_eq!(node.json(PATH_CLAIM, &req).await.0, 204);
    req.toolchains = [TOOLCHAIN.into()].into();
    req.free_ram_mb = 1024;
    assert_eq!(node.json(PATH_CLAIM, &req).await.0, 204);
    let report = CapacityReport {
        active_slots: 1,
        available_slots: 0,
        ..capacity()
    };
    advertise(&node, &report).await;
    assert_eq!(node.claim_for(1, DRAFT_CAPABILITY).await.0, 204);
    assert_eq!(rig.state("user"), InternalJobState::Queued);
    assert!(rig
        .rendered()
        .contains("pmev_draft_probes_assigned_total 0\n"));
}

#[tokio::test]
async fn concurrent_claims_have_one_lease_and_only_the_original_checker_judges_it() {
    let rig = fresh().await;
    let dir = rig.dir.clone();
    let a = rig.stranger(5, "draft_verifier");
    let b = rig.stranger(6, "draft_verifier");
    for worker in [&a, &b] {
        advertise(worker, &capacity()).await;
    }
    let (one, two, other) = tokio::join!(
        a.claim_for(3, DRAFT_CAPABILITY),
        a.claim_for(3, DRAFT_CAPABILITY),
        b.claim_for(3, DRAFT_CAPABILITY)
    );
    assert_eq!(other.0, 200);
    assert!(matches!((one.0, two.0), (200, 204) | (204, 200)));
    let answer_a = if one.0 == 200 { one } else { two };
    let lease = lease_of(&ClaimAssignment::decode(&answer_a.1).unwrap());
    assert_eq!(a.start(&lease).await.0, 200);
    let other_lease = lease_of(&ClaimAssignment::decode(&other.1).unwrap());
    assert_eq!(b.start(&other_lease).await.0, 200);
    answer(&b, &other_lease, failed("type mismatch")).await;
    let original = rig.store.draft_progress(&b.worker_id).unwrap();
    assert_eq!(original.passed, 1);

    rig.canaries.attach(ENVIRONMENT, Box::new(Checker("v2")));
    let reply = a.submit(&lease, pass(), &[]).await;
    assert_eq!(reply.0, 200, "{:?}", code(&reply));
    let pending = rig.store.reported_canaries(2).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].lease.lease_id, lease.lease_id);
    assert_eq!(pending[0].outcome, Outcome::Passed);
    let current = judge_peer(&rig, 7).await;
    assert_ne!(current, original.scope);
    assert_eq!(a.submit(&lease, pass(), &[]).await, reply);
    assert_eq!(rig.store.reported_canaries(2).unwrap(), pending);
    assert_eq!(
        rig.store.draft_progress(&a.worker_id).unwrap(),
        Default::default()
    );
    rig.shutdown().await;

    let hooks = with_checker_version("v2");
    let rig = rig_in(dir, hooks, |c| c.draft_probation = true).await;
    let a = rig.stranger(5, "draft_verifier");
    advertise(&a, &capacity()).await;
    draft(&rig, "queued");
    assert_eq!(judge_peer(&rig, 8).await, current);
    assert_eq!(a.claim_for(1, DRAFT_CAPABILITY).await.0, 204);
    assert_eq!(rig.state("queued"), InternalJobState::Queued);
    assert_eq!(rig.store.reported_canaries(2).unwrap(), pending);
    assert_eq!(
        rig.store.draft_progress(&a.worker_id).unwrap(),
        Default::default()
    );

    rig.canaries.attach(ENVIRONMENT, Box::new(Checker("v1")));
    rig.eventually("original checker judged the false pass", |r| {
        r.store.draft_progress(&a.worker_id).unwrap().blocked
    })
    .await;
    let judged = rig.store.draft_progress(&a.worker_id).unwrap();
    assert_eq!(judged.scope, original.scope);
    assert_eq!((judged.failed, judged.ready), (1, false));
    assert_eq!(a.submit(&lease, pass(), &[]).await, reply);
    assert_eq!(judge_peer(&rig, 9).await, original.scope);
    assert!(rig.store.reported_canaries(2).unwrap().is_empty());
    assert_eq!(rig.store.draft_progress(&a.worker_id).unwrap(), judged);
    assert!(rig
        .rendered()
        .contains("pmev_draft_probes_blocked_total 1\n"));
}
