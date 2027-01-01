//! The real edge listener and SQLite store, with a deterministic central checker.
use super::*;

mod idle;

async fn inventory(rig: &Rig, reason: &str, ready: usize) {
    let status = format!(r#"pmev_canary_stock_status{{lane="L1",reason="{reason}"}} 1"#);
    rig.eventually(&status, |rig| {
        rig.rendered().lines().any(|line| line == status)
    })
    .await;
    let text = rig.rendered();
    let mut statuses = text
        .lines()
        .filter(|line| line.starts_with("pmev_canary_stock_status{"));
    assert_eq!(statuses.next(), Some(status.as_str()));
    assert_eq!(statuses.next(), None, "one current reason per lane");
    let attached = u8::from(reason != "checker_unavailable");
    assert!(text.contains(&format!(
        "pmev_canary_checker_attached{{lane=\"L1\"}} {attached}\n"
    )));
    assert!(text.contains(&format!("pmev_canaries_ready{{lane=\"L1\"}} {ready}\n")));
    assert_eq!(
        rig.store
            .ready_canaries("L1", "lean4:l1", ENVIRONMENT, 16)
            .unwrap()
            .len(),
        ready
    );
}

async fn complete_draft(rig: &Rig) {
    let node = rig.stranger(7, "draft_verifier");
    assert_eq!(node.heartbeat(true).await.0, 200);
    // Give the draft the same mutable proof and ID shape as a usable formal origin.
    let mut draft = real_job(7);
    draft.request.capability = DRAFT_CAPABILITY.into();
    let id = draft.request.request_id.clone();
    rig.enqueue_as(draft, JobSchedule::default());
    let answer = node.claim_for(5, DRAFT_CAPABILITY).await;
    assert_eq!(answer.0, 200);
    let assignment = ClaimAssignment::decode(&answer.1).unwrap();
    assert_eq!(
        assignment.execution_spec.delivery_mode,
        DeliveryMode::DraftDiagnostics
    );
    let lease = lease_of(&assignment);
    assert_eq!(rig.behind(&lease), (id.clone(), false));
    assert_eq!(node.start(&lease).await.0, 200);
    let pass = EdgeResult::DraftPassed(DraftPassedReport { diagnostics: None });
    assert_eq!(node.submit(&lease, pass, &[]).await.0, 200);
    let view = rig.store.job_status("L1", &id).unwrap().unwrap().view;
    assert!(view.signed.is_none());
    assert_eq!(view.draft_result.unwrap().outcome, Outcome::Passed);
    let worker = rig.store.worker(&node.worker_id).unwrap().unwrap();
    assert!(worker.canary_due && worker.canary_passed == 0);
}

#[tokio::test]
async fn draft_pilot_has_no_formal_origins_even_with_a_checker() {
    let rig = rig().await;
    inventory(&rig, "checker_unavailable", 0).await;
    complete_draft(&rig).await;
    rig.canaries.attach(ENVIRONMENT, Box::new(Kernel));
    inventory(&rig, "no_formal_origins", 0).await;
}

fn seed_signed(rig: &Rig, sign: &ReceiptSigner, job: LeanPayload, worker: &str) {
    seed_signed_with_clock(rig, sign, job, worker, now_ms);
}

fn seed_signed_with_clock(
    rig: &Rig,
    sign: &ReceiptSigner,
    job: LeanPayload,
    worker: &str,
    clock: impl FnOnce() -> u64,
) {
    rig.enqueue_as(job, JobSchedule::default());
    let claimed = common::run_job(&rig.store, "L1", "lean4:l1", worker);
    common::submit(
        &rig.store,
        &claimed,
        WorkerReport::KproofUploaded {
            sha256: sha(b"proof"),
            size_bytes: 5,
        },
    );
    let lease = &claimed.lease;
    let receipt = Receipt::from_request_and_lease(
        &claimed.job.request,
        &lease.execution_lease(),
        Outcome::Passed,
        None,
        true,
        None,
    );
    let verdict = Verdict::Signed(sign.sign(&receipt).unwrap());
    rig.store
        .complete(&lease.lease_ref(), &lease.worker_id, verdict, clock())
        .unwrap();
}

#[tokio::test]
async fn unforgeable_signed_jobs_do_not_hide_an_eligible_origin() {
    let rig = rig().await;
    common::register(&rig.store, "seed");
    let sign = signer(&rig.dir);
    let seed = |job| seed_signed(&rig, &sign, job, "seed");
    for number in 0..6 {
        let mut job = real_job(number);
        job.request.request_id = format!("opaque-{number}");
        seed(job);
    }
    rig.canaries.attach(ENVIRONMENT, Box::new(Kernel));
    inventory(&rig, "ineligible_origins", 0).await;
    // The six structurally unusable IDs do not exhaust the four-origin checker budget.
    seed(real_job(0xab));
    rig.canaries.attach(ENVIRONMENT, Box::new(Kernel));
    inventory(&rig, "ready", 1).await;
}

fn distinct_job(number: u8) -> LeanPayload {
    let mut job = real_job(number);
    let name = format!("Demo.example{number}");
    job.source = job.source.replace("Demo.ok", &name);
    job.signatures[0] = job.signatures[0].replace("Demo.ok", &name);
    job.request.content_sha256 = sha(job.source.as_bytes());
    job
}

struct DistinctKernel;

impl TrustedChecker for DistinctKernel {
    fn environment_fingerprint(&self) -> String {
        "distinct-snapshot".into()
    }

    fn check(&mut self, task: &EdgeTask) -> CheckVerdict {
        let number = task
            .request
            .work_id
            .strip_prefix("work-")
            .unwrap()
            .parse()
            .unwrap();
        if task.source == distinct_job(number).source {
            CheckVerdict::Accepted
        } else {
            CheckVerdict::Rejected {
                errors: vec!["type mismatch".into()],
            }
        }
    }
}

#[tokio::test]
async fn unforgeable_member_origins_leave_budget_to_warm_the_lane() {
    let rig = rig().await;
    let node = rig.node(1).await;
    let sign = signer(&rig.dir);
    common::register(&rig.store, "1");
    common::register(&rig.store, "other");
    let mut anonymous = distinct_job(80);
    anonymous.submitter_member_id = None;
    seed_signed(&rig, &sign, anonymous, "other");
    rig.canaries.attach(ENVIRONMENT, Box::new(DistinctKernel));
    inventory(&rig, "no_formal_origins", 0).await;
    rig.enqueue_as(distinct_job(81), JobSchedule::default());
    assert!(!rig.behind(&node.begin().await).1);

    // The waiting member saw 82. It cannot use 83 either because its ID
    // cannot be imitated. Another member can still use a sample from 82.
    seed_signed(&rig, &sign, distinct_job(82), "1");
    let mut opaque = distinct_job(83);
    opaque.request.request_id = "opaque-83".into();
    seed_signed(&rig, &sign, opaque, "other");
    rig.canaries.attach(ENVIRONMENT, Box::new(DistinctKernel));
    inventory(&rig, "ready", 1).await;
    let other = rig.node(2).await;
    rig.enqueue_as(distinct_job(84), JobSchedule::default());
    let (sample, canary) = rig.behind(&other.begin().await);
    assert!(canary);
    assert_eq!(
        rig.store
            .job("L1", &sample)
            .unwrap()
            .unwrap()
            .request
            .work_id,
        "work-82"
    );
}

#[tokio::test]
async fn a_full_lane_of_seen_work_makes_room_for_an_independent_sample() {
    let rig = rig().await;
    let node = rig.node(1).await;
    let sign = signer(&rig.dir);
    // The same member performed all the signed jobs, on another device.
    common::register(&rig.store, "1");
    for number in 1..=64 {
        seed_signed(&rig, &sign, distinct_job(number), "1");
    }
    let ready = || {
        rig.store
            .ready_canaries("L1", "lean4:l1", ENVIRONMENT, 64)
            .unwrap()
    };
    for _ in 0..20 {
        rig.canaries.attach(ENVIRONMENT, Box::new(DistinctKernel));
        rig.eventually("finished a stock round", |rig| {
            rig.rendered()
                .contains(r#"pmev_canary_stock_status{lane="L1",reason="ready"} 1"#)
        })
        .await;
        if ready().len() == 16 {
            break;
        }
    }
    let original = ready();
    assert_eq!(original.len(), 16);
    let real = distinct_job(90);
    let request = real.request.request_id.clone();
    rig.enqueue_as(real, JobSchedule::default());
    assert_eq!(rig.behind(&node.begin().await), (request, false));
    let worker = rig.store.worker(&node.worker_id).unwrap().unwrap();
    assert!(worker.canary_due && worker.canary_passed == 0);
    rig.canaries.attach(ENVIRONMENT, Box::new(DistinctKernel));
    inventory(&rig, "ready", 16).await;
    assert_eq!(ready(), original, "no independent source, no withdrawal");

    common::register(&rig.store, "independent");
    let seed_independent = |job, at| seed_signed_with_clock(&rig, &sign, job, "independent", || at);
    let opaque = |number| {
        let mut job = distinct_job(number);
        job.request.request_id = format!("opaque-{number}");
        job
    };
    // Fix completion times so a wall-clock step cannot change the page boundary.
    // The oldest job ID sorts first by time, then job_id breaks the tie across pages.
    let t = now_ms();
    seed_independent(opaque(100), t + 1);
    seed_independent(distinct_job(91), t);
    for number in 101..164 {
        seed_independent(opaque(number), t);
    }
    // Advance a background round at a time with the same checker. The first
    // page must leave all 16 intact, then the cursor must reach work-91 even
    // under new arrivals. No trust edit, fake assignment or expiry is needed.
    rig.canaries.attach(ENVIRONMENT, Box::new(DistinctKernel));
    inventory(&rig, "ready", 16).await;
    assert_eq!(ready(), original);
    let mut late = distinct_job(164);
    late.request.request_id = "opaque-late".into();
    seed_independent(late, t + 2);
    rig.canaries.attach(ENVIRONMENT, Box::new(DistinctKernel));
    inventory(&rig, "ready", 16).await;
    let next = ready();
    assert_eq!(next.len(), 16);
    assert_eq!(next[1..], original[..15]);
    let next_real = distinct_job(92);
    let pending = next_real.request.request_id.clone();
    rig.enqueue_as(next_real, JobSchedule::default());
    let lease = node.begin().await;
    assert_eq!(rig.behind(&lease), (next[0].request_id.clone(), true));
    let sample = rig.store.job("L1", &next[0].request_id).unwrap().unwrap();
    assert_eq!(sample.request.work_id, "work-91");
    assert_eq!(rig.state(&pending), InternalJobState::Queued);
    assert_eq!(
        node.submit(&lease, failed("error: type mismatch"), &[])
            .await
            .0,
        200
    );
    rig.eventually("formal canary judged", |rig| {
        rig.metrics.canaries_caught.get() == 1
    })
    .await;
    assert_eq!(rig.behind(&node.begin().await), (pending, false));
}

struct CountVariants(Arc<AtomicUsize>);

impl TrustedChecker for CountVariants {
    fn environment_fingerprint(&self) -> String {
        Kernel.environment_fingerprint()
    }

    fn check(&mut self, task: &EdgeTask) -> CheckVerdict {
        if task.source != PROVEN {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
        Kernel.check(task)
    }
}

#[tokio::test]
async fn only_a_first_formal_assignment_consumes_stock_and_wakes_replenishment() {
    let rig = rig_in(with_a_passed_job(), EdgeHooks::default(), |_| {}).await;
    let checked = Arc::new(AtomicUsize::new(0));
    rig.canaries
        .attach(ENVIRONMENT, Box::new(CountVariants(checked.clone())));
    inventory(&rig, "ready", 1).await;
    complete_draft(&rig).await;
    inventory(&rig, "ready", 1).await;
    let formal = rig.node(1).await;
    rig.enqueue_as(real_job(1), JobSchedule::default());
    assert!(rig.behind(&formal.begin().await).1);
    // PROVEN has just one possible mutation. It stays assigned and cannot become
    // someone else's stock. The refresh happens well before the 60-second timer.
    inventory(&rig, "duplicate_or_rejected", 0).await;
    assert_eq!(
        checked.load(Ordering::Relaxed),
        1,
        "duplicate skipped before invoking Lean"
    );
    assert!(rig
        .store
        .outstanding_canary(&formal.worker_id, "L1", "lean4:l1", ENVIRONMENT)
        .unwrap()
        .is_some());
}

#[tokio::test]
async fn mixed_capability_claim_preserves_a_draft_pick_and_the_formal_canary_debt() {
    let rig = canary_rig().await;
    let node = rig.node(2).await;
    let mut request = claim_request(&node.worker_id, 5, "lean4:l1");
    request.capabilities.insert(DRAFT_CAPABILITY.to_owned());
    rig.enqueue_as(
        lean_payload("draft", DRAFT_CAPABILITY, GOOD),
        JobSchedule::default(),
    );
    let answer = node.json(PATH_CLAIM, &request).await;
    assert_eq!(answer.0, 200);
    let assignment = ClaimAssignment::decode(&answer.1).unwrap();
    let lease = lease_of(&assignment);
    assert_eq!(rig.behind(&lease), ("draft".into(), false));
    assert_eq!(node.start(&lease).await.0, 200);
    let pass = EdgeResult::DraftPassed(DraftPassedReport { diagnostics: None });
    assert_eq!(node.submit(&lease, pass, &[]).await.0, 200);
    inventory(&rig, "ready", 1).await;
    assert!(
        rig.store
            .worker(&node.worker_id)
            .unwrap()
            .unwrap()
            .canary_due
    );
    rig.enqueue_as(real_job(2), JobSchedule::default());
    let answer = node.json(PATH_CLAIM, &request).await;
    assert_eq!(answer.0, 200);
    let formal = ClaimAssignment::decode(&answer.1).unwrap();
    assert!(rig.behind(&lease_of(&formal)).1);
}

struct Unconfirmed {
    baseline_passes: bool,
}

impl TrustedChecker for Unconfirmed {
    fn environment_fingerprint(&self) -> String {
        "replacement-snapshot".into()
    }

    fn check(&mut self, task: &EdgeTask) -> CheckVerdict {
        if self.baseline_passes && task.source == PROVEN {
            CheckVerdict::Accepted
        } else {
            CheckVerdict::Inconclusive
        }
    }
}

#[tokio::test]
async fn baseline_and_mutation_must_both_be_confirmed_in_the_current_environment() {
    let rig = rig_in(with_a_passed_job(), EdgeHooks::default(), |_| {}).await;
    for (baseline_passes, reason) in [
        (false, "baseline_unconfirmed"),
        (true, "mutation_unconfirmed"),
    ] {
        rig.canaries
            .attach(ENVIRONMENT, Box::new(Unconfirmed { baseline_passes }));
        inventory(&rig, reason, 0).await;
    }
    rig.canaries.attach(ENVIRONMENT, Box::new(Kernel));
    inventory(&rig, "ready", 1).await;
    // Replacing the checker invalidates old stock, without reducing trust.
    rig.canaries.attach(
        ENVIRONMENT,
        Box::new(Unconfirmed {
            baseline_passes: false,
        }),
    );
    inventory(&rig, "baseline_unconfirmed", 0).await;
    assert_eq!(rig.metrics.canaries_false_pass.get(), 0);
    assert_eq!(rig.metrics.canaries_caught.get(), 0);
}
