//! HTTP and SQLite integration. The host, kernel and worker are test doubles.
//! No qualification, reservation or lease is injected into the database.
mod progress;
mod release;
use super::*;
use pmev_server::config::{CallbackConfig, Secret};
use pmev_store::admission::{Admission, SlotOffer};
use pmev_store::{FormalPermit, FormalPurpose};
use std::sync::atomic::AtomicBool;

struct Exam;

impl TrustedChecker for Exam {
    fn environment_fingerprint(&self) -> String {
        "exam-v1".into()
    }

    fn check(&mut self, task: &EdgeTask) -> CheckVerdict {
        assert!(matches!(
            task.request.capability.as_str(),
            DRAFT_CAPABILITY | "lean4:l1"
        ));
        check_sample(task)
    }
}

type Revocation = Arc<std::sync::Mutex<Option<(pmev_store::Store, FormalPermit)>>>;

struct Review(Arc<AtomicBool>, Revocation);

impl FinalReview for Review {
    fn notify(&self) {}

    fn decisions_healthy(&self) -> bool {
        let revocation = self.1.lock().unwrap().take();
        if let Some((store, permit)) = revocation {
            store.revoke_formal_permit(&permit, now_ms()).unwrap();
        }
        self.0.load(Ordering::SeqCst)
    }

    fn formal_ready(&self, env: &str) -> bool {
        env == ENVIRONMENT
    }

    fn review_probe(
        &self,
        payload: LeanPayload,
        _: String,
        digest: String,
        size: u64,
    ) -> Option<bool> {
        let proof = kproof(100);
        Some(
            payload.request.capability == "lean4:l1"
                && digest == sha(&proof)
                && size == proof.len() as u64,
        )
    }
}

async fn permit(
    State((granted, expires_at)): State<(Arc<AtomicBool>, u64)>,
    headers: HeaderMap,
    Json(request): Json<Value>,
) -> Result<Json<Value>, StatusCode> {
    if !granted.load(Ordering::SeqCst) || !headers.contains_key("X-PMEV-Worker-Token") {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(Json(json!({
        "permit_id":"857bcc7b-5d36-488b-91cb-ea16de42bbc3",
        "worker_id":request["worker_id"], "member_id":request["member_id"],
        "scope":request["scope"], "generation":1, "expires_at":expires_at,
    })))
}

async fn pilot() -> (Rig, Arc<AtomicBool>) {
    pilot_with_health(Arc::new(AtomicBool::new(true))).await
}

async fn pilot_with_health(healthy: Arc<AtomicBool>) -> (Rig, Arc<AtomicBool>) {
    pilot_in(Arc::new(TempDir::new().unwrap()), healthy, true).await
}

async fn pilot_in(
    dir: Arc<TempDir>,
    healthy: Arc<AtomicBool>,
    enabled: bool,
) -> (Rig, Arc<AtomicBool>) {
    pilot_with_review(dir, Review(healthy, Revocation::default()), enabled).await
}

async fn pilot_with_review(
    dir: Arc<TempDir>,
    review: Review,
    enabled: bool,
) -> (Rig, Arc<AtomicBool>) {
    let granted = Arc::new(AtomicBool::new(true));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new()
        .route(
            "/api/internal/verifiers/formal/permit",
            axum::routing::post(permit),
        )
        // The Host gives one immutable deadline to each generation.
        .with_state((granted.clone(), now_ms() / 1000 + 120));
    let mut hooks = EdgeHooks {
        review: Some(Arc::new(review)),
        ..Default::default()
    };
    hooks.checkers.insert(ENVIRONMENT.into(), Box::new(Exam));
    let mut rig = rig_in(dir, hooks, |c| {
        c.draft_probation = true;
        c.formal_compute = enabled;
        c.central_members.insert("member-9".into());
        c.formal_reviewer_worker = Some(edge_worker_id("pmt_secret09x7Qw9"));
        c.formal_callback = Some(CallbackConfig {
            origin,
            token: Secret::new("x".repeat(48)).unwrap(),
        });
    })
    .await;
    let mut shutdown = rig.stop.subscribe();
    rig.tasks.spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async move { stopped(&mut shutdown).await })
            .await
            .unwrap();
    });
    rig.store.bind_pool("test-l1").unwrap();
    let reviewer = rig.stranger(9, "trusted_verifier");
    advertise(&reviewer, &mixed_capacity()).await;
    (rig, granted)
}

async fn qualify_formal(node: &Node<'_>) -> FormalPermit {
    qualify(node).await;
    // A claim declaration alone cannot add the export capability.
    assert_eq!(node.claim_for(1, "lean4:l1").await.0, 204);
    let store = &node.rig.store;
    assert_eq!(store.formal_permit(&node.worker_id, now_ms()), Ok(None));
    advertise(node, &mixed_capacity()).await;
    for positive in [true, false] {
        let lease = tokio::time::timeout(Duration::from_secs(12), async {
            loop {
                let reply = node.claim_for(1, "lean4:l1").await;
                if reply.0 == 204 {
                    continue;
                }
                assert_eq!(reply.0, 200, "{:?}", code(&reply));
                let assignment = ClaimAssignment::decode(&reply.1).unwrap();
                assert_eq!(
                    assignment.execution_spec.delivery_mode,
                    DeliveryMode::KproofUploadUnder16Mb
                );
                break lease_of(&assignment);
            }
        })
        .await
        .expect("exam not offered in an empty queue");
        let grant = store.formal_lease(&lease.lease_id).unwrap().unwrap();
        assert_eq!(grant.purpose, FormalPurpose::Probe);
        assert_eq!(node.start(&lease).await.0, 200);
        let result = if positive {
            let proof = kproof(100);
            let result = uploaded(&proof, &proof, BlobEncoding::Identity);
            node.submit(&lease, result, &[(PART_KPROOF, &proof)]).await
        } else {
            node.submit(&lease, failed("type mismatch"), &[]).await
        };
        assert_eq!(result.0, 200, "{:?}", code(&result));
        node.rig
            .eventually("graded exam", |_| {
                let p = store.formal_progress(&grant.permit).unwrap();
                p.positive == 1 && p.negative == u32::from(!positive)
            })
            .await;
        assert_eq!(
            store.formal_eligible(&grant.permit, now_ms()),
            Ok(!positive)
        );
    }
    let worker = store.worker(&node.worker_id).unwrap().unwrap();
    assert_eq!(worker.trust_state, TrustState::Probation);
    store
        .formal_permit(&node.worker_id, now_ms())
        .unwrap()
        .unwrap()
}

fn public_id(label: &str) -> String {
    format!("pmformal-{}", sha(label.as_bytes()))
}

fn admit(rig: &Rig, permit: &FormalPermit, id: &str, owner: &str) -> Admission {
    admit_at(rig, permit, id, owner, now_ms(), 30_000)
}

fn admit_at(
    rig: &Rig,
    permit: &FormalPermit,
    id: &str,
    owner: &str,
    accepted: u64,
    reservation_ms: u64,
) -> Admission {
    admit_with_slots(rig, permit, id, owner, accepted, reservation_ms, 1)
}

fn admit_with_slots(
    rig: &Rig,
    permit: &FormalPermit,
    id: &str,
    owner: &str,
    accepted: u64,
    reservation_ms: u64,
    free: u64,
) -> Admission {
    let mut payload = lean_payload(id, "lean4:l1", GOOD);
    payload.submitter_member_id = Some(owner.into());
    let grant = permit.clone();
    let job = NewJob {
        lane_id: "L1".into(),
        payload,
        request_envelope: None,
        schedule: JobSchedule::default(),
    };
    let result = rig
        .store
        .admit_lean(
            job,
            "test-l1".into(),
            true,
            move || accepted,
            move |w, now| {
                (w.worker_id == grant.worker_id).then(|| SlotOffer {
                    free,
                    expires_ms: now + reservation_ms,
                    permit: Some(grant.clone()),
                })
            },
        )
        .unwrap();
    rig.wake.notify_waiters();
    result
}

#[tokio::test]
async fn ordinary_l1_takes_only_reserved_public_work_after_both_exams() {
    let healthy = Arc::new(AtomicBool::new(true));
    let (rig, _) = pilot_with_health(healthy.clone()).await;
    let node = rig.stranger(1, "draft_verifier");
    let permit = qualify_formal(&node).await;
    rig.enqueue("legacy");
    assert_eq!(node.claim_for(1, "lean4:l1").await.0, 204);
    assert!(matches!(
        admit(&rig, &permit, &public_id("self"), "MEMBER-1"),
        Admission::Refused
    ));
    let id: &str = &public_id("public");
    assert!(matches!(
        admit(&rig, &permit, id, "author"),
        Admission::Accepted(_)
    ));
    let old = rig.node(2).await;
    let old_assignment = old.claim().await;
    assert_eq!(
        rig.behind(&lease_of(&old_assignment)),
        ("legacy".into(), false)
    );
    assert_eq!(old.claim_for(1, "lean4:l1").await.0, 204);
    // An already accepted order waits during a reviewer outage.
    let reviewer = rig.stranger(9, "trusted_verifier");
    let expires = rig
        .capacity_reports
        .get(&reviewer.worker_id, now_ms())
        .unwrap()
        .expires_at_ms;
    assert!(rig
        .capacity_reports
        .get(&reviewer.worker_id, expires)
        .is_none());
    assert_eq!(node.claim_for(1, "lean4:l1").await.0, 204);
    assert!(rig.store.lease_history("L1", id).unwrap().is_empty());
    advertise(&reviewer, &mixed_capacity()).await;
    healthy.store(false, Ordering::SeqCst);
    assert_eq!(node.claim_for(1, "lean4:l1").await.0, 204);
    assert!(rig.store.lease_history("L1", id).unwrap().is_empty());
    healthy.store(true, Ordering::SeqCst);
    draft(&rig, "draft");
    let reply = node.json(PATH_CLAIM, &mixed_request(&node)).await;
    assert_eq!(reply.0, 200, "{:?}", code(&reply));
    let assignment = ClaimAssignment::decode(&reply.1).unwrap();
    let lease = lease_of(&assignment);
    assert_eq!(rig.behind(&lease), (id.into(), false));
    assert_eq!(
        rig.store
            .formal_lease(&lease.lease_id)
            .unwrap()
            .unwrap()
            .purpose,
        FormalPurpose::Work
    );
    assert_eq!(rig.state("draft"), InternalJobState::Queued);
    assert_eq!(rig.store.formal_eligible(&permit, now_ms()), Ok(false));
    assert!(rig.store.reservations(now_ms()).unwrap().is_empty());
}

#[tokio::test]
async fn permit_withdrawn_during_formal_poll_gives_the_work_back() {
    let (rig, granted) = pilot().await;
    let node = rig.stranger(1, "draft_verifier");
    let permit = qualify_formal(&node).await;
    let before = registrations(&rig);
    let poll = node.claim_for(8, "lean4:l1");
    tokio::pin!(poll);
    tokio::select! {
        result = &mut poll => panic!("poll ended before change: {:?}",code(&result)),
        () = rig.eventually("poll entered", |r| registrations(r) > before) => {}
    }
    granted.store(false, Ordering::SeqCst);
    let id: &str = &public_id("late");
    assert!(matches!(
        admit(&rig, &permit, id, "author"),
        Admission::Accepted(_)
    ));
    assert_eq!(poll.await.0, 204);
    rig.eventually("returned without spending an attempt", |r| {
        let job = r.store.job("L1", id).unwrap().unwrap();
        job.state == InternalJobState::Queued
            && job.attempts == 0
            && r.store.reservations(now_ms()).unwrap().is_empty()
            && r.store.active_leases(&node.worker_id, now_ms()) == Ok(0)
    })
    .await;
    complete_draft(&node, "still-drafts").await;

    // Two trusted devices under one central account. The Host only
    // accepts a decision naming its configured reviewer device.
    let other = rig.stranger(8, "trusted_verifier");
    rig.members
        .known
        .lock()
        .unwrap()
        .get_mut(&other.token)
        .unwrap()
        .0 = "member-9".into();
    assert_eq!(other.heartbeat(true).await.0, 200);
    assert_eq!(other.claim_for(1, "lean4:l1").await.0, 204);
    let reviewer = rig.stranger(9, "trusted_verifier");
    advertise(&reviewer, &mixed_capacity()).await;
    let review = lease_of(&reviewer.claim().await);
    assert_eq!(rig.behind(&review), (id.into(), false));
    assert_eq!(rig.store.formal_lease(&review.lease_id), Ok(None));
    let leases = rig.store.lease_history("L1", id).unwrap();
    assert_eq!(leases.len(), 2);
    assert_eq!(leases[0].state, LeaseState::Revoked);
    assert_eq!(leases[1].lease.worker_id, reviewer.worker_id);
}

#[tokio::test]
async fn a_smaller_heartbeat_budget_invalidates_a_formal_only_poll() {
    let (rig, _) = pilot().await;
    let node = rig.stranger(1, "draft_verifier");
    let permit = qualify_formal(&node).await;
    let before = registrations(&rig);
    let poll = node.claim_for(8, "lean4:l1");
    tokio::pin!(poll);
    tokio::select! {
        result = &mut poll => panic!("poll ended before change: {:?}",code(&result)),
        () = rig.eventually("poll entered", |r| registrations(r) > before) => {}
    }
    let mut hb = heartbeat(&node.worker_id, false);
    hb.free_ram_mb = 1_024;
    let reply = node
        .post(PATH_HEARTBEAT)
        .header("content-type", "application/json")
        .header(
            HEADER_CAPACITY_REPORT,
            serde_json::to_string(&mixed_capacity()).unwrap(),
        )
        .body(hb.encode().unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(reply.status(), 200);
    // Simulate an already accepted order racing the heartbeat update.
    let id: &str = &public_id("lower-memory");
    assert!(matches!(
        admit(&rig, &permit, id, "author"),
        Admission::Accepted(_)
    ));
    assert_eq!(poll.await.0, 204);
    rig.eventually("withdrawn offer", |r| {
        let job = r.store.job("L1", id).unwrap().unwrap();
        job.state == InternalJobState::Queued
            && job.attempts == 0
            && r.store.active_leases(&node.worker_id, now_ms()) == Ok(0)
    })
    .await;
    // Returning an undelivered assignment releases its reservation.
    // This alone must not transfer ordinary work to the reviewer.
    assert!(rig.store.reservations(now_ms()).unwrap().is_empty());
    let reviewer = rig.stranger(9, "trusted_verifier");
    advertise(&reviewer, &mixed_capacity()).await;
    assert_eq!(reviewer.claim_for(1, "lean4:l1").await.0, 204);
    advertise(&node, &mixed_capacity()).await;
    let lease = lease_of(&node.claim().await);
    assert_eq!(rig.behind(&lease), (id.into(), false));
}

#[tokio::test]
async fn turning_off_the_pilot_drains_a_waiting_order_after_restart() {
    let (rig, _) = pilot().await;
    let dir = rig.dir.clone();
    let node = rig.stranger(1, "draft_verifier");
    let permit = qualify_formal(&node).await;
    let id = public_id("stop");
    // The reservation must already be expired, but normal reviewer fallback
    // must not be due. A wall-clock correction can outlast a one-second poll.
    let accepted = now_ms().saturating_sub(2_000);
    assert!(matches!(
        admit_at(&rig, &permit, &id, "author", accepted, 1),
        Admission::Accepted(_)
    ));
    let reviewer = rig.stranger(9, "trusted_verifier");
    advertise(&reviewer, &mixed_capacity()).await;
    assert_eq!(reviewer.claim_for(1, "lean4:l1").await.0, 204);
    assert!(rig.store.reservations(now_ms()).unwrap().is_empty());
    assert!(now_ms().saturating_sub(accepted) < pmev_store::PILOT_FALLBACK_MS);
    rig.shutdown().await;

    let (rig, _) = pilot_in(dir, Arc::new(AtomicBool::new(true)), false).await;
    let node = rig.stranger(1, "draft_verifier");
    advertise(&node, &mixed_capacity()).await;
    assert_eq!(node.claim_for(1, "lean4:l1").await.0, 204);
    let reviewer = rig.stranger(9, "trusted_verifier");
    let lease = lease_of(&reviewer.claim().await);
    assert_eq!(rig.behind(&lease), (id, false));
    assert_eq!(rig.store.formal_lease(&lease.lease_id), Ok(None));
}

#[tokio::test]
async fn reviewer_recovers_unclaimed_work_after_the_waiting_period() {
    let (rig, _) = pilot().await;
    let node = rig.stranger(1, "draft_verifier");
    let permit = qualify_formal(&node).await;
    let id = public_id("idle");
    // Advance only the age of the order via the admission clock.
    let since = now_ms() - pmev_store::PILOT_FALLBACK_MS;
    assert!(matches!(
        admit_at(&rig, &permit, &id, "author", since, 1),
        Admission::Accepted(_)
    ));
    let reviewer = rig.stranger(9, "trusted_verifier");
    advertise(&reviewer, &mixed_capacity()).await;
    let lease = lease_of(&reviewer.claim().await);
    assert_eq!(rig.behind(&lease), (id, false));
    assert_eq!(rig.store.formal_lease(&lease.lease_id), Ok(None));
}
