use super::*;

const DRAFT: &str = "draft_exam_passed";
const FORMAL: &str = "formal_exam_passed";
const BOTH: &[&str] = &[DRAFT, FORMAL];

async fn check_status(node: &Node<'_>, draft: &str, formal: &str, passed: &[&str]) {
    let reply = node
        .send("/edge/v2/me", "application/json", b"{}".to_vec())
        .await;
    assert_eq!(reply.0, 200);
    let mut state: serde_json::Map<String, Value> = serde_json::from_slice(&reply.1).unwrap();
    assert_eq!(state["draft_state"], draft, "{state:?}");
    assert_eq!(state["formal_state"], formal, "{state:?}");
    for (key, stage) in [(DRAFT, draft), (FORMAL, formal)] {
        let field = state.remove(key);
        let expected = passed.contains(&key).then_some(Value::Bool(true));
        assert_eq!(field, expected, "{key} while {stage}");
    }
    assert_eq!(state.len(), 5, "{state:?}");
}

#[tokio::test]
async fn identity_progress_requires_live_capacity_and_formal_offer() {
    let healthy = Arc::new(AtomicBool::new(true));
    let (rig, _) = pilot_with_health(healthy.clone()).await;
    let node = rig.stranger(1, "draft_verifier");
    let reports = &rig.capacity_reports;
    let grant = qualify_formal(&node).await;
    let reviewer = rig.stranger(9, "trusted_verifier");
    assert_eq!(node.claim_for(1, "lean4:l1").await.0, 204);
    check_status(&node, "ready", "ready", BOTH).await;
    healthy.store(false, Ordering::SeqCst);
    check_status(&node, "ready", "waiting", BOTH).await;
    healthy.store(true, Ordering::SeqCst);
    reports.set_center_draining(&reviewer.worker_id, true);
    check_status(&node, "ready", "waiting", BOTH).await;
    reports.lift_center_draining(&reviewer.worker_id);
    advertise(&reviewer, &mixed_capacity()).await;
    advertise(&node, &capacity()).await;
    check_status(&node, "ready", "waiting", BOTH).await;
    reports.clear(&node.worker_id);
    check_status(&node, "waiting", "waiting", BOTH).await;
    advertise(&node, &mixed_capacity()).await;
    check_status(&node, "ready", "waiting", BOTH).await;
    assert!(rig.store.formal_eligible(&grant, now_ms()).unwrap());

    let id = public_id("busy");
    assert!(matches!(
        admit(&rig, &grant, &id, "author"),
        Admission::Accepted(_)
    ));
    assert_eq!(rig.behind(&node.begin().await), (id, false));
    assert!(!rig.store.formal_eligible(&grant, now_ms()).unwrap());
    check_status(&node, "waiting", "waiting", BOTH).await;
}

#[tokio::test]
async fn the_last_slot_stays_busy_from_reservation_to_lease() {
    let (rig, _) = pilot().await;
    let node = rig.stranger(1, "draft_verifier");
    let grant = qualify_formal(&node).await;
    assert_eq!(node.claim_for(1, "lean4:l1").await.0, 204);
    check_status(&node, "ready", "ready", BOTH).await;

    let id = public_id("reserved");
    assert!(matches!(
        admit(&rig, &grant, &id, "author"),
        Admission::Accepted(_)
    ));
    let held = rig.store.reservations(now_ms()).unwrap();
    assert_eq!(held.len(), 1);
    assert_eq!(held.values().next(), Some(&node.worker_id));
    assert_eq!(rig.store.active_leases(&node.worker_id, now_ms()), Ok(0));
    for _ in 0..2 {
        check_status(&node, "waiting", "waiting", BOTH).await;
    }
    assert!(matches!(
        admit(&rig, &grant, &public_id("extra"), "author"),
        Admission::Refused
    ));
    assert_eq!(rig.store.reservations(now_ms()), Ok(held));
    assert_eq!(rig.behind(&node.begin().await), (id, false));
    assert!(rig.store.reservations(now_ms()).unwrap().is_empty());
    assert_eq!(rig.store.active_leases(&node.worker_id, now_ms()), Ok(1));
    check_status(&node, "waiting", "waiting", BOTH).await;
}

#[tokio::test]
async fn a_formal_reservation_leaves_only_the_spare_draft_slot() {
    let (rig, _) = pilot().await;
    let node = rig.stranger(1, "draft_verifier");
    let grant = qualify_formal(&node).await;
    let two = CapacityReport {
        configured_slots: 2,
        effective_slots: 2,
        available_slots: 2,
        ..mixed_capacity()
    };
    advertise(&node, &two).await;
    assert_eq!(node.claim_for(1, "lean4:l1").await.0, 204);
    check_status(&node, "ready", "ready", BOTH).await;
    let id = public_id("one-of-two");
    assert!(matches!(
        admit_with_slots(&rig, &grant, &id, "author", now_ms(), 30_000, 2),
        Admission::Accepted(_)
    ));
    check_status(&node, "ready", "waiting", BOTH).await;

    // A pending reservation cannot be the job already running at heartbeat time.
    let busy = CapacityReport {
        active_slots: 1,
        available_slots: 1,
        ..two.clone()
    };
    advertise(&node, &busy).await;
    assert_eq!(rig.store.active_leases(&node.worker_id, now_ms()), Ok(0));
    assert_eq!(rig.store.reservations(now_ms()).unwrap().len(), 1);
    check_status(&node, "waiting", "waiting", BOTH).await;
    advertise(&node, &two).await;
    check_status(&node, "ready", "waiting", BOTH).await;
    assert_eq!(rig.behind(&node.begin().await), (id, false));
    assert!(rig.store.reservations(now_ms()).unwrap().is_empty());
    check_status(&node, "ready", "waiting", BOTH).await;
}

#[tokio::test]
async fn progress_after_reviewer_check_uses_the_current_grant() {
    let revocation = Revocation::default();
    let (rig, _) = pilot_with_review(
        Arc::new(TempDir::new().unwrap()),
        Review(Arc::new(AtomicBool::new(true)), revocation.clone()),
        true,
    )
    .await;
    let node = rig.stranger(1, "draft_verifier");
    let permit = qualify_formal(&node).await;
    assert_eq!(node.claim_for(1, "lean4:l1").await.0, 204);
    check_status(&node, "ready", "ready", BOTH).await;
    // A reviewer check may be delayed while the grant is withdrawn.
    *revocation.lock().unwrap() = Some((rig.store.clone(), permit));
    check_status(&node, "ready", "waiting", &[DRAFT]).await;
    assert!(revocation.lock().unwrap().is_none());
    assert_eq!(rig.store.formal_permit(&node.worker_id, now_ms()), Ok(None));
}

#[tokio::test]
async fn a_mixed_poll_taking_the_last_slot_cannot_leave_progress_ready() {
    let (rig, _) = pilot().await;
    let node = rig.stranger(1, "draft_verifier");
    qualify_formal(&node).await;
    draft(&rig, "last-slot");
    let reply = node.json(PATH_CLAIM, &mixed_request(&node)).await;
    assert_eq!(reply.0, 200, "{:?}", code(&reply));
    let lease = lease_of(&ClaimAssignment::decode(&reply.1).unwrap());
    assert_eq!(rig.behind(&lease), ("last-slot".into(), false));
    assert_eq!(rig.store.active_leases(&node.worker_id, now_ms()), Ok(1));
    // The last heartbeat still reports a free slot, and the claim just
    // announced a formal offer. The active draft lease takes precedence.
    check_status(&node, "waiting", "waiting", BOTH).await;
}

#[tokio::test]
async fn identity_progress_requires_current_scope_version_and_grant() {
    let (rig, _) = pilot().await;
    let node = rig.stranger(1, "draft_verifier");
    let grant = qualify_formal(&node).await;
    rig.capacity_reports.clear(&node.worker_id);
    check_status(&node, "waiting", "waiting", BOTH).await;
    rig.canaries.attach(ENVIRONMENT, Box::new(Checker("v2")));
    check_status(&node, "waiting", "waiting", &[]).await;
    rig.canaries.attach(ENVIRONMENT, Box::new(Exam));
    check_status(&node, "waiting", "waiting", BOTH).await;

    let mut changed = heartbeat(&node.worker_id, true);
    changed.profile.as_mut().unwrap().client_version = "0.9.9".into();
    assert_eq!(node.json(PATH_HEARTBEAT, &changed).await.0, 200);
    check_status(&node, "waiting", "waiting", &[DRAFT]).await;
    assert_eq!(node.heartbeat(true).await.0, 200);
    check_status(&node, "waiting", "waiting", BOTH).await;

    rig.store.revoke_formal_permit(&grant, now_ms()).unwrap();
    check_status(&node, "waiting", "waiting", &[DRAFT]).await;
    let replacement = FormalPermit {
        generation: grant.generation + 1,
        permit_id: "replacement".into(),
        ..grant
    };
    assert!(rig
        .store
        .record_formal_permit(&replacement, now_ms())
        .unwrap());
    advertise(&node, &mixed_capacity()).await;
    check_status(&node, "ready", "testing", &[DRAFT]).await;
}

#[tokio::test]
async fn identity_progress_suspends_both_passes_during_draft_retest() {
    let (rig, _) = pilot().await;
    let node = rig.stranger(1, "draft_verifier");
    let grant = qualify_formal(&node).await;
    let draft = || rig.store.draft_progress(&node.worker_id).unwrap();
    for i in 0..draft().jobs_remaining {
        complete_draft(&node, &format!("draft-{i}")).await;
    }
    // The last verdict still says ready before either retest lease exists.
    assert!(draft().ready);
    check_status(&node, "testing", "waiting", &[]).await;
    let (lease, negative) = next(&node).await;
    assert!(negative);
    check_status(&node, "pending", "waiting", &[]).await;
    answer(&node, &lease, failed("type mismatch")).await;
    check_status(&node, "testing", "waiting", &[]).await;
    complete_probe(&node).await;
    rig.capacity_reports.clear(&node.worker_id);
    check_status(&node, "waiting", "waiting", BOTH).await;

    // Advance only the grant deadline in the temporary store.
    let db = rusqlite::Connection::open_with_flags(
        rig.dir.path().join("store/pmev.sqlite3"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE,
    )
    .unwrap();
    let expired = db
        .execute(
            "UPDATE formal_permits SET expires_at_ms = 1 WHERE permit_id = ?1",
            [&grant.permit_id],
        )
        .unwrap();
    assert_eq!(expired, 1);
    check_status(&node, "waiting", "waiting", &[DRAFT]).await;
}

#[tokio::test]
async fn identity_progress_waits_for_real_draft_resources() {
    let rig = fresh().await;
    let node = rig.stranger(2, "draft_verifier");
    advertise(&node, &capacity()).await;
    check_status(&node, "testing", "disabled", &[]).await;
    rig.capacity_reports
        .set_center_draining(&node.worker_id, true);
    check_status(&node, "waiting", "disabled", &[]).await;
    rig.capacity_reports.lift_center_draining(&node.worker_id);
    let mut low = heartbeat(&node.worker_id, false);
    low.free_ram_mb = 1024;
    let response = node
        .post(PATH_HEARTBEAT)
        .header("content-type", "application/json")
        .header(
            HEADER_CAPACITY_REPORT,
            serde_json::to_string(&capacity()).unwrap(),
        )
        .body(low.encode().unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    check_status(&node, "waiting", "disabled", &[]).await;

    advertise(&node, &capacity()).await;
    let (lease, negative) = next(&node).await;
    assert!(negative);
    answer(&node, &lease, pass()).await;
    check_status(&node, "blocked", "disabled", &[]).await;
}
