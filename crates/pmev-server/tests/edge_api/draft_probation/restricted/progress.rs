use super::*;

const DRAFT: &str = "draft_exam_passed";
const FORMAL: &str = "formal_exam_passed";
pub(super) const BOTH: &[&str] = &[DRAFT, FORMAL];

async fn check_status(node: &Node<'_>, draft: &str, formal: &str, passed: &[&str]) {
    check_memory(node, draft, formal, passed, None).await;
}

pub(super) async fn check_memory(
    node: &Node<'_>,
    draft: &str,
    formal: &str,
    passed: &[&str],
    expected: Option<(&str, u32)>,
) {
    let reply = node
        .send("/edge/v2/me", "application/json", b"{}".to_vec())
        .await;
    assert_eq!(reply.0, 200);
    let mut state: serde_json::Map<String, Value> = serde_json::from_slice(&reply.1).unwrap();
    assert_eq!(state["worker_id"], node.worker_id);
    assert!(state["member_id"].is_string());
    assert!(state["trusted"].is_boolean());
    assert_eq!(state["draft_state"], draft, "{state:?}");
    assert_eq!(state["formal_state"], formal, "{state:?}");
    let hint = expected.map(
        |(reason, budget)| json!({"reason": reason, "budget_mb": budget, "required_mb": 2048}),
    );
    assert_eq!(state.remove("draft_memory_wait"), hint, "{state:?}");
    for (key, stage) in [(DRAFT, draft), (FORMAL, formal)] {
        let field = state.remove(key);
        let expected = passed.contains(&key).then_some(Value::Bool(true));
        assert_eq!(field, expected, "{key} while {stage}");
    }
    assert_eq!(state.len(), 5, "{state:?}");
}

pub(super) async fn send_capacity(
    node: &Node<'_>,
    heartbeat: &HeartbeatRequest,
    report: &CapacityReport,
) {
    let response = node
        .post(PATH_HEARTBEAT)
        .header("content-type", "application/json")
        .header(
            HEADER_CAPACITY_REPORT,
            serde_json::to_string(report).unwrap(),
        )
        .body(heartbeat.encode().unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    // A successful heartbeat can still discard an invalid capacity header.
    let stored = node
        .rig
        .capacity_reports
        .get(&node.worker_id, now_ms())
        .unwrap();
    assert_eq!(&stored.report, report);
    assert_eq!(stored.free_ram_mb, Some(heartbeat.free_ram_mb));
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
    let mut registration = heartbeat(&node.worker_id, true);
    let profile = registration.profile.as_mut().unwrap();
    profile.total_ram_mb = 8033;
    profile.sandbox_cap_ram_mb = 2048;
    registration.free_ram_mb = 4560;
    send_capacity(&node, &registration, &capacity()).await;
    check_status(&node, "testing", "disabled", &[]).await;
    rig.capacity_reports
        .set_center_draining(&node.worker_id, true);
    check_status(&node, "waiting", "disabled", &[]).await;
    rig.capacity_reports.lift_center_draining(&node.worker_id);

    // The reserve and home cap round down separately. Check both sides
    // of the draft threshold and the minimum valid offer.
    let mut update = heartbeat(&node.worker_id, false);
    for (free, draft, budget) in [
        (1024, "waiting", Some(522)),
        (3575, "waiting", Some(1822)),
        (4560, "testing", None),
        (4016, "waiting", Some(2047)),
        (4017, "testing", None),
        (502, "waiting", None),
        (503, "waiting", Some(256)),
    ] {
        update.free_ram_mb = free;
        send_capacity(&node, &update, &capacity()).await;
        let hint = budget.map(|mb| ("insufficient_memory", mb));
        check_memory(&node, draft, "disabled", &[], hint).await;
    }

    // Even when free memory is tighter, freeing it cannot raise this cap.
    registration.profile.as_mut().unwrap().sandbox_cap_ram_mb = 1536;
    for (free, budget) in [(4560, 1536), (1024, 522)] {
        registration.free_ram_mb = free;
        send_capacity(&node, &registration, &capacity()).await;
        let hint = Some(("sandbox_cap", budget));
        check_memory(&node, "waiting", "disabled", &[], hint).await;
    }

    advertise(&node, &capacity()).await;
    let (lease, negative) = next(&node).await;
    assert!(negative);
    update.free_ram_mb = 3575;
    send_capacity(&node, &update, &capacity()).await;
    check_status(&node, "pending", "disabled", &[]).await;
    answer(&node, &lease, pass()).await;
    check_status(&node, "blocked", "disabled", &[]).await;
}

#[tokio::test]
async fn draft_memory_hint_requires_an_idle_matching_single_slot() {
    let rig = fresh().await;
    let node = rig.stranger(2, "draft_verifier");
    let reports = &rig.capacity_reports;
    let mut hb = heartbeat(&node.worker_id, true);
    hb.free_ram_mb = 3575;
    // A configured second slot need not be effective.
    let mut slots = CapacityReport {
        configured_slots: 2,
        ..capacity()
    };
    send_capacity(&node, &hb, &slots).await;
    let hint = Some(("insufficient_memory", 1822));
    check_memory(&node, "waiting", "disabled", &[], hint).await;
    let other = rig.stranger(3, "draft_verifier");
    check_status(&other, "waiting", "disabled", &[]).await;
    reports.set_center_draining(&node.worker_id, true);
    check_status(&node, "waiting", "disabled", &[]).await;
    reports.lift_center_draining(&node.worker_id);
    check_memory(&node, "waiting", "disabled", &[], hint).await;
    let expiry = reports
        .get(&node.worker_id, now_ms())
        .unwrap()
        .expires_at_ms;
    assert!(reports.get(&node.worker_id, expiry).is_none());
    check_status(&node, "waiting", "disabled", &[]).await;

    hb.profile = None;
    for (reason, available_slots, body_free, effective_slots, toolchain) in [
        ("ok", 0, 1, 1, TOOLCHAIN),
        ("host_busy", 0, 0, 1, TOOLCHAIN),
        ("host_busy", 1, 1, 1, TOOLCHAIN),
        ("ok", 1, 0, 1, TOOLCHAIN),
        ("ok", 1, 1, 1, "leanprover/lean4:v4.35.0"),
    ] {
        hb.sandbox_slots_free = body_free;
        let report = CapacityReport {
            available_slots,
            effective_slots,
            capacity_reason: reason.into(),
            toolchains: [toolchain.into()].into(),
            ..slots.clone()
        };
        send_capacity(&node, &hb, &report).await;
        check_status(&node, "waiting", "disabled", &[]).await;
    }
    hb.sandbox_slots_free = 1;
    send_capacity(&node, &hb, &slots).await;
    check_memory(&node, "waiting", "disabled", &[], hint).await;
    slots.effective_slots = 2;
    send_capacity(&node, &hb, &slots).await;
    check_status(&node, "waiting", "disabled", &[]).await;
    hb.free_ram_mb = 4560;
    send_capacity(&node, &hb, &slots).await;
    check_status(&node, "testing", "disabled", &[]).await;
}

#[tokio::test]
async fn draft_memory_hint_waits_for_the_reserved_slot_to_be_returned() {
    let (rig, _) = pilot().await;
    let node = rig.stranger(1, "draft_verifier");
    let permit = qualify_formal(&node).await;
    let mut low = heartbeat(&node.worker_id, false);
    low.free_ram_mb = 3_575;
    let hint = Some(("insufficient_memory", 1_822));
    send_capacity(&node, &low, &mixed_capacity()).await;
    check_memory(&node, "waiting", "waiting", BOTH, hint).await;

    // The next heartbeat can lose memory while the slot is still reserved.
    advertise(&node, &mixed_capacity()).await;
    let id = public_id("reserved-slot");
    assert!(matches!(
        admit(&rig, &permit, &id, "author"),
        Admission::Accepted(_)
    ));
    check_status(&node, "waiting", "waiting", BOTH).await;
    send_capacity(&node, &low, &mixed_capacity()).await;
    assert_eq!(rig.store.reservations(now_ms()).unwrap().len(), 1);
    assert_eq!(rig.store.active_leases(&node.worker_id, now_ms()), Ok(0));
    check_status(&node, "waiting", "waiting", BOTH).await;

    advertise(&node, &mixed_capacity()).await;
    let lease = lease_of(&node.claim().await);
    assert_eq!(rig.behind(&lease), (id, false));
    assert!(rig.store.reservations(now_ms()).unwrap().is_empty());
    assert_eq!(rig.store.active_leases(&node.worker_id, now_ms()), Ok(1));
    send_capacity(&node, &low, &mixed_capacity()).await;
    check_status(&node, "waiting", "waiting", BOTH).await;

    // Return the unstarted lease without changing the low-memory heartbeat.
    assert_eq!(node.decline(&lease).await.0, 204);
    check_memory(&node, "waiting", "waiting", BOTH, hint).await;
}
