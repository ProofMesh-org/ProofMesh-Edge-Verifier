use super::*;
use futures_util::future::join_all;
use std::sync::atomic::AtomicBool;

mod member_block;

const OTHER: &str = "leanprover/lean4:v4.35.0";

fn expire(node: &Node<'_>) {
    let reports = &node.rig.capacity_reports;
    let current = reports.get(&node.worker_id, now_ms()).unwrap();
    // Observe expiry at the boundary. Keep the real heartbeat data intact
    // and use the same sticky expiry flag as a later claim.
    assert!(reports
        .get(&node.worker_id, current.expires_at_ms)
        .is_none());
    assert!(reports.expired(&node.worker_id));
}

#[tokio::test]
async fn missing_expired_or_incompatible_capacity_cannot_start_admission() {
    let rig = fresh().await;
    let reports = [
        None,
        Some(capacity()),
        Some(CapacityReport {
            toolchains: [OTHER.into()].into(),
            ..capacity()
        }),
        Some(CapacityReport {
            capabilities: ["lean4:l1".into()].into(),
            ..capacity()
        }),
        Some(CapacityReport {
            available_slots: 0,
            capacity_reason: "paused".into(),
            ..capacity()
        }),
    ];
    let nodes: Vec<_> = (1..=5).map(|i| rig.stranger(i, "draft_verifier")).collect();
    for (node, report) in nodes.iter().zip(&reports) {
        if let Some(report) = report {
            advertise(node, report).await;
        } else {
            assert_eq!(node.heartbeat(true).await.0, 200);
        }
    }
    expire(&nodes[1]);
    join_all(nodes.iter().map(|node| async move {
        assert_eq!(node.claim_for(2, DRAFT_CAPABILITY).await.0, 204);
        let store = &node.rig.store;
        assert_eq!(store.active_leases(&node.worker_id, now_ms()), Ok(0));
        assert!(store
            .outstanding_canary(&node.worker_id, "L1", DRAFT_CAPABILITY, ENVIRONMENT)
            .unwrap()
            .is_none());
        assert_eq!(
            store.draft_progress(&node.worker_id).unwrap(),
            Default::default()
        );
    }))
    .await;
    advertise(&nodes[1], &capacity()).await;
    complete_probe(&nodes[1]).await;
}

#[tokio::test]
async fn a_mixed_worker_without_a_report_keeps_only_formal_dispatch() {
    let rig = fresh().await;
    let node = rig.node(1).await;
    draft(&rig, "draft");
    rig.enqueue("formal");
    let reply = node.json(PATH_CLAIM, &mixed_request(&node)).await;
    assert_eq!(reply.0, 200, "{:?}", code(&reply));
    regressions::submit_formal(&node, &ClaimAssignment::decode(&reply.1).unwrap(), "formal").await;
    assert_eq!(node.claim_for(2, DRAFT_CAPABILITY).await.0, 204);
    assert_eq!(rig.state("draft"), InternalJobState::Queued);
    assert!(rig
        .rendered()
        .contains("pmev_draft_probes_assigned_total 0\n"));
}

#[tokio::test]
async fn existing_worker_outside_rollout_keeps_drafts_without_capacity_extension() {
    let rig = rig().await;
    let dir = rig.dir.clone();
    let node = rig.stranger(1, "draft_verifier");
    assert_eq!(node.heartbeat(true).await.0, 200);
    complete_draft(&node, "before").await;
    rig.shutdown().await;

    let rig = rig_in(dir, with_checker(), |config| {
        config.draft_probation = true;
        config.draft_probation_percent = 0;
    })
    .await;
    let node = rig.stranger(1, "draft_verifier");
    assert_eq!(node.heartbeat(false).await.0, 200);
    complete_draft(&node, "after").await;
    assert!(rig
        .rendered()
        .contains("pmev_draft_probes_assigned_total 0\n"));
    assert_eq!(
        rig.store.draft_progress(&node.worker_id).unwrap(),
        Default::default()
    );
}

async fn update_heartbeat(node: &Node<'_>, hb: HeartbeatRequest) {
    let response = node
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
    assert_eq!(response.status(), 200);
    let stored = node
        .rig
        .capacity_reports
        .get(&node.worker_id, now_ms())
        .unwrap();
    assert_eq!(stored.report, mixed_capacity());
}

#[tokio::test]
async fn mixed_long_poll_rechecks_capacity_before_delivering_business() {
    let rig = fresh().await;
    let node = rig.node(1).await;
    qualify(&node).await;
    let backup = rig.node(2).await;
    rig.store
        .update_trust(&backup.worker_id, |t| t.state = TrustState::Active)
        .unwrap();
    let request = mixed_request(&node);
    for id in [
        "expired",
        "busy",
        "toolchain",
        "capability",
        "memory",
        "version",
        "missing",
    ] {
        advertise(&node, &mixed_capacity()).await;
        invalidate_poll(&node, &request, id, DRAFT_CAPABILITY, async {
            let mut report = mixed_capacity();
            match id {
                "expired" => return expire(&node),
                "memory" => {
                    let mut hb = heartbeat(&node.worker_id, false);
                    hb.free_ram_mb = 1_024;
                    return update_heartbeat(&node, hb).await;
                }
                "version" => {
                    let mut hb = heartbeat(&node.worker_id, true);
                    hb.profile.as_mut().unwrap().client_version = "0.9.9".into();
                    update_heartbeat(&node, hb).await;
                    let current = rig.store.worker(&node.worker_id).unwrap().unwrap();
                    assert_eq!(current.client_version.as_deref(), Some("0.9.9"));
                    return;
                }
                "missing" => {
                    assert_eq!(node.heartbeat(false).await.0, 200);
                    return;
                }
                "busy" => {
                    report.available_slots = 0;
                    report.active_slots = 1;
                }
                "toolchain" => report.toolchains = [OTHER.into()].into(),
                "capability" => {
                    report.capabilities.remove(DRAFT_CAPABILITY);
                }
                _ => unreachable!(),
            }
            advertise(&node, &report).await;
        })
        .await;
        advertise(&backup, &capacity()).await;
        finish_draft(&backup, id).await;
    }
    advertise(&node, &mixed_capacity()).await;
    complete_draft(&node, "recovered").await;
}

#[tokio::test]
async fn newly_incurred_custody_penalty_revokes_a_ready_waiter_and_next_business_claim() {
    let rig = fresh().await;
    let node = rig.node(1).await;
    qualify(&node).await;
    advertise(&node, &mixed_capacity()).await;
    invalidate_poll(
        &node,
        &mixed_request(&node),
        "penalty",
        DRAFT_CAPABILITY,
        async {
            rig.store
                .update_trust(&node.worker_id, |t| t.custody_failed = 1)
                .unwrap();
        },
    )
    .await;
    let (lease, negative) = next(&node).await;
    assert!(negative);
    answer(&node, &lease, failed("type mismatch")).await;
    let p = rig.store.draft_progress(&node.worker_id).unwrap();
    assert_eq!((p.passed, p.positive, p.ready), (5, 4, false));
    assert_eq!(rig.state("penalty"), InternalJobState::Queued);
    rig.enqueue("formal");
    regressions::submit_formal(&node, &node.claim().await, "formal").await;
}

#[tokio::test]
async fn waiting_mixed_poll_takes_new_formal_work_while_another_worker_waits_for_a_probe() {
    let (rig, attempted, ready) = recovering().await;
    let mixed = rig.node(1).await;
    let newcomer = rig.stranger(2, "draft_verifier");
    advertise(&mixed, &mixed_capacity()).await;
    advertise(&newcomer, &capacity()).await;
    let request = mixed_request(&mixed);
    let formal = mixed.json(PATH_CLAIM, &request);
    let probe = newcomer.claim_for(12, DRAFT_CAPABILITY);
    tokio::pin!(formal, probe);
    let in_dispatch = async {
        attempted.notified().await;
        rig.eventually("both polls queued", |r| registrations(r) >= 2)
            .await;
    };
    tokio::select! {
        reply = &mut formal => panic!("early formal offer {:?}", code(&reply)),
        reply = &mut probe => panic!("early draft offer {:?}", code(&reply)),
        () = in_dispatch => {}
    }
    rig.enqueue("new-formal");
    let reply = formal.await;
    assert_eq!(reply.0, 200, "{:?}", code(&reply));
    regressions::submit_formal(
        &mixed,
        &ClaimAssignment::decode(&reply.1).unwrap(),
        "new-formal",
    )
    .await;
    assert_eq!(
        rig.store.active_leases(&newcomer.worker_id, now_ms()),
        Ok(0)
    );
    ready.store(true, Ordering::SeqCst);
    let reply = probe.await;
    assert_eq!(reply.0, 200, "{:?}", code(&reply));
    let lease = lease_of(&ClaimAssignment::decode(&reply.1).unwrap());
    assert!(rig.behind(&lease).1);
}

#[tokio::test]
async fn a_mixed_poll_cannot_deliver_formal_work_after_the_capability_is_withdrawn() {
    let rig = fresh().await;
    rig.canaries.attach(ENVIRONMENT, Box::new(Checker("busy")));
    let node = rig.node(1).await;
    advertise(&node, &mixed_capacity()).await;
    let request = mixed_request(&node);
    invalidate_poll(&node, &request, "formal-after-change", "lean4:l1", async {
        advertise(&node, &capacity()).await;
    })
    .await;
    advertise(&node, &mixed_capacity()).await;
    let reply = node.json(PATH_CLAIM, &request).await;
    assert_eq!(reply.0, 200, "{:?}", code(&reply));
    regressions::submit_formal(
        &node,
        &ClaimAssignment::decode(&reply.1).unwrap(),
        "formal-after-change",
    )
    .await;
}

struct RecoveringChecker {
    attempted: Arc<Notify>,
    ready: Arc<AtomicBool>,
}

impl TrustedChecker for RecoveringChecker {
    fn environment_fingerprint(&self) -> String {
        "v1".into()
    }

    fn check(&mut self, task: &EdgeTask) -> CheckVerdict {
        if self.ready.load(Ordering::SeqCst) {
            Checker("v1").check(task)
        } else {
            self.attempted.notify_one();
            CheckVerdict::Inconclusive
        }
    }
}

async fn recovering() -> (Rig, Arc<Notify>, Arc<AtomicBool>) {
    let rig = fresh().await;
    let attempted = Arc::new(Notify::new());
    let ready = Arc::new(AtomicBool::new(false));
    rig.canaries.attach(
        ENVIRONMENT,
        Box::new(RecoveringChecker {
            attempted: attempted.clone(),
            ready: ready.clone(),
        }),
    );
    (rig, attempted, ready)
}

#[tokio::test]
async fn same_poll_resumes_after_a_transient_checker_failure_without_new_work() {
    let (rig, attempted, ready) = recovering().await;
    let node = rig.stranger(1, "draft_verifier");
    advertise(&node, &capacity()).await;
    let claim = complete_probe(&node);
    tokio::pin!(claim);
    tokio::select! {
        () = &mut claim => panic!("unexpected probe while checker unavailable"),
        () = attempted.notified() => {}
    }
    ready.store(true, Ordering::SeqCst);
    claim.await;
    let p = rig.store.draft_progress(&node.worker_id).unwrap();
    assert_eq!((p.passed, p.consecutive_failures), (1, 0));
}

#[tokio::test]
async fn incompatible_new_poll_retires_an_older_probe_waiter_before_refill() {
    let (rig, attempted, ready) = recovering().await;
    let node = rig.stranger(1, "draft_verifier");
    advertise(&node, &capacity()).await;
    let old = node.claim_for(12, DRAFT_CAPABILITY);
    tokio::pin!(old);
    tokio::select! {
        reply = &mut old => panic!("unexpected early claim response {:?}", code(&reply)),
        () = attempted.notified() => {}
    }
    let mut new = claim_request(&node.worker_id, 1, DRAFT_CAPABILITY);
    new.toolchains = [OTHER.into()].into();
    assert_eq!(node.json(PATH_CLAIM, &new).await.0, 204);
    ready.store(true, Ordering::SeqCst);
    let reply = tokio::time::timeout(Duration::from_secs(3), old)
        .await
        .expect("old poll survived replacement");
    assert_eq!(reply.0, 204);
    assert_eq!(rig.store.active_leases(&node.worker_id, now_ms()), Ok(0));
    complete_probe(&node).await;
}
