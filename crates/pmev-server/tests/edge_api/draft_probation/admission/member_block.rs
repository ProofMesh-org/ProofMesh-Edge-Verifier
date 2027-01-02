use super::*;

fn second_token<'a>(rig: &'a Rig, role: &str) -> Node<'a> {
    // Bind the second token to member-1 before its first heartbeat. Keep the
    // distinct worker ID and network, and vary the case returned by the Host.
    let node = rig.stranger(2, role);
    rig.members
        .known
        .lock()
        .unwrap()
        .insert(node.token.clone(), ("MEMBER-1".into(), role.into()));
    node
}

async fn denied_drafts(node: &Node<'_>) {
    let store = &node.rig.store;
    assert_eq!(node.claim_for(2, DRAFT_CAPABILITY).await.0, 204);
    assert!(store.draft_progress(&node.worker_id).unwrap().blocked);
    assert_eq!(store.active_leases(&node.worker_id, now_ms()), Ok(0));
    assert!(store
        .outstanding_canary(&node.worker_id, "L1", DRAFT_CAPABILITY, ENVIRONMENT)
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn false_pass_invalidates_a_qualified_sibling_poll_but_preserves_formal_work() {
    let rig = fresh().await;
    let bad = rig.stranger(1, "draft_verifier");
    let sibling = second_token(&rig, "trusted_verifier");
    qualify(&sibling).await;
    advertise(&sibling, &mixed_capacity()).await;
    advertise(&bad, &capacity()).await;
    let (lease, negative) = next(&bad).await;
    assert!(negative);

    let request = mixed_request(&sibling);
    invalidate_poll(
        &sibling,
        &request,
        "held",
        DRAFT_CAPABILITY,
        answer(&bad, &lease, pass()),
    )
    .await;
    denied_drafts(&sibling).await;
    let p = rig.store.draft_progress(&sibling.worker_id).unwrap();
    assert_eq!((p.passed, p.positive, p.failed), (4, 4, 0));

    rig.enqueue("formal");
    let reply = sibling.json(PATH_CLAIM, &request).await;
    assert_eq!(reply.0, 200, "{:?}", code(&reply));
    let assignment = ClaimAssignment::decode(&reply.1).unwrap();
    regressions::submit_formal(&sibling, &assignment, "formal").await;
    assert_eq!(rig.state("held"), InternalJobState::Queued);
}

#[tokio::test]
async fn mixed_probe_poll_keeps_its_independent_formal_offer_after_a_sibling_block() {
    let rig = fresh().await;
    let bad = rig.stranger(1, "draft_verifier");
    let mixed = second_token(&rig, "trusted_verifier");
    advertise(&bad, &capacity()).await;
    let (lease, negative) = next(&bad).await;
    assert!(negative);
    // The checker can still judge an issued sample, but cannot make fresh
    // stock. The second token must wait for its first negative exercise.
    let attempted = Arc::new(Notify::new());
    rig.canaries.attach(
        ENVIRONMENT,
        Box::new(RecoveringChecker {
            attempted: attempted.clone(),
            ready: Arc::new(AtomicBool::new(false)),
        }),
    );
    for sample in rig
        .store
        .ready_draft_probes(
            "L1",
            ENVIRONMENT,
            pmev_contract::tier::HOME_SMALL_LEAF_ESTIMATE_MB,
            true,
            256,
        )
        .unwrap()
    {
        rig.store
            .withdraw_queued_probe(&sample.canary_id, now_ms())
            .unwrap();
    }
    advertise(&mixed, &mixed_capacity()).await;
    let before = registrations(&rig);
    let request = mixed_request(&mixed);
    let poll = mixed.json(PATH_CLAIM, &request);
    tokio::pin!(poll);
    tokio::select! {
        reply = &mut poll => panic!("poll exited before block {:?}", code(&reply)),
        () = async {
            attempted.notified().await;
            rig.eventually("mixed poll queued", |r| registrations(r) > before).await;
        } => {}
    }
    answer(&bad, &lease, pass()).await;
    assert!(rig.store.draft_progress(&mixed.worker_id).unwrap().blocked);
    rig.enqueue("trusted");
    let reply = poll.await;
    assert_eq!(reply.0, 200, "{:?}", code(&reply));
    regressions::submit_formal(
        &mixed,
        &ClaimAssignment::decode(&reply.1).unwrap(),
        "trusted",
    )
    .await;
}

#[tokio::test]
async fn new_sibling_cannot_take_probes_or_bypass_the_block_after_restart() {
    let rig = fresh().await;
    let dir = rig.dir.clone();
    let bad = rig.stranger(1, "draft_verifier");
    advertise(&bad, &capacity()).await;
    let (lease, negative) = next(&bad).await;
    assert!(negative);
    answer(&bad, &lease, pass()).await;

    let sibling = second_token(&rig, "draft_verifier");
    let other = rig.stranger(3, "draft_verifier");
    advertise(&sibling, &capacity()).await;
    advertise(&other, &capacity()).await;
    tokio::join!(denied_drafts(&sibling), complete_probe(&other));
    rig.shutdown().await;

    // Only the second token and the unrelated control reconnect.
    for (id, enabled, percent, hooks) in [
        ("paused", false, 100, with_checker()),
        ("outside", true, 0, with_checker()),
        ("no-checker", true, 100, EdgeHooks::default()),
    ] {
        let no_checker = hooks.checkers.is_empty();
        let rig = rig_in(dir.clone(), hooks, |config| {
            config.draft_probation = enabled;
            config.draft_probation_percent = percent;
        })
        .await;
        let sibling = second_token(&rig, "draft_verifier");
        let other = rig.stranger(3, "draft_verifier");
        for node in [&sibling, &other] {
            if no_checker {
                // Both workers would otherwise need a checker to qualify.
                advertise(node, &capacity()).await;
                rig.store
                    .update_trust(&node.worker_id, |t| t.state = TrustState::Active)
                    .unwrap();
            } else {
                assert_eq!(node.heartbeat(false).await.0, 200);
            }
        }
        draft(&rig, id);
        denied_drafts(&sibling).await;
        let job = rig.store.job("L1", id).unwrap().unwrap();
        assert_eq!((job.state, job.attempts), (InternalJobState::Queued, 0));
        finish_draft(&other, id).await;
        rig.shutdown().await;
    }
}
