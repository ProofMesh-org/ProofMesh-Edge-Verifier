use super::*;
use futures_util::future::join_all;

pub(super) async fn submit_formal(node: &Node<'_>, assignment: &ClaimAssignment, id: &str) {
    let lease = lease_of(assignment);
    assert_eq!(node.rig.behind(&lease), (id.to_owned(), false));
    assert_eq!(node.start(&lease).await.0, 200);
    let proof = kproof(100);
    let report = uploaded(&proof, &proof, BlobEncoding::Identity);
    let reply = node.submit(&lease, report, &[(PART_KPROOF, &proof)]).await;
    assert_eq!(reply.0, 200, "{:?}", code(&reply));
    assert_eq!(node.rig.state(id), InternalJobState::VerifyingCentral);
}

#[tokio::test]
async fn busy_probe_checker_does_not_starve_an_authorized_mixed_worker() {
    let rig = fresh().await;
    rig.canaries.attach(ENVIRONMENT, Box::new(Checker("busy")));
    let node = rig.node(1).await;
    advertise(&node, &mixed_capacity()).await;
    rig.enqueue("formal");
    rig.enqueue_as(
        lean_payload("draft", DRAFT_CAPABILITY, GOOD),
        JobSchedule::default(),
    );
    let request = mixed_request(&node);
    let reply = node.json(PATH_CLAIM, &request).await;
    assert_eq!(reply.0, 200, "{:?}", code(&reply));
    let assignment = ClaimAssignment::decode(&reply.1).unwrap();
    submit_formal(&node, &assignment, "formal").await;
    assert_eq!(rig.state("draft"), InternalJobState::Queued);
    assert!(!rig.store.draft_progress(&node.worker_id).unwrap().ready);
}

#[tokio::test]
async fn replacing_the_checker_invalidates_an_already_waiting_draft_poll() {
    let rig = fresh().await;
    let node = rig.stranger(1, "draft_verifier");
    qualify(&node).await;

    invalidate_poll(
        &node,
        &claim_request(&node.worker_id, 6, DRAFT_CAPABILITY),
        "new-scope",
        DRAFT_CAPABILITY,
        async {
            rig.canaries.attach(ENVIRONMENT, Box::new(Checker("v2")));
        },
    )
    .await;
    complete_probe(&node).await;
    let p = rig.store.draft_progress(&node.worker_id).unwrap();
    assert_eq!((p.passed, p.positive, p.ready), (1, 0, false));
    assert_eq!(rig.state("new-scope"), InternalJobState::Queued);
}

#[tokio::test]
async fn eight_newcomers_finish_admission_while_formal_work_continues() {
    let rig = fresh().await;
    let established = rig.node(9).await;
    rig.store
        .update_trust(&established.worker_id, |t| t.state = TrustState::Active)
        .unwrap();
    let nodes: Vec<_> = (1..=8).map(|i| rig.stranger(i, "draft_verifier")).collect();
    join_all(nodes.iter().map(|node| async move {
        advertise(node, &capacity()).await;
    }))
    .await;

    let mut negatives = [0u32; 8];
    for round in 1..=8 {
        let formal = async {
            if matches!(round, 1 | 4 | 8) {
                let id = format!("formal-{round}");
                rig.enqueue(&id);
                submit_formal(&established, &established.claim().await, &id).await;
            }
        };
        let probes = join_all(nodes.iter().map(|node| async move {
            let (lease, negative) = next(node).await;
            let result = if negative {
                failed("type mismatch")
            } else {
                pass()
            };
            answer(node, &lease, result).await;
            negative
        }));
        let (answers, ()) = tokio::join!(probes, formal);
        for (i, (node, negative)) in nodes.iter().zip(answers).enumerate() {
            negatives[i] += u32::from(negative);
            let p = rig.store.draft_progress(&node.worker_id).unwrap();
            assert_eq!(
                (p.passed, p.positive),
                (negatives[i], round - negatives[i]),
                "worker {} round {round}",
                node.worker_id
            );
            assert_eq!(
                (p.failed, p.missed, p.blocked, p.ready),
                (0, 0, false, round == 8)
            );
        }
    }
    assert_eq!(negatives, [4; 8]);
    assert_eq!(rig.store.pending_certificates("member-9"), Ok(3));
    for i in 1..=8 {
        rig.enqueue_as(
            lean_payload(&format!("draft-{i}"), DRAFT_CAPABILITY, GOOD),
            JobSchedule::default(),
        );
    }
    join_all(nodes.iter().map(|node| async move {
        let reply = node.claim_for(8, DRAFT_CAPABILITY).await;
        assert_eq!(reply.0, 200, "{:?}", code(&reply));
        let lease = lease_of(&ClaimAssignment::decode(&reply.1).unwrap());
        let (id, hidden) = node.rig.behind(&lease);
        assert!(!hidden && id.starts_with("draft-"));
        assert_eq!(node.start(&lease).await.0, 200);
        assert_eq!(node.submit(&lease, pass(), &[]).await.0, 200);
        let view = node.rig.store.job_status("L1", &id).unwrap().unwrap().view;
        assert!(view.signed.is_none() && view.draft_result.is_some());
        let worker = node.rig.store.worker(&node.worker_id).unwrap().unwrap();
        assert_eq!(worker.trust_state, TrustState::Probation);
    }))
    .await;
}

#[tokio::test]
async fn formal_promotion_does_not_undo_a_draft_false_pass_block() {
    let rig = fresh().await;
    let node = rig.node(1).await;
    advertise(&node, &mixed_capacity()).await;
    let (lease, negative) = next(&node).await;
    assert!(negative);
    answer(&node, &lease, pass()).await;
    assert!(rig.store.draft_progress(&node.worker_id).unwrap().blocked);
    rig.store
        .update_trust(&node.worker_id, |t| {
            t.canary_passed = 4;
            t.canary_due = false;
            t.state = TrustState::Active;
        })
        .unwrap();
    rig.enqueue_as(
        lean_payload("blocked", DRAFT_CAPABILITY, GOOD),
        JobSchedule::default(),
    );
    assert_eq!(node.claim_for(1, DRAFT_CAPABILITY).await.0, 204);
    rig.enqueue("formal");
    submit_formal(&node, &node.claim().await, "formal").await;
    assert_eq!(rig.state("blocked"), InternalJobState::Queued);
    assert!(rig.store.draft_progress(&node.worker_id).unwrap().blocked);
}
