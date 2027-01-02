#[tokio::test(flavor = "multi_thread")]
async fn jobs_go_to_the_node_that_has_the_data() {
    let rig = rig().await;
    let (empty, warm) = (rig.node("empty", T1).await, rig.node("warm", T1).await);
    warm.holds(&[rig.pack.key()]).await;
    let waiting = empty.takes(20);
    let rounds = async {
        // Well after the other node began to wait.
        tokio::time::sleep(Duration::from_millis(500)).await;
        for id in ["r1", "r2", "r3"] {
            let enqueue = async {
                tokio::time::sleep(Duration::from_millis(500)).await;
                rig.leaf(id);
            };
            let (taken, ()) = tokio::join!(warm.takes(10), enqueue);
            assert_eq!(taken.as_deref(), Some(id));
        }
        // Nobody else is waiting now, so the empty node gets work as well.
        rig.leaf("r4");
    };
    let (left, ()) = tokio::join!(waiting, rounds);
    assert_eq!(left.as_deref(), Some("r4"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_without_the_data_is_found_out() {
    let rig = rig().await;
    rig.pack.load_into(&rig.scheduler).await;
    let (honest, liar) = (rig.node("honest", T1).await, rig.node("liar", T1).await);
    let key = [rig.pack.key()];
    let asked = honest
        .holds(&key)
        .await
        .custody_challenge
        .expect("a challenge");
    let answer = rig.pack.answer(&asked);
    honest
        .heartbeat(false, CacheReport::default(), Some(answer.clone()))
        .await;

    // The answer of somebody else is worth nothing: the nonce is a different one.
    let asked = liar
        .holds(&key)
        .await
        .custody_challenge
        .expect("a challenge");
    liar.heartbeat(false, CacheReport::default(), Some(answer))
        .await;
    let forged = CustodyResponse {
        nonce: asked.nonce.clone(),
        digest: Some("00".repeat(32)),
    };
    liar.heartbeat(false, CacheReport::default(), Some(forged))
        .await;
    // Too late: a challenge is good for one answer.
    let answer = rig.pack.answer(&asked);
    liar.heartbeat(false, CacheReport::default(), Some(answer))
        .await;
    let record = |node: &Node<'_>| rig.store.worker(&node.worker_id).unwrap().unwrap();
    let custody = |node| (record(node).custody_passed, record(node).custody_failed);
    assert_eq!(custody(&honest), (1, 0));
    assert_eq!(custody(&liar), (0, 1));

    // Claiming it again does not help before the next challenge is passed.
    liar.holds(&key).await;
    let waiting = liar.takes(20);
    let rounds = async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let enqueue = async {
            tokio::time::sleep(Duration::from_millis(500)).await;
            rig.leaf("r1");
        };
        let (taken, ()) = tokio::join!(honest.takes(10), enqueue);
        assert_eq!(taken.as_deref(), Some("r1"));
        rig.leaf("r2");
    };
    let (left, ()) = tokio::join!(waiting, rounds);
    assert_eq!(left.as_deref(), Some("r2"));
}

#[tokio::test(flavor = "multi_thread")]
async fn nobody_verifies_a_job_of_their_own() {
    let rig = rig().await;
    let own = rig.node("own", T1).await;
    rig.enqueue("r1", &own.member_id.to_uppercase(), JobSchedule::default());
    assert_eq!(own.takes(2).await, None);
    let other = rig.node("other", T1).await;
    assert_eq!(other.takes(10).await.as_deref(), Some("r1"));
}

#[tokio::test(flavor = "multi_thread")]
async fn jobs_nobody_can_run_starve_no_others() {
    let rig = rig().await;
    // Older, more urgent, and more than one plan reads. Derive every timestamp
    // from one sample so a wall-clock adjustment cannot reorder the test jobs.
    const BIG_JOBS: u64 = 1_500;
    let first = now_ms().saturating_sub(BIG_JOBS);
    for i in 0..BIG_JOBS {
        let schedule = JobSchedule {
            min_memory_tier: T4,
            priority: 100,
            ..JobSchedule::default()
        };
        rig.enqueue_at(&format!("big-{i}"), "member-submitter", schedule, first + i);
    }
    rig.enqueue_at(
        "small",
        "member-submitter",
        JobSchedule::default(),
        first + BIG_JOBS,
    );
    rig.wake.notify_waiters();
    let node = rig.node("node", T1).await;
    assert_eq!(node.takes(15).await.as_deref(), Some("small"));
    let large = rig.node("large", T4).await;
    assert_eq!(large.takes(10).await.as_deref(), Some("big-0"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_with_another_toolchain_gets_nothing() {
    let rig = rig().await;
    rig.leaf("r1");
    let old = Node {
        toolchain: "leanprover/lean4:v4.35.0",
        ..rig.node("old", T1).await
    };
    assert_eq!(old.takes(2).await, None);
    let current = rig.node("current", T1).await;
    assert_eq!(current.takes(10).await.as_deref(), Some("r1"));
}

#[tokio::test(flavor = "multi_thread")]
async fn grayscale_6_mib_single_file_skips_low_memory_workers_and_dispatches_to_16_gib_worker() {
    let rig = rig().await;
    let head = "theorem Demo.ok : True := trivial\n";
    let source_6m = format!("{head}{}", " ".repeat(6 * 1024 * 1024 - head.len()));
    let source_2m = format!("{head}{}", " ".repeat(2 * 1024 * 1024 - head.len()));

    for (id, capability, source) in [
        ("gray-6m-formal", "lean4:l1", source_6m.as_str()),
        ("gray-6m-draft", "lean4:l1-draft", source_6m.as_str()),
        ("ordinary-2m", "lean4:l1", source_2m.as_str()),
    ] {
        let mut payload = payload_for(id, capability, "env-v1", source);
        payload["submitter_member_id"] = "member-submitter".into();
        let job = NewJob {
            lane_id: "L1".into(),
            payload: serde_json::from_value(payload).unwrap(),
            request_envelope: None,
            schedule: JobSchedule::default(),
        };
        rig.store.enqueue(job, now_ms()).unwrap();
    }
    rig.wake.notify_waiters();

    // 1) Low-memory T1 worker (8 GiB sandbox budget < 16 GiB) skips both 6 MiB jobs
    //    and immediately claims the <= 2 MiB ordinary job.
    let small_t1 = rig.node("small-t1", T1).await;
    assert_eq!(small_t1.takes(5).await.as_deref(), Some("ordinary-2m"));
    // With only the 6 MiB jobs left, the T1 worker claims nothing.
    assert_eq!(small_t1.takes(1).await, None);

    // 2) Even a T2 worker whose live available budget is only 12 GiB (12_288 MiB < 16_384 MiB)
    //    is refused the 6 MiB job.
    let constrained_t2 = rig.node("tight-t2", T2).await;
    assert!(constrained_t2.offer(MemoryClass::Whole, 12_288).await.is_none());

    // 3) High-memory T2/T3 workers offering >= 16 GiB (16_384 MiB) claim both 6 MiB jobs
    //    (formal and draft) and receive valid compressed 6 MiB assignments.
    let high_t2 = rig.node("high-t2", T2).await;
    // The same T2 node without the transport opt-in cannot take the large job.
    assert!(high_t2.takes(1).await.is_none());
    let (lease_formal, assignment_formal) = high_t2
        .offer(MemoryClass::Whole, 16_384)
        .await
        .expect("16 GiB slot claims 6 MiB formal job");
    assert_eq!(lease_formal.request_id, "gray-6m-formal");
    let decoded = zstd::bulk::decompress(
        &STANDARD
            .decode(&assignment_formal.target_payload.assembled_lean_source_zst_b64)
            .unwrap(),
        pmev_contract::edge_v2::MAX_EDGE_SOURCE_BYTES,
    )
    .unwrap();
    assert!(decoded.len() > 6 * 1024 * 1024);

    let mut draft_req = common::claim_request(&high_t2.worker_id, "lean4:l1-draft", 5);
    draft_req.capabilities.insert(LARGE_SOURCE_CAPABILITY.into());
    draft_req.memory_tier = T2;
    draft_req.free_ram_mb = high_t2.ram_mb();
    draft_req.toolchains = [TOOLCHAIN.to_owned()].into();
    let (status, body) = high_t2.json(PATH_CLAIM, &draft_req).await;
    assert_eq!(status, 200);
    let draft_assignment = ClaimAssignment::decode(&body).unwrap();
    let draft_held = rig
        .store
        .find_lease(&draft_assignment.lease.lease_id)
        .unwrap()
        .unwrap();
    assert_eq!(draft_held.lease.request_id, "gray-6m-draft");
    assert_eq!(draft_held.memory_cap_mb, 16_384);
}
