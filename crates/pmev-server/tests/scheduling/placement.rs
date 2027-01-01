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
