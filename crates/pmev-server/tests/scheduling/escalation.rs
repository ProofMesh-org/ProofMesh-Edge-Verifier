#[tokio::test(flavor = "multi_thread")]
async fn a_job_out_of_memory_moves_up_and_stays_there_after_a_restart() {
    let rig = rig().await;
    rig.leaf("r1");
    let small = rig.node("small", T1).await;
    let disposition = small.runs_out_of_memory().await;
    assert_eq!(disposition, SubmitDisposition::Escalated);
    drop(small);

    let rig = rig.restart().await;
    let (small, large) = (rig.node("small", T1).await, rig.node("large", T2).await);
    assert_eq!(small.takes(2).await, None);
    assert_eq!(large.takes(10).await.as_deref(), Some("r1"));
    let job = rig.store.job("L1", "r1").unwrap().unwrap();
    // Claimed but not started: the attempt that ran out of memory was given back.
    assert_eq!((job.attempts, job.oom_escalations), (0, 1));
}

#[tokio::test(flavor = "multi_thread")]
async fn one_member_cannot_end_a_job_and_stays_excluded_after_a_restart() {
    let rig = rig().await;
    let schedule = JobSchedule {
        min_memory_tier: T4,
        ..JobSchedule::default()
    };
    rig.enqueue("r1", "member-submitter", schedule);
    let first = rig.node("first", T4).await;
    first.runs_out_of_memory().await;
    let member = first.member_id.clone();
    drop(first);

    let rig = rig.restart().await;
    let first = rig.node("first", T4).await;
    assert_eq!(first.takes(2).await, None);
    let escalation = rig.store.escalation("L1", "r1").unwrap().unwrap();
    assert_eq!(escalation.excluded_members, [member]);
    let state = || rig.store.job("L1", "r1").unwrap().unwrap().state;
    assert_eq!(state(), InternalJobState::Queued);
    let second = rig.node("second", T4).await;
    second.runs_out_of_memory().await;
    assert_ne!(state(), InternalJobState::Queued);
    assert_eq!(rig.store.job("L1", "r1").unwrap().unwrap().attempts, 1);
}
