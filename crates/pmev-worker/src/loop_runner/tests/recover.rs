use super::*;

#[test]
fn idle_recovery_refreshes_zero_capacity_before_resuming_claims() {
    let center = Center::new();
    center.with(|s| s.advertise_capacity = true);
    let engine = FakeEngine::new(|_, _| passed());
    let host = FakeHost::default();
    let stop = AtomicBool::new(false);
    let callbacks = AtomicUsize::new(0);
    let runner = Runner::new(
        center.client(),
        &engine,
        &host,
        profile(),
        Settings {
            claim_wait_secs: MAX_CLAIM_WAIT_SECS,
            ..quick()
        },
        &stop,
    )
    .with_on_online(|| {
        callbacks.fetch_add(1, Ordering::SeqCst);
    });
    let lost = Arc::new(AtomicBool::new(false));
    let zero = Arc::new(AtomicBool::new(false));
    let positive = Arc::new(AtomicBool::new(false));
    thread::scope(|scope| {
        let (_stop, _lost, _zero, _positive) =
            (Done(&stop), Done(&lost), Done(&zero), Done(&positive));
        scope.spawn(|| runner.heartbeat_loop());
        wait_until("startup capacity acknowledged", PATIENCE, || {
            runner.online.load(Ordering::SeqCst) && !lock(&runner.running).awaiting_capacity
        });

        // 假中心先记录请求、扣住回包，释放时才查丢包计数。只丢已上线后的一跳。
        let before = center.with(|s| {
            assert!(s.reports.len() >= 2);
            assert_eq!(s.reports[1].as_ref().unwrap().available_slots, 1);
            s.hold_heartbeat = Some(Arc::clone(&lost));
            s.reports.len()
        });
        center.wait("idle heartbeat", |s| s.reports.len() > before);
        center.with(|s| {
            let report = s.reports[before].as_ref().unwrap();
            assert_eq!(report.capacity_reason, "ok");
            assert_eq!((report.active_slots, report.available_slots), (0, 1));
            s.lost_replies.insert(PATH_HEARTBEAT, 1);
            s.heartbeat_secs = 30;
            s.hold_heartbeat = Some(Arc::clone(&zero));
        });
        lost.store(true, Ordering::SeqCst);

        center.wait("recovery heartbeat", |s| s.reports.len() > before + 1);
        assert!(!runner.online.load(Ordering::SeqCst));
        assert!(lock(&runner.admission).heartbeat_failed);
        center.with(|s| {
            let report = s.reports[before + 1].as_ref().unwrap();
            assert_eq!(report.capacity_reason, "heartbeat_failed");
            assert_eq!((report.active_slots, report.available_slots), (0, 0));
            s.hold_heartbeat = Some(Arc::clone(&positive));
            s.jobs.push_back(job(1));
        });
        zero.store(true, Ordering::SeqCst);

        let wait = Duration::from_secs(10);
        wait_until("refresh before the 30s heartbeat", wait, || {
            center.with(|s| s.reports.len() > before + 2 || !s.claims.is_empty())
        });
        assert!(runner.online.load(Ordering::SeqCst));
        assert!(runner.check_admission().is_ok());
        assert!(lock(&runner.running).awaiting_capacity);
        center.with(|s| {
            assert!(s.claims.is_empty(), "claim before capacity acknowledgment");
            let report = s.reports[before + 2].as_ref().unwrap();
            assert_eq!(report.capacity_reason, "ok");
            assert_eq!((report.active_slots, report.available_slots), (0, 1));
        });
        // 正槽回包仍未放行。领单线程现在才启动，避免把离线等待误当成门控。
        scope.spawn(|| runner.slot_loop());
        wait_until("waiting slot", PATIENCE, || {
            runner.claiming.try_lock().is_err()
        });
        thread::sleep(4 * TICK);
        center.with(|s| assert!(s.claims.is_empty(), "claim ahead of capacity reply"));
        let released = Instant::now();
        positive.store(true, Ordering::SeqCst);

        wait_until("submission after capacity acknowledgment", wait, || {
            center.with(|s| !s.submissions.is_empty())
        });
        center.with(|s| {
            assert_eq!(s.reports.len(), before + 3);
            assert!(s.claim_times[0] >= released);
            assert_eq!(s.capacity_at_claim[0], Some(("ok".into(), 1)));
            assert!((21..=25).contains(&s.claims[0].wait_secs));
        });
    });
    assert_eq!(callbacks.load(Ordering::SeqCst), 1);
    assert!(matches!(
        center.results().as_slice(),
        [EdgeResult::DraftPassed(_)]
    ));
}
