use super::*;

#[test]
fn first_claim_waits_for_capacity_ack_without_delaying_online() {
    let center = Center::new();
    let first = Arc::new(AtomicBool::new(false));
    let second = Arc::new(AtomicBool::new(false));
    center.with(|s| {
        s.advertise_capacity = true;
        s.heartbeat_secs = 15;
        s.hold_heartbeat = Some(Arc::clone(&first));
        s.jobs.push_back(job(1));
    });
    let engine = FakeEngine::new(|_, _| passed());
    let host = FakeHost::default();
    let stop = AtomicBool::new(false);
    let callbacks = AtomicUsize::new(0);
    let runner = Runner::new(
        center.client(),
        &engine,
        &host,
        profile(),
        Settings::default(),
        &stop,
    )
    .with_on_online(|| {
        callbacks.fetch_add(1, Ordering::SeqCst);
    });
    thread::scope(|scope| {
        let deadline = Instant::now() + Duration::from_secs(4);
        let remaining = || deadline.saturating_duration_since(Instant::now());
        scope.spawn(|| runner.run());
        let (_stop, _first, _second) = (Done(&stop), Done(&first), Done(&second));

        // 先让领单线程看到未上线，覆盖默认 hold_poll 的 5 秒等待。
        wait_until("first heartbeat and waiting slot", remaining(), || {
            center.with(|s| !s.heartbeats.is_empty()) && runner.claiming.try_lock().is_err()
        });
        assert!(!runner.online.load(Ordering::SeqCst));
        assert_eq!(callbacks.load(Ordering::SeqCst), 0);
        center.with(|s| {
            assert_eq!(s.reports, [None]);
            assert!(s.claims.is_empty());
            s.hold_heartbeat = Some(Arc::clone(&second));
        });
        first.store(true, Ordering::SeqCst);

        wait_until("capacity before the 15s heartbeat", remaining(), || {
            center.with(|s| s.reports.len() >= 2 || !s.claims.is_empty())
        });
        assert!(runner.online.load(Ordering::SeqCst));
        assert!(lock(&runner.running).awaiting_capacity);
        assert_eq!(callbacks.load(Ordering::SeqCst), 1);
        center.with(|s| {
            assert!(s.claims.is_empty(), "claim before capacity acknowledgment");
            let report = s.reports[1].as_ref().unwrap();
            assert_eq!(report.capacity_reason, "ok");
            assert_eq!((report.active_slots, report.available_slots), (0, 1));
        });
        let released = Instant::now();
        second.store(true, Ordering::SeqCst);

        wait_until("first submission", remaining(), || {
            center.with(|s| !s.submissions.is_empty())
        });
        center.with(|s| assert!(s.claim_times[0] >= released));
    });
    center.with(|s| {
        assert_eq!(s.capacity_at_claim[0], Some(("ok".into(), 1)));
        assert_eq!(s.reports.len(), 2);
    });
    assert_eq!(callbacks.load(Ordering::SeqCst), 1);
    assert!(matches!(
        center.results().as_slice(),
        [EdgeResult::DraftPassed(_)]
    ));
}

#[test]
fn legacy_or_revoked_extension_does_not_block_startup() {
    for advertised in [false, true] {
        let center = Center::new();
        center.with(|s| {
            s.advertise_capacity = advertised;
            s.heartbeat_secs = 15;
            s.jobs.push_back(job(1));
        });
        let engine = FakeEngine::new(|_, _| passed());
        let host = FakeHost::default();
        let stop = AtomicBool::new(false);
        let runner = Runner::new(
            center.client(),
            &engine,
            &host,
            profile(),
            Settings::default(),
            &stop,
        )
        .with_on_online(|| center.with(|s| s.advertise_capacity = false));
        thread::scope(|scope| {
            let _stop = Done(&stop);
            scope.spawn(|| runner.run());
            wait_until(
                "claim without further capacity negotiation",
                Duration::from_secs(4),
                || center.with(|s| !s.submissions.is_empty()),
            );
        });
        center.with(|s| {
            assert_eq!(s.reports.len(), if advertised { 2 } else { 1 });
            assert!(s.reports[0].is_none());
            assert_eq!(s.capacity_at_claim[0].is_some(), advertised);
        });
    }
}

#[test]
fn first_success_after_a_refusal_refreshes_the_zero_report_once() {
    let center = Center::new();
    center.with(|s| {
        s.advertise_capacity = true;
        s.heartbeat_secs = 15;
        s.refuse.insert(PATH_HEARTBEAT, EdgeErrorCode::ServerBusy);
        s.jobs.push_back(job(1));
    });
    let engine = FakeEngine::new(|_, _| passed());
    let host = FakeHost::default();
    let stop = AtomicBool::new(false);
    let runner = Runner::new(
        center.client(),
        &engine,
        &host,
        profile(),
        Settings::default(),
        &stop,
    );
    thread::scope(|scope| {
        let _stop = Done(&stop);
        let started = Instant::now();
        scope.spawn(|| runner.run());
        wait_until("refused heartbeat", Duration::from_secs(4), || {
            lock(&runner.admission).heartbeat_failed
        });
        center.with(|s| {
            s.refuse.remove(PATH_HEARTBEAT);
        });
        wait_until("claim after recovery", Duration::from_secs(4), || {
            center.with(|s| !s.submissions.is_empty())
        });
        center.with(|s| {
            assert!(s.claim_times[0].duration_since(started) >= Duration::from_millis(500));
            assert_eq!(s.heartbeats.len(), 2);
            assert_eq!(s.heartbeats[0].sandbox_slots_free, 0);
            assert_eq!(s.capacity_at_claim[0], Some(("ok".into(), 1)));
        });
    });
}
