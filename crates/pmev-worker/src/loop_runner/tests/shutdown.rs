// ---------------------------------------------------------------- 退出与让出

#[test]
fn shutdown_reports_a_started_job_as_a_fault() {
    let center = Center::new();
    center.with(|inner| inner.jobs.push_back(job(1)));
    let engine = FakeEngine::new(until_cancelled);
    drive(&center, &engine, &FakeHost::default(), quick(), |_| {
        center.wait("start", |inner| !inner.starts.is_empty());
    });
    // `drive` 返回时运行器已收尾，结果应当已经送达。
    let results = center.results();
    assert_eq!(results.len(), 1);
    assert_eq!(fault_detail(&results[0]), Stop::Shutdown.as_str());
    assert_eq!(engine.live.load(Ordering::SeqCst), 0);
}

#[test]
fn shutdown_is_prompt_offline_and_returns_late_claims() {
    for slots in [1, 2, 8] {
        let center = Center::new();
        center.with(|inner| inner.poll_ms = 4_000);
        let engine = FakeEngine::new(|_, _| passed());
        let mut asked = Instant::now();
        let settings = Settings { slots, ..quick() };
        drive(&center, &engine, &FakeHost::default(), settings, |_| {
            center.wait("claim", |inner| !inner.claims.is_empty());
            asked = Instant::now();
        });
        // 长轮询还挂着，不应拖住退出。等待领单权的槽位也不能再发请求。
        assert!(
            asked.elapsed() < Duration::from_secs(2),
            "{:?}",
            asked.elapsed()
        );
        center.with(|inner| inner.jobs.push_back(job(1)));
        center.wait("decline", |inner| !inner.declines.is_empty());
        center.with(|inner| {
            assert_eq!(inner.claims.len(), 1);
            assert_eq!(inner.declines, [DeclineReason::ShuttingDown]);
        });
        assert_eq!(engine.executed(), 0);
    }
}

#[test]
fn shutdown_during_claim_returns_the_assignment_before_start() {
    let center = Center::new();
    center.with(|inner| inner.poll_ms = 4_000);
    let engine = FakeEngine::new(|_, _| passed());
    let settings = Settings {
        slots: 8,
        ..quick()
    };
    drive(
        &center,
        &engine,
        &FakeHost::default(),
        settings,
        |shutdown| {
            center.wait("claim", |inner| !inner.claims.is_empty());
            center.with(|inner| {
                shutdown.store(true, Ordering::SeqCst);
                inner.jobs.push_back(job(1));
            });
        },
    );
    center.wait("claim outcome", |inner| {
        !inner.declines.is_empty() || !inner.starts.is_empty()
    });
    center.with(|inner| {
        assert_eq!(inner.claims.len(), 1);
        assert_eq!(inner.declines, [DeclineReason::ShuttingDown]);
        assert!(inner.starts.is_empty());
    });
    assert_eq!(engine.executed(), 0);
}

#[test]
fn an_active_owner_blocks_new_work_but_not_running_work() {
    let center = Center::new();
    let host = FakeHost::default();
    *lock(&host.hold) = Some(Hold::OwnerActive);
    center.with(|inner| {
        inner.jobs.push_back(job(1));
        // 主人在服务端计次之后、答复到达之前回来，也算已开工。
        inner.start_delay = Duration::from_millis(150);
    });
    let release = Arc::new(AtomicBool::new(false));
    let wait = Arc::clone(&release);
    let engine = FakeEngine::new(move |_, control| {
        while !wait.load(Ordering::SeqCst) && !control.cancelled() {
            thread::sleep(Duration::from_millis(5));
        }
        if control.cancelled() {
            return infra_fault(FailureClass::Environment, "stopped");
        }
        passed()
    });
    drive(&center, &engine, &host, quick(), |_| {
        center.wait("heartbeats", |inner| inner.heartbeats.len() >= 2);
        center.with(|inner| assert!(inner.claims.is_empty()));
        *lock(&host.hold) = None;
        center.wait("start", |inner| !inner.starts.is_empty());
        *lock(&host.hold) = Some(Hold::OwnerActive);
        thread::sleep(Duration::from_millis(200));
        release.store(true, Ordering::SeqCst);
        center.wait("submission", |inner| !inner.submissions.is_empty());
    });
    assert_eq!(center.results(), [*passed().result]);
}

#[test]
fn the_owner_returning_during_download_gives_the_job_back() {
    let center = Center::new();
    center.with(|inner| inner.jobs.push_back(job(1)));
    let host = FakeHost::default();
    let mut engine = FakeEngine::new(|_, _| passed());
    let downloading = Arc::new(AtomicBool::new(false));
    let began = Arc::clone(&downloading);
    engine.prepare = Box::new(move |control| {
        began.store(true, Ordering::SeqCst);
        let until = Instant::now() + PATIENCE;
        while !control.cancelled() && Instant::now() < until {
            thread::sleep(Duration::from_millis(5));
        }
        Err(DeclineReason::DependencyUnavailable)
    });
    drive(&center, &engine, &host, quick(), |_| {
        wait_until("download", PATIENCE, || downloading.load(Ordering::SeqCst));
        *lock(&host.hold) = Some(Hold::OwnerActive);
        center.wait("decline", |inner| !inner.declines.is_empty());
    });
    center.with(|inner| {
        assert_eq!(inner.declines, [DeclineReason::HostBusy]);
        assert!(inner.starts.is_empty());
    });
}

#[test]
fn a_low_battery_stops_running_work() {
    let center = Center::new();
    center.with(|inner| inner.jobs.push_back(job(1)));
    let host = FakeHost::default();
    let engine = FakeEngine::new(until_cancelled);
    drive(&center, &engine, &host, quick(), |_| {
        center.wait("start", |inner| !inner.starts.is_empty());
        *lock(&host.hold) = Some(Hold::LowBattery);
        center.wait("submission", |inner| !inner.submissions.is_empty());
    });
    assert_eq!(
        fault_detail(&center.results()[0]),
        Stop::LowBattery.as_str()
    );
}

#[test]
fn no_claims_without_capabilities_or_while_draining() {
    for case in 0..2 {
        let center = Center::new();
        center.with(|inner| {
            inner.jobs.push_back(job(1));
            inner.drain = case == 1;
        });
        let mut engine = FakeEngine::new(|_, _| passed());
        if case == 0 {
            engine.capabilities.clear();
        }
        drive(&center, &engine, &FakeHost::default(), quick(), |_| {
            center.wait("heartbeats", |inner| inner.heartbeats.len() >= 2);
        });
        center.with(|inner| {
            assert!(inner.claims.is_empty(), "case {case}");
            if case == 0 {
                assert_eq!(inner.heartbeats[0].sandbox_slots_free, 0);
            }
        });
    }
}

#[test]
fn a_quarantined_node_backs_off_and_stays_online() {
    let center = Center::new();
    center.with(|inner| {
        inner
            .refuse
            .insert(PATH_CLAIM, EdgeErrorCode::WorkerQuarantined);
    });
    let engine = FakeEngine::new(|_, _| passed());
    drive(&center, &engine, &FakeHost::default(), quick(), |_| {
        center.wait("heartbeats", |inner| inner.heartbeats.len() >= 3);
    });
    assert_eq!(engine.executed(), 0);
}

#[test]
fn a_refused_token_keeps_the_worker_waiting_not_exiting() {
    let center = Center::new();
    center.with(|inner| {
        inner
            .refuse
            .insert(PATH_HEARTBEAT, EdgeErrorCode::Unauthorized);
        inner.jobs.push_back(job(1));
    });
    let engine = FakeEngine::new(|_, _| passed());
    drive(&center, &engine, &FakeHost::default(), quick(), |_| {
        thread::sleep(Duration::from_millis(400));
        center.with(|inner| {
            assert!(inner.claims.is_empty());
            inner.refuse.clear();
        });
        center.wait("submission", |inner| !inner.submissions.is_empty());
    });
}
