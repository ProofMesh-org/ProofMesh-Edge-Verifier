// ---------------------------------------------------------------- 断网

#[test]
fn reconnects_after_an_outage() {
    let center = Center::new();
    center.with(|inner| {
        inner.offline = true;
        inner.jobs.push_back(job(1));
    });
    let engine = FakeEngine::new(|_, _| passed());
    drive(&center, &engine, &FakeHost::default(), quick(), |_| {
        center.wait("retries", |inner| inner.refused_connections >= 4);
        center.with(|inner| {
            assert!(inner.claims.is_empty());
            inner.offline = false;
        });
        center.wait("submission", |inner| !inner.submissions.is_empty());
    });
}

#[test]
fn lost_replies_are_retried_with_identical_bytes() {
    let center = Center::new();
    center.with(|inner| {
        inner.jobs.push_back(job(1));
        inner.lost_replies = HashMap::from([(PATH_START, 2), (PATH_SUBMIT_RESULT, 2)]);
    });
    let engine = FakeEngine::new(|_, _| passed());
    drive(&center, &engine, &FakeHost::default(), quick(), |_| {
        center.wait("three submissions", |inner| inner.submissions.len() == 3);
    });
    assert_eq!(engine.executed(), 1);
    center.with(|inner| {
        assert_eq!(inner.starts.len(), 3);
        assert!(inner
            .submissions
            .windows(2)
            .all(|pair| pair[0].0 == pair[1].0));
    });
}

#[test]
fn a_job_stops_when_its_lease_runs_out_offline() {
    let center = Center::new();
    center.with(|inner| {
        inner.lease_ms = 3_000;
        inner.jobs.push_back(job(1));
    });
    let reason = Arc::new(Mutex::new(None));
    let seen = Arc::clone(&reason);
    let engine = FakeEngine::new(move |job, control| {
        let submission = until_cancelled(job, control);
        *lock(&seen) = control.stop_reason();
        submission
    });
    drive(&center, &engine, &FakeHost::default(), quick(), |_| {
        center.wait("start", |inner| !inner.starts.is_empty());
        center.with(|inner| inner.offline = true);
        let began = Instant::now();
        wait_until("the engine to stop", PATIENCE, || lock(&reason).is_some());
        // 必须早于服务端的到期时刻停下。
        assert!(began.elapsed() < Duration::from_secs(3));
        center.with(|inner| inner.offline = false);
        thread::sleep(Duration::from_millis(300));
    });
    assert_eq!(*lock(&reason), Some(Stop::LeaseLost));
    assert!(center.results().is_empty());
}

// ---------------------------------------------------------------- 取消与失效

#[test]
fn cancel_and_stale_lease_stop_the_job_and_discard_its_result() {
    for stale in [false, true] {
        let center = Center::new();
        center.with(|inner| inner.jobs.push_back(job(1)));
        let reason = Arc::new(Mutex::new(None));
        let seen = Arc::clone(&reason);
        let engine = FakeEngine::new(move |job, control| {
            let submission = until_cancelled(job, control);
            *lock(&seen) = control.stop_reason();
            submission
        });
        drive(&center, &engine, &FakeHost::default(), quick(), |_| {
            center.wait("start", |inner| !inner.starts.is_empty());
            center.with(|inner| {
                if stale {
                    inner.refuse.insert(PATH_RENEW, EdgeErrorCode::StaleLease);
                } else {
                    inner.cancel = true;
                }
            });
            wait_until("the engine to stop", PATIENCE, || lock(&reason).is_some());
            thread::sleep(Duration::from_millis(100));
        });
        let expected = if stale {
            Stop::LeaseLost
        } else {
            Stop::Cancelled
        };
        assert_eq!(*lock(&reason), Some(expected));
        assert!(center.results().is_empty());
        assert_eq!(engine.live.load(Ordering::SeqCst), 0);
    }
}

#[test]
fn stale_dag_execution_discards_its_certificate_before_redispatch() {
    let center = Center::new();
    let mut module = job(1);
    module.execution_spec.capability = "lean4:dag-module".into();
    module.execution_spec.delivery_mode = DeliveryMode::KproofUploadUnder16Mb;
    module.execution_spec.max_heartbeats = 400_000;
    module.target_payload.target_module = Some("Big.Root".into());
    module.target_payload.target_constants = vec!["Big.t".into()];
    let old = module.lease.lease_id.clone();
    center.with(|inner| inner.jobs.push_back(module.clone()));
    module.lease.lease_id = "lease-0000000000000002".into();
    let fresh = module.lease.lease_id.clone();
    let aborted = Arc::new(AtomicBool::new(false));
    let seen = Arc::clone(&aborted);
    let mut engine = FakeEngine::new(move |job, control| {
        if job.lease.lease_id == old {
            let _ = until_cancelled(job, control);
            seen.store(
                control.stop_reason() == Some(Stop::LeaseLost),
                Ordering::SeqCst,
            );
        }
        // The exporter may finish just as the lease expires.
        certificate_submission(64)
    });
    engine.capabilities.insert("lean4:dag-module".into());
    drive(&center, &engine, &FakeHost::default(), quick(), |_| {
        center.wait("first DAG start", |inner| !inner.starts.is_empty());
        center.with(|inner| {
            inner.refuse.insert(PATH_RENEW, EdgeErrorCode::StaleLease);
        });
        wait_until("stale lease", PATIENCE, || aborted.load(Ordering::SeqCst));
        center.with(|inner| {
            inner.refuse.remove(PATH_RENEW);
            inner.jobs.push_back(module);
        });
        center.wait("new lease upload", |inner| !inner.submissions.is_empty());
    });
    assert_eq!(engine.executed(), 2);
    center.with(|inner| {
        assert_eq!(inner.submissions.len(), 1);
        assert_eq!(inner.submissions[0].1.lease.lease_id, fresh);
        assert!(matches!(
            inner.submissions[0].1.result,
            EdgeResult::KproofUploaded(_)
        ));
    });
}

#[test]
fn a_stale_lease_at_start_runs_nothing() {
    let center = Center::new();
    center.with(|inner| {
        inner.jobs.push_back(job(1));
        inner.refuse.insert(PATH_START, EdgeErrorCode::StaleLease);
    });
    let engine = FakeEngine::new(|_, _| passed());
    drive(&center, &engine, &FakeHost::default(), quick(), |_| {
        // 领完任务后又回来领，说明上一个已经放弃。
        center.wait("another claim", |inner| {
            inner.jobs.is_empty() && inner.claims.len() >= 3
        });
    });
    assert_eq!(engine.executed(), 0);
    assert_eq!(engine.live.load(Ordering::SeqCst), 0);
    center.with(|inner| assert!(inner.submissions.is_empty() && inner.declines.is_empty()));
}

#[test]
fn upload_stop_order_keeps_the_first_reason_and_the_terminal_decision() {
    for local in [Stop::Shutdown, Stop::LowBattery, Stop::HostBusy] {
        for end in [Stop::Cancelled, Stop::LeaseLost] {
            for [first, second] in [[local, end], [end, local]] {
                let deadline = Instant::now() + PATIENCE;
                let control = JobControl::new(deadline);
                let invalidated = Arc::clone(&control.lease_invalidated);
                let check = |terminal: Option<Stop>| {
                    assert_eq!(lock(&control.stop).terminal, terminal);
                    assert_eq!(invalidated.load(Ordering::SeqCst), terminal.is_some());
                    assert_eq!(control.lease_over(), terminal.is_some());
                };
                check(None);
                control.stop(first);
                assert!(control.cancelled());
                assert_eq!(control.stop_reason(), Some(first));
                check((first == end).then_some(end));
                for reason in [second, local, Stop::Cancelled, Stop::LeaseLost] {
                    control.stop(reason);
                    check(Some(end));
                    assert_eq!(control.stop_reason(), Some(first));
                }
                assert!(Instant::now() < deadline);
            }
        }
    }
}

#[test]
fn upload_local_stops_do_not_end_a_live_lease() {
    let live = JobControl::new(Instant::now() + PATIENCE);
    live.stop(Stop::LowBattery);
    live.stop(Stop::Shutdown);
    assert!(live.cancelled());
    assert_eq!(live.stop_reason(), Some(Stop::LowBattery));
    assert!(!live.lease_over());

    let expired = JobControl::new(Instant::now());
    expired.stop(Stop::Shutdown);
    assert!(expired.lease_over());
}

// 直接进入提交阶段，避免 drive 的提前丢弃掩盖真正的上传判定。
#[test]
fn upload_reports_a_local_stop_unless_the_lease_also_ended() {
    let engine = FakeEngine::new(until_cancelled);
    let host = FakeHost::default();
    for local in [Stop::Shutdown, Stop::LowBattery] {
        for end in [None, Some(Stop::Cancelled), Some(Stop::LeaseLost)] {
            let center = Center::new();
            let shutdown = AtomicBool::new(false);
            let runner =
                Runner::new(center.client(), &engine, &host, profile(), quick(), &shutdown);
            let lease = job(1).lease.lease_ref();
            let deadline = runner.client.start(&lease).unwrap();
            let control = JobControl::new(deadline);
            shutdown.store(local == Stop::Shutdown, Ordering::SeqCst);
            control.stop(local);
            if let Some(reason) = end {
                control.stop(reason);
            }
            let report = infra_fault(FailureClass::Environment, local.as_str());
            let expected = end.is_none().then(|| (*report.result).clone());
            runner.submit(&lease, &control, Instant::now(), report, false);
            assert!(Instant::now() < deadline);
            assert_eq!(center.results(), expected.as_slice(), "{local:?} {end:?}");
        }
    }
}

// 开工前收到两个信号时，已终止的租约无需再拒单。
#[test]
fn upload_pre_start_lease_end_suppresses_only_the_obsolete_decline() {
    for (local, decline) in [
        (Stop::Shutdown, DeclineReason::ShuttingDown),
        (Stop::LowBattery, DeclineReason::HostBusy),
    ] {
        for end in [None, Some(Stop::Cancelled), Some(Stop::LeaseLost)] {
            let center = Center::new();
            center.with(|s| s.jobs.push_back(job(1)));
            let mut engine = FakeEngine::new(|_, _| passed());
            let entered = Arc::new(AtomicBool::new(false));
            let seen = Arc::clone(&entered);
            engine.prepare = Box::new(move |control| {
                control.stop(local);
                if let Some(reason) = end {
                    control.stop(reason);
                }
                seen.store(true, Ordering::SeqCst);
                Err(DeclineReason::DependencyUnavailable)
            });
            drive(&center, &engine, &FakeHost::default(), quick(), |_| {
                center.wait("claim after giving back", |s| {
                    entered.load(Ordering::SeqCst) && s.claims.len() >= 2
                });
            });
            center.with(|s| {
                let expected = end.is_none().then_some(decline);
                assert_eq!(s.declines, expected.as_slice(), "{local:?} {end:?}");
                assert!(s.starts.is_empty() && s.submissions.is_empty());
            });
            assert_eq!(engine.executed(), 0);
        }
    }
}
