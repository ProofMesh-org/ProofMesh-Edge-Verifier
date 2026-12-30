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
