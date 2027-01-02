// ---------------------------------------------------------------- 升档与拒单

#[test]
fn running_out_of_memory_is_reported_for_escalation() {
    let oom = || OomReport {
        trigger: OomTrigger::MemoryMax,
        peak_rss_mb: 1024,
        peak_zram_mb: 0,
        samples: vec![MemorySample {
            at_ms: 1,
            rss_mb: 1024,
        }],
    };
    let center = Center::new();
    center.with(|inner| inner.jobs.push_back(job(1)));
    let engine = FakeEngine::new(move |job, _| {
        if job.execution_spec.memory_cap_mb < 2048 {
            EdgeResult::OomExceededTier(oom()).into()
        } else {
            passed()
        }
    });
    drive(&center, &engine, &FakeHost::default(), quick(), |_| {
        center.wait("oom report", |inner| inner.submissions.len() == 1);
        // 升档后再派来的任务句柄和租约都是新的；先派一个本机给不出内存的档位。
        center.with(|inner| {
            for (n, memory_cap_mb) in [(2, 16_000), (3, 2_048)] {
                let mut next = job(n);
                next.execution_spec.memory_cap_mb = memory_cap_mb;
                inner.jobs.push_back(next);
            }
        });
        center.wait("second result", |inner| inner.submissions.len() == 2);
    });
    assert_eq!(
        center.results(),
        [EdgeResult::OomExceededTier(oom()), *passed().result]
    );
    center.with(|inner| {
        assert_eq!(inner.declines, [DeclineReason::InsufficientMemory]);
        assert_eq!(inner.starts.len(), 2);
    });
}

#[test]
fn missing_dependencies_are_declined_before_start() {
    let center = Center::new();
    center.with(|inner| inner.jobs.push_back(job(1)));
    let mut engine = FakeEngine::new(|_, _| passed());
    engine.prepare = Box::new(|_| Err(DeclineReason::DependencyUnavailable));
    drive(&center, &engine, &FakeHost::default(), quick(), |_| {
        center.wait("decline", |inner| !inner.declines.is_empty());
    });
    center.with(|inner| {
        assert_eq!(inner.declines, [DeclineReason::DependencyUnavailable]);
        assert!(inner.starts.is_empty());
    });
    assert_eq!(engine.executed() + engine.live.load(Ordering::SeqCst), 0);
}

#[test]
fn engine_mistakes_never_become_a_verdict() {
    let center = Center::new();
    center.with(|inner| {
        inner.jobs.push_back(job(1));
        let mut formal = job(2);
        formal.execution_spec.capability = "lean4:l1".into();
        formal.execution_spec.delivery_mode = DeliveryMode::KproofUploadUnder16Mb;
        formal.target_payload.target_constants = vec!["t".into()];
        inner.jobs.push_back(formal);
    });
    let mut engine = FakeEngine::new(|job, _| {
        assert!(
            !job.lease.request_id.ends_with('1'),
            "expected panic of this test"
        );
        passed()
    });
    engine.capabilities.insert("lean4:l1".into());
    drive(&center, &engine, &FakeHost::default(), quick(), |_| {
        center.wait("two results", |inner| inner.submissions.len() == 2);
    });
    let results = center.results();
    assert_eq!(fault_detail(&results[0]), "internal worker error");
    assert_eq!(
        fault_detail(&results[1]),
        "result does not fit the capability"
    );
    assert_eq!(engine.live.load(Ordering::SeqCst), 0);
}

#[test]
fn a_job_outside_the_declared_capabilities_is_declined() {
    let center = Center::new();
    center.with(|inner| {
        let mut formal = job(1);
        formal.execution_spec.capability = "lean4:l1".into();
        formal.execution_spec.delivery_mode = DeliveryMode::KproofUploadUnder16Mb;
        formal.target_payload.target_constants = vec!["t".into()];
        inner.jobs.push_back(formal);
    });
    let engine = FakeEngine::new(|_, _| passed());
    drive(&center, &engine, &FakeHost::default(), quick(), |_| {
        center.wait("decline", |inner| !inner.declines.is_empty());
    });
    center.with(|inner| assert_eq!(inner.declines, [DeclineReason::UnsupportedEnvironment]));
}

#[test]
fn only_no_content_confirms_a_decline() {
    for prompt in [false, true] {
        for (status, body) in [("204 No Content", ""), ("200 OK", ""), ("200 OK", "ok")] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let client = EdgeClient::new(&url, &Token::parse(TOKEN).unwrap()).unwrap();
            let server = thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                stream.set_read_timeout(Some(PATIENCE)).unwrap();
                let (path, _, _) = read_request(&mut stream).unwrap();
                assert_eq!(path, PATH_DECLINE);
                write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            });
            let lease = job(1).lease.lease_ref();
            let reason = DeclineReason::ShuttingDown;
            let result = if prompt {
                client.decline_promptly(&lease, reason)
            } else {
                client.decline(&lease, reason)
            };
            server.join().unwrap();
            if status == "204 No Content" {
                result.unwrap();
            } else {
                assert!(matches!(result, Err(CallError::Protocol(_))));
            }
        }
    }
}

// Exercise the real renewal loop while a pre-start decline is backing off.
#[test]
fn decline_retry_stops_when_renewal_cancels_the_lease() {
    let center = Center::new();
    center.with(|s| {
        s.refuse.insert(PATH_DECLINE, EdgeErrorCode::ServerBusy);
    });
    let mut engine = FakeEngine::new(|_, _| passed());
    engine.prepare = Box::new(|_| Err(DeclineReason::DependencyUnavailable));
    let host = FakeHost::default();
    let shutdown = AtomicBool::new(false);
    let settings = Settings {
        backoff_base: Duration::from_secs(2),
        backoff_max: Duration::from_secs(2),
        ..quick()
    };
    let runner = Runner::new(
        center.client(),
        &engine,
        &host,
        profile(),
        settings,
        &shutdown,
    );
    let pending = Pending {
        assigned: Assigned {
            assignment: job(1),
            r2_upload: false,
            deadline: Instant::now() + PATIENCE,
        },
        slot: Some(runner.reserve(1_024).unwrap()),
        _guard: None,
    };
    thread::scope(|scope| {
        let task = scope.spawn(|| runner.run_job(pending));
        center.wait("first decline", |s| s.progress > 0);
        let before = center.with(|s| {
            s.cancel = true;
            s.renews.len()
        });
        assert!(!task.join().unwrap());
        center.with(|s| {
            assert!(s.renews.len() > before);
            assert_eq!(s.progress, 1, "retried a cancelled decline");
            assert!(s.starts.is_empty() && s.submissions.is_empty());
        });
    });
}

#[test]
fn decline_retry_observes_deadline_even_without_a_watch_thread() {
    // With no reservation there is neither a watch nor a renewal thread.
    for (ttl, expected) in [
        (PATIENCE, 3),
        (Duration::from_millis(500), 1),
        (Duration::ZERO, 0),
    ] {
        let center = Center::new();
        center.with(|s| {
            s.refuse.insert(PATH_DECLINE, EdgeErrorCode::ServerBusy);
        });
        let engine = FakeEngine::new(|_, _| passed());
        let host = FakeHost::default();
        let shutdown = AtomicBool::new(false);
        let mut settings = quick();
        if ttl < PATIENCE {
            settings.backoff_base = Duration::from_secs(2);
            settings.backoff_max = Duration::from_secs(2);
        }
        let runner = Runner::new(
            center.client(),
            &engine,
            &host,
            profile(),
            settings,
            &shutdown,
        );
        assert!(!runner.run_job(Pending {
            assigned: Assigned {
                assignment: job(1),
                r2_upload: false,
                deadline: Instant::now() + ttl,
            },
            slot: None,
            _guard: None,
        }));
        center.with(|s| {
            assert_eq!(s.progress, expected, "decline requests for ttl {ttl:?}");
            assert!(s.starts.is_empty() && s.submissions.is_empty());
        });
    }
}
