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
