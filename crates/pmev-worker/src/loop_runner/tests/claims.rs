#[test]
fn capacity_report_tracks_cpu_pause_and_drain_gates() {
    let center = Center::new();
    let engine = FakeEngine::new(|_, _| passed());
    let host = FakeHost::default();
    let shutdown = AtomicBool::new(false);
    let mut node = profile();
    node.cpu_logical_cores = 2;
    let runner = Runner::new(
        center.client(),
        &engine,
        &host,
        node,
        Settings {
            slots: 4,
            ..quick()
        },
        &shutdown,
    );

    let ready = runner.capacity_report();
    assert_eq!(ready.configured_slots, 4);
    assert_eq!(ready.effective_slots, 2);
    assert!(ready.available_slots > 0 && ready.available_slots <= 2);
    assert_eq!(ready.capacity_reason, "ok");

    runner.pause_claims(true);
    let paused = runner.capacity_report();
    assert_eq!(paused.available_slots, 0);
    assert_eq!(paused.capacity_reason, "paused");

    runner.pause_claims(false);
    lock(&runner.admission).draining = true;
    let draining = runner.capacity_report();
    assert_eq!(draining.available_slots, 0);
    assert_eq!(draining.capacity_reason, "draining");
}

#[test]
fn empty_capabilities_hide_available_slots_even_with_a_known_toolchain() {
    // 只取内存快照，不启动假中心、心跳或领单循环。
    let token = Token::parse(TOKEN).unwrap();
    let client = Arc::new(EdgeClient::new("http://127.0.0.1:1", &token).unwrap());
    let host = FakeHost::default();
    let shutdown = AtomicBool::new(false);
    let report_for = |engine: &FakeEngine| {
        Runner::new(
            Arc::clone(&client),
            engine,
            &host,
            profile(),
            Settings {
                slots: 4,
                ..quick()
            },
            &shutdown,
        )
        .capacity_report()
    };

    let mut engine = FakeEngine::new(|_, _| unreachable!());
    assert!(report_for(&engine).available_slots > 1);
    engine.capabilities.clear();
    let report = report_for(&engine);
    assert!(report.capabilities.is_empty());
    assert!(report.toolchains.contains(TOOLCHAIN));
    assert_eq!(report.available_slots, 0);
    assert_ne!(report.capacity_reason, "ok");
}

// ---------------------------------------------------------------- 完整流程

#[test]
fn a_job_runs_from_claim_to_submission() {
    let center = Center::new();
    center.with(|inner| inner.jobs.push_back(job(1)));
    let engine = FakeEngine::new(|_, control| {
        control.set_phase(ExecutionPhase::ElaboratingTarget);
        thread::sleep(Duration::from_millis(400));
        passed()
    });
    drive(&center, &engine, &FakeHost::default(), quick(), |_| {
        center.wait("submission", |inner| !inner.submissions.is_empty());
    });
    assert_eq!(center.results(), [*passed().result]);
    assert_eq!(engine.live.load(Ordering::SeqCst), 0);
    center.with(|inner| {
        assert_eq!(inner.starts.len(), 1);
        assert_eq!(inner.starts[0], inner.submissions[0].1.lease);
        assert!(inner.submissions[0].1.elapsed_ms >= 400);
        assert!(inner.renews.contains(&ExecutionPhase::ElaboratingTarget));
        assert!(inner.declines.is_empty());
        // 第一次心跳就带上节点资料，之后不重复。
        assert_eq!(inner.heartbeats[0].profile, Some(profile()));
        assert_eq!(inner.heartbeats[0].worker_id, edge_worker_id(TOKEN));
        assert!(inner.claims[0].capabilities.contains(DRAFT_CAPABILITY));
        assert!(inner.claims[0].toolchains.contains(TOOLCHAIN));
    });
}

#[test]
fn empty_claim_delay_is_short_and_only_for_early_replies() {
    let center = Center::new();
    let engine = FakeEngine::new(|_, _| passed());
    let host = FakeHost::default();
    let shutdown = AtomicBool::new(false);
    let runner = Runner::new(
        center.client(),
        &engine,
        &host,
        profile(),
        quick(),
        &shutdown,
    );
    let base = runner.settings.backoff_base;
    for _ in 0..5 {
        let delay = runner.empty_claim_delay(2, Duration::from_millis(120));
        assert!((base / 2..=base).contains(&delay));
    }
    for elapsed in [1, 2, 3] {
        assert_eq!(
            runner.empty_claim_delay(2, Duration::from_secs(elapsed)),
            Duration::ZERO
        );
    }
    // 同样的 2 秒空答，拆分报价已经到期，整额报价仍然属于提前答复。
    let delay = runner.empty_claim_delay(MAX_CLAIM_WAIT_SECS, Duration::from_secs(2));
    assert!((base / 2..=base).contains(&delay));
    assert_eq!(runner.empty_claim_delay(0, Duration::ZERO), Duration::ZERO);
}

#[test]
fn one_poll_per_node_backs_off_on_early_empty_then_fills_all_slots() {
    for slots in [1, 2, 8] {
        let center = Center::new();
        let engine = FakeEngine::new(until_cancelled);
        let settings = Settings {
            slots,
            claim_wait_secs: MAX_CLAIM_WAIT_SECS,
            backoff_base: Duration::from_millis(200),
            ..quick()
        };
        let min_backoff = settings.backoff_base / 2;
        // 8 个小任务并行时，第 8 个槽位也要有普通任务的领单额度。
        let host = FakeHost {
            free_mb: AtomicU64::new(30_000),
            ..FakeHost::default()
        };
        drive(&center, &engine, &host, settings, |_| {
            center.wait("second claim", |inner| inner.claims.len() >= 2);
            center.with(|inner| {
                // 第一次空答远早于请求的等待上限，其他空槽也必须遵守退避。
                let interval = inner.claim_times[1] - inner.claim_times[0];
                assert_eq!(inner.peak_claims, 1, "{slots} slots");
                assert!(
                    interval >= Duration::from_millis(inner.poll_ms) + min_backoff,
                    "{slots} slots: {interval:?}"
                );
                inner.jobs.extend((1..=u64::from(slots)).map(job));
            });
            // 每个任务均等到停机才结束，必须交出领单权才能填满其余槽位。
            wait_until("all jobs executing", PATIENCE, || {
                engine.executed() == usize::from(slots)
            });
            center.with(|inner| {
                assert_eq!(inner.peak_claims, 1);
                assert_eq!(inner.pending_claims, 0);
                assert_eq!(inner.starts.len(), usize::from(slots));
            });
        });
        assert_eq!(engine.live.load(Ordering::SeqCst), 0);
    }
}

#[test]
fn slots_run_in_parallel_within_the_memory_budget() {
    let center = Center::new();
    center.with(|inner| {
        for number in 1..=2 {
            let mut job = job(number);
            job.execution_spec.memory_cap_mb = 3_000;
            inner.jobs.push_back(job);
        }
    });
    let engine = FakeEngine::new(until_cancelled);
    let settings = Settings {
        slots: 3,
        // 留足普通任务的领单额度，但放不下故意超额的第三单。
        max_memory_mb: Some(9_500),
        ..quick()
    };
    drive(&center, &engine, &FakeHost::default(), settings, |_| {
        center.wait("two starts", |inner| inner.starts.len() == 2);
        // 两个都占着内存时才派第三个，它单独运行是放得下的。
        let mut third = job(3);
        third.execution_spec.memory_cap_mb = 7_000;
        center.with(|inner| inner.jobs.push_back(third));
        center.wait("a refusal", |inner| !inner.declines.is_empty());
    });
    center.with(|inner| assert_eq!(inner.declines, [DeclineReason::InsufficientMemory]));
    assert_eq!(engine.executed(), 2);
}

#[test]
fn home_offers_split_only_when_both_jobs_fit() {
    let center = Center::new();
    let engine = FakeEngine::new(until_cancelled);
    let shutdown = AtomicBool::new(false);
    for (total, free, slots, first, second) in [
        (8_192, 8_192, 2, 4_096, 0),
        (8_192, 6_200, 2, 3_162, 0),
        (16_384, 16_384, 1, 8_192, 0),
        (16_384, 16_384, 2, 4_096, 4_096),
        (16_384, 15_000, 2, 4_096, 3_554),
        (16_384, 13_000, 2, 3_558, 3_072),
        (16_384, 12_048, 2, 3_072, 3_072),
        (16_384, 12_047, 2, 6_143, 0),
        (16_384, 12_000, 2, 6_120, 0),
        (32_768, 32_768, 4, 4_096, 4_096),
        (65_536, 65_536, 4, 8_192, 8_192),
        (131_072, 131_072, 4, 16_384, 16_384),
    ] {
        let host = FakeHost {
            total_mb: AtomicU64::new(total.into()),
            free_mb: AtomicU64::new(free),
            ..FakeHost::default()
        };
        let node = NodeProfile {
            memory_tier: MemoryTier::from_total_ram_mb(total).unwrap(),
            total_ram_mb: total,
            sandbox_cap_ram_mb: total / 2,
            cpu_logical_cores: 4,
            ..profile()
        };
        let runner = Runner::new(
            center.client(),
            &engine,
            &host,
            node.clone(),
            Settings { slots, ..quick() },
            &shutdown,
        );
        let offer = runner.claim_offer(false);
        assert_eq!(center_cap(&node, offer.free_ram_mb), first);
        assert_eq!(offer.split, second != 0);
        assert_eq!(
            runner.claim_offer(true).cap_mb,
            first + second * u32::from(slots - 1)
        );
        if !offer.split {
            // 单槽、8 GiB 或可用额度不足，不因另一个小预留而触发排空。
            let _small = runner.reserve(256).unwrap();
            assert!(!runner.claim_offer(false).split);
        }
        let _first = runner.reserve(first).unwrap();
        let rest = runner.claim_offer(false);
        assert_eq!(rest.cap_mb, second);
        assert_eq!(rest.split, second != 0);
        if second > 0 {
            let _rest: Vec<_> = (1..slots)
                .map(|_| runner.reserve(second).unwrap())
                .collect();
            assert_eq!(runner.claim_offer(false).cap_mb, 0);
        }
    }
}

#[test]
fn an_empty_split_poll_gets_one_full_budget_poll_then_splits_again() {
    let center = Center::new();
    let engine = FakeEngine::new(until_cancelled);
    let settings = Settings {
        slots: 2,
        max_memory_mb: Some(8_192),
        ..quick()
    };
    let host = FakeHost {
        total_mb: AtomicU64::new(16_384),
        free_mb: AtomicU64::new(16_384),
        ..FakeHost::default()
    };
    let node = NodeProfile {
        total_ram_mb: 16_384,
        sandbox_cap_ram_mb: 8_192,
        memory_tier: MemoryTier::T1_16G,
        ..profile()
    };
    let shutdown = AtomicBool::new(false);
    let runner = Runner::new(
        center.client(),
        &engine,
        &host,
        node.clone(),
        settings,
        &shutdown,
    );
    thread::scope(|scope| {
        scope.spawn(|| runner.run());
        let _stop = Done(&shutdown);
        center.wait("three empty polls", |inner| inner.claims.len() >= 3);
        center.with(|inner| {
            let caps: Vec<_> = inner
                .claims
                .iter()
                .take(3)
                .map(|claim| center_cap(&node, claim.free_ram_mb))
                .collect();
            assert_eq!(caps, [4_096, 8_192, 4_096]);
            assert_eq!(
                inner
                    .claims
                    .iter()
                    .take(3)
                    .map(|claim| claim.wait_secs)
                    .collect::<Vec<_>>(),
                [1, 0, 1]
            );
            assert_eq!(inner.peak_claims, 1);
        });
    });
}

#[test]
fn sixteen_split_leases_drain_then_retry_a_full_offer_before_refilling() {
    let center = Center::new();
    let node = NodeProfile {
        total_ram_mb: 16_384,
        sandbox_cap_ram_mb: 8_192,
        memory_tier: MemoryTier::T1_16G,
        ..profile()
    };
    center.with(|inner| {
        inner.match_offers = Some(node.clone());
        // 两份大单排在队首，拆分报价只能接后面的小单。第一份大单的响应将丢失。
        for number in [100, 101].into_iter().chain(1..=17) {
            let mut task = job(number);
            task.execution_spec.memory_cap_mb = if number >= 100 { 4_097 } else { 3_072 };
            inner.jobs.push_back(task);
        }
    });
    let release = Arc::new(AtomicBool::new(false));
    let gate = Arc::clone(&release);
    let held = job(1).lease.lease_id;
    let engine = FakeEngine::new(move |task, control| {
        // 一个槽始终占用，另一个可以连续补位。
        if task.lease.lease_id == held {
            while !gate.load(Ordering::SeqCst) && !control.cancelled() {
                thread::sleep(Duration::from_millis(5));
            }
        }
        passed()
    });
    let host = FakeHost {
        total_mb: AtomicU64::new(16_384),
        free_mb: AtomicU64::new(16_384),
        ..FakeHost::default()
    };
    let settings = Settings {
        slots: 2,
        claim_wait_secs: MAX_CLAIM_WAIT_SECS,
        ..quick()
    };
    let shutdown = AtomicBool::new(false);
    let runner = Runner::new(
        center.client(),
        &engine,
        &host,
        node.clone(),
        settings,
        &shutdown,
    );
    thread::scope(|scope| {
        scope.spawn(|| runner.run());
        let _stop = Done(&shutdown);
        center.wait("fifteen small results", |inner| {
            inner.submissions.len() >= 15
        });
        wait_until("waiting to drain the first slot", PATIENCE, || {
            lock(&runner.running).jobs == 1 && runner.claiming.try_lock().is_err()
        });
        center.with(|inner| {
            assert_eq!(inner.claims.len(), 16);
            assert_eq!(inner.jobs.len(), 3);
            inner.lost_replies.insert(PATH_CLAIM, 1);
        });
        release.store(true, Ordering::SeqCst);
        center.wait("large job and last small job", |inner| {
            inner.submissions.len() >= 18 || !inner.declines.is_empty()
        });
        center.with(|inner| {
            assert!(inner.declines.is_empty());
            assert_eq!(inner.peak_claims, 1);
            let offers: Vec<_> = inner
                .claims
                .iter()
                .take(19)
                .map(|c| (center_cap(&node, c.free_ram_mb), c.wait_secs))
                .collect();
            assert_eq!(&offers[..16], &[(4_096, 2); 16]);
            for &(cap, wait) in &offers[16..18] {
                assert_eq!(cap, 8_192);
                assert_eq!(wait, 0);
            }
            assert_eq!(offers[18], (4_096, 2));
            assert_eq!(inner.starts[16].lease_id, job(101).lease.lease_id);
            assert_eq!(inner.starts[17].lease_id, job(17).lease.lease_id);
        });
    });
    assert_eq!(lock(&runner.running).memory_mb, 0);
}

#[test]
fn missing_trust_root_fails_closed_when_center_requires_minimum_version() {
    let center = Center::new();
    center.with(|inner| {
        inner.min_trust_root_version = Some(1);
        inner.jobs.push_back(job(1));
    });
    // FakeEngine 未配置信任根（trust_root_version() == None）。
    let engine = FakeEngine::new(|_, _| passed());
    drive(&center, &engine, &FakeHost::default(), quick(), |_| {
        wait_until("two heartbeats while outdated", PATIENCE, || {
            center.with(|inner| inner.heartbeats.len() >= 2)
        });
        center.with(|inner| {
            assert!(inner.claims.is_empty(), "must not claim without trust root");
            assert_eq!(inner.heartbeats[0].trust_root_version, None);
            assert_eq!(inner.heartbeats[1].sandbox_slots_free, 0);
            // 清除要求后恢复领单。
            inner.min_trust_root_version = None;
        });
        center.wait("submission after requirement cleared", |inner| {
            !inner.submissions.is_empty()
        });
    });
}

#[test]
fn onboarding_snapshot_explains_capacity_without_claiming_qualification() {
    for (ready, drain, reason, hint) in [
        (false, false, "no_capability", "验证环境尚未就绪"),
        (true, true, "draining", "中心要求暂停"),
        (true, false, "ok", "心跳无法确认考核进度"),
    ] {
        let center = Center::new();
        center.with(|inner| inner.drain = drain);
        let mut engine = FakeEngine::new(|_, _| passed());
        if !ready {
            engine.capabilities.clear();
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("status.json");
        let settings = Settings {
            status_file: Some(path.clone()),
            ..quick()
        };
        drive(&center, &engine, &FakeHost::default(), settings, |_| {
            wait_until("first status", PATIENCE, || path.is_file());
            // 在请求退出之前核对，停机期间的心跳可能已经改报排空。
            let status: serde_json::Value =
                serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            assert_eq!(status["capacity_reason"], reason);
            let saved = status["onboarding_hint"].as_str().unwrap();
            assert!(saved.starts_with("上次心跳时") && saved.ends_with("当前状态待确认。"));
            assert!(saved.contains(hint));
            assert!(!status.to_string().contains(TOKEN));
            if ready && !drain {
                center.wait("second claim after empty answer", |inner| {
                    inner.claims.len() >= 2
                });
            }
        });
        center.with(|inner| assert_eq!(inner.claims.is_empty(), !ready || drain));
    }
}
