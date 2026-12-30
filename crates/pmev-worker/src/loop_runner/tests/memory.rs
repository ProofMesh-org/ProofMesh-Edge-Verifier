#[test]
fn exhausted_budget_waits_locally_then_claims_again_without_a_long_poll() {
    let center = Center::new();
    let release = Arc::new(AtomicBool::new(false));
    let gate = Arc::clone(&release);
    let engine = FakeEngine::new(move |_, control| {
        while !gate.load(Ordering::SeqCst) && !control.cancelled() {
            thread::sleep(Duration::from_millis(5));
        }
        passed()
    });
    center.with(|inner| {
        for i in 1..=2 {
            let mut task = job(i);
            task.execution_spec.memory_cap_mb = 4_096;
            inner.jobs.push_back(task);
        }
    });
    let host = FakeHost {
        total_mb: AtomicU64::new(8_192),
        free_mb: AtomicU64::new(0),
        ..FakeHost::default()
    };
    let node = NodeProfile {
        total_ram_mb: 8_192,
        sandbox_cap_ram_mb: 4_096,
        memory_tier: MemoryTier::T1_16G,
        cpu_logical_cores: 4,
        ..profile()
    };
    let shutdown = AtomicBool::new(false);
    let settings = Settings {
        slots: 2,
        claim_wait_secs: MAX_CLAIM_WAIT_SECS,
        ..quick()
    };
    let runner = Runner::new(center.client(), &engine, &host, node, settings, &shutdown);
    thread::scope(|scope| {
        scope.spawn(|| runner.run());
        let _stop = Done(&shutdown);
        wait_until("online", PATIENCE, || runner.online.load(Ordering::SeqCst));
        thread::sleep(Duration::from_millis(80));
        center.with(|inner| assert!(inner.claims.is_empty()));
        host.free_mb.store(8_192, Ordering::SeqCst);
        wait_until("first job", PATIENCE, || engine.executed() == 1);
        thread::sleep(Duration::from_millis(80));
        assert_eq!(lock(&runner.running).memory_mb, 4_096);
        center.with(|inner| assert_eq!(inner.claims.len(), 1));
        release.store(true, Ordering::SeqCst);
        center.wait("both submissions", |inner| inner.submissions.len() == 2);
        center.with(|inner| assert!(inner.declines.is_empty()));
    });
    assert_eq!(lock(&runner.running).memory_mb, 0);
}

#[test]
fn eight_gib_claim_round_trips_the_exact_remaining_budget() {
    let center = Center::new();
    let engine = FakeEngine::new(until_cancelled);
    let shutdown = AtomicBool::new(false);
    let host = FakeHost {
        total_mb: AtomicU64::new(8_192),
        free_mb: AtomicU64::new(8_192),
        ..FakeHost::default()
    };
    let node = NodeProfile {
        memory_tier: MemoryTier::T1_16G,
        total_ram_mb: 8_192,
        sandbox_cap_ram_mb: 4_096,
        ..profile()
    };
    let runner = Runner::new(
        center.client(),
        &engine,
        &host,
        node.clone(),
        quick(),
        &shutdown,
    );
    assert_eq!(runner.claim_offer(false).free_ram_mb, 6_827);
    assert_eq!(
        center_cap(&node, runner.claim_offer(false).free_ram_mb),
        4_096
    );
    assert!(runner.reserve(4_097).is_none());
    let full = runner.reserve(4_096).unwrap();
    assert_eq!(runner.claim_offer(false).free_ram_mb, 0);
    drop(full);

    let _first = runner.reserve(1_001).unwrap();
    for free in 0..=8_192u32 {
        host.free_mb.store(free.into(), Ordering::SeqCst);
        let claim = runner.claim_offer(false).free_ram_mb;
        let steady = free * 85 / 100;
        assert!(claim <= steady);
        let expected = home_sandbox_cap_mb(8_192, steady).saturating_sub(1_001);
        assert_eq!(center_cap(&node, claim), expected, "free={free}");
    }
    let mut excess_swap = job(1);
    excess_swap.execution_spec.zram_cap_mb = 1;
    let control = JobControl::new(Instant::now() + PATIENCE);
    assert!(matches!(
        runner.prepare(&excess_swap, &control),
        Err(DeclineReason::InsufficientMemory)
    ));
}

#[test]
fn a_changed_host_cannot_exceed_or_outgrow_its_registered_budget() {
    let center = Center::new();
    let engine = FakeEngine::new(until_cancelled);
    let shutdown = AtomicBool::new(false);
    for (total_mb, tier, registered, allowed) in [
        (7_167, MemoryTier::T1_16G, 8_192, 0),
        (8_192, MemoryTier::T2_32G, 32_768, 0),
        (8_192, MemoryTier::T1_16G, 16_384, 4_096),
        (16_384, MemoryTier::T1_16G, 8_192, 4_096),
    ] {
        let host = FakeHost {
            total_mb: AtomicU64::new(total_mb),
            free_mb: AtomicU64::new(total_mb),
            ..FakeHost::default()
        };
        let node = NodeProfile {
            memory_tier: tier,
            total_ram_mb: registered,
            sandbox_cap_ram_mb: registered / 2,
            ..profile()
        };
        let runner = Runner::new(
            center.client(),
            &engine,
            &host,
            node.clone(),
            quick(),
            &shutdown,
        );
        assert_eq!(
            center_cap(&node, runner.claim_offer(false).free_ram_mb),
            allowed
        );
        assert!(runner.reserve(allowed + 256).is_none());
        assert_eq!(runner.reserve(256).is_some(), allowed != 0);
    }
}

#[test]
fn preparation_rechecks_the_tier_and_total_across_slots_before_start() {
    // 每个任务 3072 MiB。两个槽的累计预留恰好需要 12288 MiB 总量。
    for (total, free, other_slot, should_start) in [
        (12_287, 12_287, true, false),
        (12_288, 12_288, true, true),
        (7_167, 7_167, false, false), // 单个任务仍放得下，档位已经失效。
        (16_384, 5_000, true, true),  // 仅可用量波动，留给沙箱启动时收紧。
    ] {
        let center = Center::new();
        let host = Arc::new(FakeHost {
            total_mb: AtomicU64::new(16_384),
            free_mb: AtomicU64::new(16_384),
            ..FakeHost::default()
        });
        let changed = Arc::clone(&host);
        let mut engine = FakeEngine::new(|_, _| passed());
        engine.prepare = Box::new(move |_| {
            changed.total_mb.store(total, Ordering::SeqCst);
            changed.free_mb.store(free, Ordering::SeqCst);
            Ok(())
        });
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
            host.as_ref(),
            node,
            Settings {
                slots: 2,
                ..quick()
            },
            &shutdown,
        );
        let other = other_slot.then(|| runner.reserve(3_072).unwrap());
        let mut assignment = job(1);
        assignment.execution_spec.memory_cap_mb = 3_072;
        let pending = Pending {
            assigned: Assigned {
                assignment,
                r2_upload: false,
                deadline: Instant::now() + PATIENCE,
            },
            slot: Some(runner.reserve(3_072).unwrap()),
            _guard: None,
        };
        assert_eq!(runner.run_job(pending), should_start, "total={total}");
        center.with(|inner| {
            assert_eq!(engine.executed(), inner.starts.len());
            if should_start {
                assert_eq!(inner.starts.len(), 1);
                assert_eq!(inner.submissions.len(), 1);
                assert!(inner.declines.is_empty());
            } else {
                assert!(inner.starts.is_empty());
                assert!(inner.submissions.is_empty());
                assert_eq!(inner.declines, [DeclineReason::InsufficientMemory]);
            }
        });
        assert_eq!(engine.live.load(Ordering::SeqCst), 0);
        drop(other);
        assert_eq!(lock(&runner.running).memory_mb, 0);
    }
}

#[test]
fn a_cap_derived_from_the_claim_still_fits_when_the_job_arrives() {
    let center = Center::new();
    let engine = FakeEngine::new(until_cancelled);
    let shutdown = AtomicBool::new(false);
    for (total, free, max) in [
        (7_168, 7_168, None),
        (8_192, 6_200, Some(3_071)),
        (16_384, 16_384, None),
        (32_768, 6_200, None),
        (32_768, 30_000, None),
        (32_768, 30_000, Some(8_000)),
        (262_144, 200_000, None),
        (262_144, 20_000, None),
    ] {
        let case = format!("total {total}, free {free}, max {max:?}");
        let host = FakeHost {
            total_mb: AtomicU64::new(total.into()),
            free_mb: AtomicU64::new(free),
            ..FakeHost::default()
        };
        let profile = NodeProfile {
            memory_tier: MemoryTier::from_total_ram_mb(total).unwrap(),
            total_ram_mb: total,
            sandbox_cap_ram_mb: (total / 2).min(max.unwrap_or(u32::MAX)),
            ..profile()
        };
        let settings = Settings {
            max_memory_mb: max,
            ..quick()
        };
        let runner = Runner::new(
            center.client(),
            &engine,
            &host,
            profile.clone(),
            settings,
            &shutdown,
        );
        // 第一个任务占用一部分后，第二个槽位的上报值也要对得上。
        let first = center_cap(&profile, runner.claim_offer(false).free_ram_mb);
        assert!(first >= 2_048, "{case}: {first}");
        host.free_mb.store(free * 9 / 10, Ordering::SeqCst);
        let half = runner.reserve(first / 2).expect(&case);
        let second = center_cap(&profile, runner.claim_offer(false).free_ram_mb);
        host.free_mb.store(free * 8 / 10, Ordering::SeqCst);
        let rest = runner.reserve(second).expect(&case);
        drop((half, rest));

        // 余量用完后仍按当时的内存拒绝。
        host.free_mb.store(u64::from(first), Ordering::SeqCst);
        assert!(runner.reserve(first).is_none(), "{case}");
    }
}

#[test]
fn cumulative_memory_reservation_enforces_60_percent_available_cap() {
    // 复现审查发现 O3：32 GiB 总内存、20 GiB 可用时，60% 规则上限为 12 GiB。
    // 第一个槽预留 12 GiB 后，第二个槽即使主机尚未扣减可用内存，也不能再预留 4.8 GiB。
    let center = Center::new();
    let engine = FakeEngine::new(until_cancelled);
    let shutdown = AtomicBool::new(false);
    let host = FakeHost {
        total_mb: AtomicU64::new(32_768),
        free_mb: AtomicU64::new(20_000),
        ..FakeHost::default()
    };
    let settings = Settings {
        slots: 3,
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

    let first = runner
        .reserve(12_000)
        .expect("12_000 MiB fits 60% of 20_000");
    assert!(
        runner.reserve(4_800).is_none(),
        "second slot must not push cumulative reservation past 60% of available memory"
    );
    assert!(runner.reserve(256).is_none());
    drop(first);

    // 部分拆分时，合计仍不得超过 60%（12_000 MiB）。
    let a = runner.reserve(8_000).expect("8_000 MiB fits");
    assert!(runner.reserve(4_001).is_none());
    let b = runner.reserve(4_000).expect("8_000 + 4_000 == 12_000 fits");
    assert!(runner.reserve(256).is_none());
    drop((a, b));

    // 可用内存很高时，受限于总内存 50%（16_384 MiB）。
    host.free_mb.store(30_000, Ordering::SeqCst);
    let c = runner.reserve(10_000).expect("10_000 MiB fits");
    assert!(runner.reserve(6_385).is_none());
    let d = runner
        .reserve(6_384)
        .expect("10_000 + 6_384 == 16_384 fits");
    drop((c, d));
}
