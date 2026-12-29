//! Real worker HTTP behavior for multi-slot memory offers.

use super::*;

fn node(total_mb: u32) -> NodeProfile {
    NodeProfile {
        memory_tier: MemoryTier::from_total_ram_mb(total_mb).unwrap(),
        total_ram_mb: total_mb,
        sandbox_cap_ram_mb: total_mb / 2,
        cpu_logical_cores: 24,
        ..profile()
    }
}

fn queued(number: u64, memory_mb: u32) -> ClaimAssignment {
    let mut assignment = job(number);
    assignment.execution_spec.memory_cap_mb = memory_mb;
    assignment
}

#[test]
fn large_multi_slot_workers_overlap_two_ordinary_jobs() {
    for (total_mb, expected_cap) in [(32_768, 4_096), (65_536, 8_192), (131_072, 16_384)] {
        let center = Center::new();
        let profile = node(total_mb);
        center.with(|inner| {
            inner.match_offers = Some(profile.clone());
            inner.jobs.extend([queued(1, 3_072), queued(2, 3_072)]);
        });
        let host = FakeHost {
            total_mb: AtomicU64::new(u64::from(total_mb)),
            free_mb: AtomicU64::new(u64::from(total_mb)),
            ..FakeHost::default()
        };
        let engine = FakeEngine::new(until_cancelled);
        let shutdown = AtomicBool::new(false);
        let runner = Runner::new(
            center.client(),
            &engine,
            &host,
            profile.clone(),
            Settings {
                slots: 4,
                ..quick()
            },
            &shutdown,
        );
        let offer = runner.claim_offer(false);
        assert_eq!(center_cap(&profile, offer.free_ram_mb), expected_cap);

        thread::scope(|scope| {
            scope.spawn(|| runner.run());
            let _stop = Done(&shutdown);
            center.wait("two overlapping starts", |inner| inner.starts.len() == 2);
            wait_until("two live workspaces", Duration::from_secs(2), || {
                engine.live.load(Ordering::SeqCst) == 2
            });
            assert_eq!(engine.live.load(Ordering::SeqCst), 2);
            center.with(|inner| {
                assert_eq!(inner.peak_claims, 1);
                assert!(inner.declines.is_empty());
            });
        });
        assert_eq!(engine.executed(), 2);
    }
}

#[test]
fn a_heavy_job_gets_a_full_offer_after_ordinary_slots_drain() {
    let center = Center::new();
    let profile = node(32_768);
    center.with(|inner| {
        inner.match_offers = Some(profile.clone());
        // The center leaves this job queued until a whole-budget offer arrives.
        inner
            .jobs
            .extend([queued(1, 12_000), queued(2, 3_072), queued(3, 3_072)]);
    });
    let host = FakeHost {
        total_mb: AtomicU64::from(32_768u64),
        free_mb: AtomicU64::from(32_768u64),
        ..FakeHost::default()
    };
    let release = Arc::new(AtomicBool::new(false));
    let finish = Arc::clone(&release);
    let caps = Arc::new(Mutex::new(Vec::new()));
    let seen_caps = Arc::clone(&caps);
    let engine = FakeEngine::new(move |assignment, control| {
        seen_caps
            .lock()
            .unwrap()
            .push(assignment.execution_spec.memory_cap_mb);
        if assignment.lease.lease_id.ends_with('2') || assignment.lease.lease_id.ends_with('3') {
            while !finish.load(Ordering::SeqCst) && !control.cancelled() {
                thread::sleep(Duration::from_millis(5));
            }
            if control.cancelled() {
                return infra_fault(FailureClass::Environment, "stopped before the test release");
            }
        }
        passed()
    });
    let shutdown = AtomicBool::new(false);
    let runner = Runner::new(
        center.client(),
        &engine,
        &host,
        profile,
        Settings {
            slots: 4,
            ..quick()
        },
        &shutdown,
    );

    thread::scope(|scope| {
        scope.spawn(|| runner.run());
        let _stop = Done(&shutdown);
        center.wait("two ordinary jobs started", |inner| inner.starts.len() == 2);
        wait_until("two ordinary workspaces", Duration::from_secs(2), || {
            engine.live.load(Ordering::SeqCst) == 2
        });
        assert_eq!(engine.live.load(Ordering::SeqCst), 2);
        release.store(true, Ordering::SeqCst);
        center.wait("heavy job started", |inner| inner.starts.len() == 3);
        wait_until("third execution cap", Duration::from_secs(2), || {
            caps.lock().unwrap().len() == 3
        });
        assert_eq!(caps.lock().unwrap().as_slice(), [4_096, 4_096, 16_384]);
        center.with(|inner| assert!(inner.declines.is_empty()));
    });
}
