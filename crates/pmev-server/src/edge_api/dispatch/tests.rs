use super::rotation::turn_ms as now_ms;
use super::*;
use crate::edge_api::canary::draft::gate_drafts;
use pmev_contract::edge_v2::{NatType, TrustState};
use pmev_contract::tier::MemoryTier;
use pmev_store::{DraftProgress, WorkerProfile, WorkerRecord};

#[tokio::test]
async fn idle_only_empty_batches_back_off_without_a_periodic_wake() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), Default::default()).unwrap();
    let metrics = Arc::new(crate::metrics::Metrics::default());
    let desk = CanaryDesk::new(
        store.clone(),
        &[],
        Default::default(),
        metrics.clone(),
        metrics.capacity_reports(),
        Default::default(),
    );
    let scheduler = Scheduler::new(
        store.clone(),
        &Default::default(),
        Arc::new(now_ms),
        Arc::new(|_| true),
    );
    let d = Arc::new(Dispatcher::new(
        store,
        BlockingGate::new(1, TICK),
        Arc::new(scheduler),
        Arc::new(desk),
        Default::default(),
    ));
    let mut background = JoinSet::new();
    let start = Instant::now();
    let mut next = start;
    assert!(!d.schedule(true, &mut background, &mut next).await);
    assert!(next >= start + PROBE_INTERVAL);

    // Notifications before that deadline must neither bypass nor extend it.
    next = Instant::now() + TICK * 60;
    let deadline = next;
    for _ in 0..512 {
        assert!(!d.schedule(false, &mut background, &mut next).await);
    }
    assert_eq!(next, deadline);
    // An existing formal poll that missed the gate gets a one-shot retry.
    let rx = {
        let mut q = d.lock();
        let rx = enter_with_permissions(&mut q, 1, "m", DraftProgress::default(), now_ms(), true);
        let w = q.waiting.values_mut().next().unwrap();
        w.probe = None;
        w.idle_member = Some("m".into());
        w.fresh = false;
        rx
    };
    for _ in 0..512 {
        assert!(d.schedule(false, &mut background, &mut next).await);
        assert!(background.is_empty());
        assert_eq!(next, deadline);
    }
    // Cross the gate with no new arrival or business tick. The same
    // registered poll gets a single batch and spends its member turn.
    let timer = d.schedule(false, &mut background, &mut next).await;
    let mut tick = interval_at(Instant::now() + TICK, TICK);
    next = Instant::now();
    assert!(!probes::next_timer(&mut tick, &mut background, &mut next, timer).await);
    assert!(!d.schedule(false, &mut background, &mut next).await);
    assert_eq!(background.len(), 1);
    assert!(!d.lock().idle.due("m", now_ms()));
    background.join_next().await.unwrap().unwrap();
    drop(rx);
    next = Instant::now() + PROBE_INTERVAL;
    assert!(!d.schedule(false, &mut background, &mut next).await);
}

#[tokio::test]
async fn completed_batches_are_reaped_even_when_every_business_tick_is_overdue() {
    let mut tick = interval_at(Instant::now() - TICK * 10, TICK);
    let mut background = JoinSet::new();
    let mut next = Instant::now();
    for _ in 0..2 {
        let finished = Instant::now() - TICK;
        let task = background.spawn(async move { finished });
        while !task.is_finished() {
            tokio::task::yield_now().await;
        }
        assert!(!probes::next_timer(&mut tick, &mut background, &mut next, true).await);
        assert!(background.is_empty());
        assert_eq!(next, finished + PROBE_INTERVAL);
        assert!(probes::next_timer(&mut tick, &mut background, &mut next, true).await);
    }
}

fn enter(
    queue: &mut Queue,
    id: u32,
    member: &str,
    p: DraftProgress,
    now: u64,
) -> oneshot::Receiver<Offer> {
    enter_with_permissions(queue, id, member, p, now, false)
}

fn enter_with_permissions(
    queue: &mut Queue,
    id: u32,
    member: &str,
    p: DraftProgress,
    now: u64,
    formal: bool,
) -> oneshot::Receiver<Offer> {
    let worker = format!("draft-{id:012x}");
    let record = WorkerRecord {
        profile: WorkerProfile {
            worker_id: worker.clone(),
            member_id: member.to_owned(),
            display_name: None,
            memory_tier: MemoryTier::T1_16G,
            total_ram_mb: 16_384,
            sandbox_cap_ram_mb: 4_096,
            zram_cap_mb: 0,
            cpu_logical_cores: 4,
            nat_type: NatType::Cone,
            uplink_kbps: 20_000,
            isp_region_tag: "test".into(),
            iroh_node_id: None,
        },
        trust_state: TrustState::Probation,
        canary_passed: 0,
        canary_failed: 0,
        custody_passed: 0,
        custody_failed: 0,
        spot_audit_passed: 0,
        spot_audit_failed: 0,
        unstarted_leases: 0,
        canary_due: true,
        quarantined_by: None,
        last_seen_at_ms: now,
        client_version: None,
    };
    let mut filters = vec![ClaimFilter {
        lane_id: "L1".into(),
        worker_id: worker.clone(),
        capabilities: if formal {
            vec![DRAFT_CAPABILITY.into(), "lean4:l1".into()]
        } else {
            vec![DRAFT_CAPABILITY.into()]
        },
        ip_prefix_16: "20.1".into(),
        environment_ids: vec!["env-a".into()],
        start_ttl_ms: 60_000,
        trusted: false,
        memory_cap_mb: 4_096,
        request_id: None,
    }];
    let mut probe = gate_drafts(&mut filters, Some("scope"), &p, &record, true).unwrap();
    let poll = queue.begin(&worker);
    probe.negative = queue.turns.enter(&worker, &probe, now);
    let (reply, rx) = oneshot::channel();
    let demand = Arc::new(Demand {
        restricted: None,
        pilot_reviewer: None,
        worker_id: worker.clone(),
        filters,
        trusted: false,
        active_leases: 0,
        slots: 1,
        memory_cap_mb: 4_096,
        idle_cap_mb: 4_096,
        memory_class: None,
    });
    queue.waiting.insert(
        worker,
        Waiter {
            poll,
            probe: Some(probe),
            idle_member: None,
            demand,
            fresh: true,
            reply,
        },
    );
    rx
}

#[test]
fn future_progress_waits_one_second_across_mixed_business_and_repoll() {
    let mut queue = Queue::default();
    let progress = DraftProgress {
        scope: "scope".into(),
        passed: 4,
        positive: 3,
        updated_ms: crate::now_ms() + 86_400_000,
        ..Default::default()
    };
    let mixed = |queue: &mut Queue, now| {
        enter_with_permissions(queue, 1, "Alice", progress.clone(), now, true)
    };
    let start = now_ms();
    let _first = mixed(&mut queue, start);
    let mut live = Vec::new();
    for (id, member) in (2..).zip(["Bob", "BOB", "Carol", "Dan", "Eve"]) {
        live.push(enter(&mut queue, id, member, progress.clone(), start));
    }
    let alice = queue.waiting["draft-000000000001"].demand.clone();
    queue.defer_mixed(&alice, start + 400);
    queue.take(&alice).unwrap();
    let _again = mixed(&mut queue, start + 900);
    assert!(queue.turns.batch(&queue.waiting, start + 999).is_empty());

    // Alice rotated behind the other members. Bob gets only one turn.
    let batch = queue.turns.batch(&queue.waiting, start + 1_000);
    assert_eq!(batch.len(), 4);
    assert_eq!(batch[3].worker_id, "draft-000000000006");
    for demand in batch {
        queue.take(&demand).unwrap();
        queue.turns.served(&demand.worker_id, start + 1_000);
    }
    let next = queue.turns.batch(&queue.waiting, start + 1_000);
    assert_eq!(next.len(), 2);
    assert_eq!(next[0].worker_id, alice.worker_id);
    let version = queue.turns.version();
    queue
        .turns
        .missing(&alice.worker_id, version, start + 1_000);
    assert_eq!(queue.turns.batch(&queue.waiting, start + 1_999).len(), 1);
    assert_eq!(queue.turns.batch(&queue.waiting, start + 2_000).len(), 2);
}

#[test]
fn busy_mixed_pollers_cannot_pin_the_entire_batch() {
    for business_won in [false, true] {
        let mut queue = Queue::default();
        let mut live = Vec::new();
        let register = |queue: &mut Queue, id, now| {
            enter_with_permissions(
                queue,
                id,
                &format!("mixed-{id}"),
                DraftProgress::default(),
                now,
                true,
            )
        };
        for id in 1..=4 {
            live.push(register(&mut queue, id, 2_000));
        }
        live.push(enter(&mut queue, 5, "new", DraftProgress::default(), 2_001));
        let first = queue.turns.batch(&queue.waiting, 2_010);
        assert_eq!(first.len(), 4);
        for (i, d) in first.iter().enumerate() {
            assert!(!d.filters.is_empty());
            queue.defer_mixed(d, 2_010);
            if business_won {
                queue.take(d).unwrap();
                live.push(register(&mut queue, i as u32 + 1, 2_011));
            }
        }
        let second = queue.turns.batch(&queue.waiting, 2_210);
        assert!(second[0].filters.is_empty());
    }
}

#[test]
fn repeated_business_on_one_machine_preserves_its_siblings_probe_turn() {
    let mut queue = Queue::default();
    let mut live = Vec::new();
    let progress = DraftProgress::default();
    // Sixteen members are ahead of Alice and four are behind her. Her
    // mixed machine keeps taking business between probe batches.
    for id in 3..=18 {
        live.push(enter(
            &mut queue,
            id,
            &id.to_string(),
            progress.clone(),
            2_000,
        ));
    }
    live.push(enter(&mut queue, 2, "ALICE", progress.clone(), 2_001));
    for id in 19..=22 {
        live.push(enter(
            &mut queue,
            id,
            &id.to_string(),
            progress.clone(),
            2_002,
        ));
    }
    for round in 0..5 {
        let now = 2_010 + round * 200;
        live.push(enter_with_permissions(
            &mut queue,
            1,
            "Alice",
            progress.clone(),
            now,
            true,
        ));
        let mixed = queue.waiting["draft-000000000001"].demand.clone();
        queue.defer_mixed(&mixed, now);
        queue.take(&mixed).unwrap();
        let batch = queue.turns.batch(&queue.waiting, now);
        assert_eq!(batch.len(), 4);
        if round == 4 {
            assert_eq!(batch[0].worker_id, "draft-000000000002");
        }
        for demand in batch {
            queue.take(&demand).unwrap();
            queue.turns.served(&demand.worker_id, now);
        }
    }
}

#[test]
fn replacement_before_admission_invalidates_only_that_worker() {
    let mut queue = Queue::default();
    let mut one = enter(&mut queue, 1, "same", DraftProgress::default(), 2_000);
    let _two = enter(&mut queue, 2, "SAME", DraftProgress::default(), 2_000);
    let snapshot = queue.turns.batch(&queue.waiting, 2_000);
    let old = queue.waiting[&snapshot[0].worker_id].poll.clone();
    let _unfit = queue.begin(&snapshot[0].worker_id);
    assert!(!old.current());
    assert!(matches!(
        one.try_recv(),
        Err(oneshot::error::TryRecvError::Closed)
    ));
    assert!(queue.take(&snapshot[0]).is_none());
    assert_eq!(queue.waiting.len(), 1);
    let in_flight = queue.waiting.values().next().unwrap().demand.clone();
    let committing = queue.take(&in_flight).unwrap();
    assert!(committing.poll.current());
    let _new = queue.begin(&in_flight.worker_id);
    queue.restore(committing);
    assert!(queue.waiting.is_empty());
}

#[test]
fn continuous_first_polls_and_replacements_do_not_cut_in_front_of_step_eight() {
    for _ in 0..100 {
        let mut now = 10_000;
        let mut queue = Queue::default();
        let mut live = Vec::new();
        let progress = DraftProgress {
            scope: "scope".into(),
            passed: 3,
            positive: 4,
            updated_ms: now - 1_000,
            ..Default::default()
        };
        for id in 1..=20 {
            live.push(enter(
                &mut queue,
                id,
                &id.to_string(),
                DraftProgress::default(),
                now,
            ));
        }
        live.push(enter(&mut queue, 21, "21", progress.clone(), now));
        for round in 0..6 {
            now += 200;
            for id in 22 + 4 * round..26 + 4 * round {
                live.push(enter(
                    &mut queue,
                    id,
                    &id.to_string(),
                    DraftProgress::default(),
                    now,
                ));
            }
            live.push(enter(&mut queue, 21, "21", progress.clone(), now));
            let batch = queue.turns.batch(&queue.waiting, now);
            assert_eq!(batch.len(), 4);
            for (idx, demand) in batch.iter().enumerate() {
                let ordinal = round * 4 + idx as u32 + 1;
                assert_eq!(demand.worker_id, format!("draft-{ordinal:012x}"));
                queue.take(demand).unwrap();
                queue.turns.served(&demand.worker_id, now);
            }
        }
    }
}

#[test]
fn one_turn_per_member_and_a_refill_preserves_original_order() {
    let mut queue = Queue::default();
    let p = DraftProgress::default();
    let _one = enter(&mut queue, 1, "Alice", p.clone(), 2_000);
    let _two = enter(&mut queue, 2, "ALICE", p.clone(), 2_000);
    let _three = enter(&mut queue, 3, "Bob", p.clone(), 2_000);
    let batch = queue.turns.batch(&queue.waiting, 2_000);
    assert_eq!(batch.len(), 2);
    let id = &batch[0].worker_id;
    let before = queue.turns.version();
    queue.turns.missing(id, before, 2_000);
    let _again = enter(&mut queue, 1, "alice", p, 2_010);
    assert_ne!(queue.turns.batch(&queue.waiting, 2_010)[0].worker_id, *id);
    queue.turns.restocked(1);
    assert_ne!(queue.turns.batch(&queue.waiting, 2_010)[0].worker_id, *id);
    queue.turns.restocked(2);
    assert_eq!(queue.turns.batch(&queue.waiting, 2_010)[0].worker_id, *id);
    queue.waiting.remove(id);
    queue.turns.served(id, 2_010);
    assert_eq!(
        queue.turns.batch(&queue.waiting, 2_010)[0].worker_id,
        batch[1].worker_id
    );
    queue
        .turns
        .sweep(2_011 + crate::internal_api::ONLINE_WINDOW_MS);
    assert!(queue
        .turns
        .batch(
            &queue.waiting,
            2_011 + crate::internal_api::ONLINE_WINDOW_MS
        )
        .is_empty());
}

#[test]
fn idle_turns_are_per_member_bounded_and_ignore_stale_polls() {
    let mut q = Queue::default();
    let mut receivers = Vec::new();
    for id in 1..=8 {
        let member = if id <= 2 {
            String::from("same")
        } else {
            format!("m-{id}")
        };
        receivers.push(enter_with_permissions(
            &mut q,
            id,
            &member,
            DraftProgress::default(),
            1_000,
            true,
        ));
        let w = q.waiting.get_mut(&format!("draft-{id:012x}")).unwrap();
        w.probe = None;
        w.idle_member = Some(member);
    }
    let open = q
        .waiting
        .iter()
        .map(|(id, w)| (id.clone(), w.demand.clone()))
        .collect();
    drop(receivers.pop());
    q.begin("draft-000000000007");
    let mut run = |now| {
        let mut batch = vec![];
        q.add_idle(&open, &mut batch, now);
        batch
            .into_iter()
            .map(|d| d.worker_id.clone())
            .collect::<Vec<_>>()
    };
    let first = run(2_000);
    assert_eq!(first.len(), 4);
    assert!(first.contains(&"draft-000000000001".into()));
    assert_eq!(run(2_001), ["draft-000000000006"]);
    assert!(run(6_999).is_empty());
    let next = run(7_000);
    assert!(next.contains(&"draft-000000000002".into()));
    assert!(!next.contains(&"draft-000000000001".into()));
}
