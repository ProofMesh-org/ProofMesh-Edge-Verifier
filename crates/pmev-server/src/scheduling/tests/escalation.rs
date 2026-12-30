#[test]
fn waiting_an_hour_costs_nothing_and_an_escalation_moves_the_job_up() {
    let rig = Rig::new();
    let (small, same_member, large) = (
        node(1, T1),
        Node {
            member_id: "member-1".into(),
            ..node(2, T2)
        },
        node(3, T2),
    );
    for node in [&small, &same_member, &large] {
        rig.join(node);
    }
    rig.leaf("r1", "env-a");
    // Longer than the whole run budget, see decision D29.
    rig.wait(HOUR);
    assert_eq!(
        rig.run_out_of_memory(&small, "r1"),
        SubmitOutcome::Escalated { tier: T2 }
    );
    let job = rig.store.job(LANE, "r1").unwrap().unwrap();
    // The attempt is given back until the next start.
    assert_eq!((job.attempts, job.oom_escalations), (0, 1));
    // Neither the small node nor the larger one of the same member gets it back,
    // however long it waits and even after a restart.
    let rig = rig.restart();
    for _ in 0..5 {
        assert_eq!(rig.plan(&[&small, &same_member]), []);
        assert!(rig.claim(&same_member, "r1").is_none());
        rig.wait(60_000);
    }
    let picks = rig.plan(&[&small, &same_member, &large]);
    assert_eq!(picks, [(large.worker_id.clone(), "r1".into())]);
    let again = rig.claim(&large, "r1").unwrap();
    rig.store
        .start(
            &again.lease.lease_ref(),
            &large.worker_id,
            60_000,
            rig.now(),
        )
        .unwrap();
    let job = rig.store.job(LANE, "r1").unwrap().unwrap();
    assert_eq!(job.attempts, 1, "moving up is not a new attempt");
}

/// Finding L of the control plane review, decision D35.
#[test]
fn one_report_of_too_little_memory_does_not_keep_a_job_from_equal_nodes() {
    let rig = Rig::new();
    let nodes: Vec<Node> = (1..=5).map(|n| node(n, T1)).collect();
    nodes.iter().for_each(|n| rig.join(n));
    for id in ["r1", "r2"] {
        rig.leaf(id, "env-a");
        let outcome = rig.run_out_of_memory(&nodes[0], id);
        assert_eq!(outcome, SubmitOutcome::Escalated { tier: T2 });
    }
    let rig = rig.restart();
    let saved = rig.store.escalation(LANE, "r1").unwrap().unwrap();
    assert_eq!((saved.min_tier, saved.preferred_tier), (T1, T2));

    // Nobody larger is there, so the others get both jobs at once.
    assert_eq!(rig.plan(&[&nodes[0]]), []);
    let others: Vec<&Node> = nodes[1..].iter().collect();
    assert_eq!(rig.plan(&others).len(), 2);
    // A larger node comes first, although an equal one has the data.
    let large = node(9, T2);
    rig.join(&large);
    rig.holds(&nodes[1], &[digest_key(&[1; 32])]);
    let mut everyone = others.clone();
    everyone.push(&large);
    let picks = rig.plan(&everyone);
    assert_eq!(picks.len(), 2);
    assert_eq!(picks[0].0, large.worker_id);

    // The second member that runs out of memory settles it.
    rig.leaf("r3", "env-b");
    for id in ["r1", "r2"] {
        assert!(rig.claim(&large, id).is_some());
    }
    rig.run_out_of_memory(&nodes[0], "r3");
    // The larger node is online, so the job is kept for it, but not for long.
    assert_eq!(rig.plan(&[&nodes[1]]), []);
    rig.wait(HOLD_MS);
    rig.run_out_of_memory(&nodes[1], "r3");
    let saved = rig.store.escalation(LANE, "r3").unwrap().unwrap();
    assert_eq!((saved.min_tier, saved.preferred_tier), (T2, T2));
    assert_eq!(saved.escalations, 1);
    assert_eq!(rig.plan(&others), []);
}

#[test]
fn small_t1_leases_raise_the_offer_floor_across_restarts() {
    let rig = Rig::new();
    let [a, b, mut c] = [1, 2, 3].map(|n| Node {
        memory_cap_mb: 4_096,
        ..node(n, T1)
    });
    for worker in [&a, &b, &c] {
        rig.join(worker);
    }
    rig.leaf("r", "env-a");
    rig.run_out_of_memory(&a, "r");
    let rig = rig.restart();
    rig.run_out_of_memory(&b, "r");
    let rig = rig.restart();
    let state = rig.store.escalation(LANE, "r").unwrap().unwrap();
    assert_eq!((state.min_tier, state.preferred_tier), (T1, T2));
    let job = rig.store.job(LANE, "r").unwrap().unwrap();
    assert_eq!(
        (
            job.schedule.est_peak_ram_mb,
            job.attempts,
            job.oom_escalations
        ),
        (4_097, 0, 1)
    );
    // A split offer is too small both for the router and for a stale named pick.
    assert!(rig.plan(&[&c]).is_empty());
    assert!(rig.claim(&c, "r").is_none());
    // The same node can re-offer all its memory when its other slot is free.
    c.memory_cap_mb = 8_188;
    assert_eq!(rig.plan(&[&c]), [(c.worker_id.clone(), "r".into())]);
    let claimed = rig.claim(&c, "r").unwrap();
    assert_eq!((claimed.lease.epoch, claimed.lease.attempt), (3, 1));
}

/// Finding K: two machines of one member claim a job over and over and never start it.
#[test]
fn a_member_that_never_starts_does_not_hold_a_job_for_long() {
    for (attacker_has_data, honest_has_data) in [(true, true), (true, false), (false, true)] {
        let rig = Rig::new();
        let (first, honest) = (node(1, T1), node(9, T1));
        let second = Node {
            member_id: first.member_id.clone(),
            ..node(2, T1)
        };
        let nodes = [&first, &second, &honest];
        nodes.iter().for_each(|n| rig.join(n));
        let key = [digest_key(&[1; 32])];
        let begin = rig.now();
        rig.leaf("r1", "env-a");
        let mut hoarded = 0;
        loop {
            for n in nodes {
                let is_honest = n.worker_id == honest.worker_id;
                let has_data = if is_honest {
                    honest_has_data
                } else {
                    attacker_has_data
                };
                rig.holds(n, if has_data { &key } else { &[7] });
            }
            let picks = rig.plan(&nodes);
            if let Some((worker, _)) = picks.first() {
                let n = nodes.iter().find(|n| n.worker_id == *worker).unwrap();
                assert!(rig.claim(n, "r1").is_some());
                if n.worker_id == honest.worker_id {
                    break;
                }
                hoarded += 1;
            }
            assert!(rig.now() < begin + HOUR, "hoarded {hoarded} times");
            rig.wait(61_000);
            rig.store.reap_expired(rig.now(), 256).unwrap();
        }
        assert!(hoarded <= 2, "hoarded {hoarded} times");
    }
}

#[test]
fn one_member_cannot_end_a_job_on_the_largest_tier() {
    let rig = Rig::new();
    let machines: Vec<Node> = (1..=4)
        .map(|number| Node {
            member_id: "member-1".into(),
            ..node(number, T4)
        })
        .collect();
    machines.iter().for_each(|node| rig.join(node));
    let other = node(9, T4);
    rig.join(&other);
    let schedule = JobSchedule {
        min_memory_tier: T4,
        ..JobSchedule::default()
    };
    rig.enqueue("r1", "env-a", "member-submitter", schedule);
    let first = rig.run_out_of_memory(&machines[0], "r1");
    assert!(
        !matches!(first, SubmitOutcome::NeedsReceipt { .. }),
        "{first:?}"
    );
    // From now on the member is out, on every machine and after a restart.
    let rig = rig.restart();
    for _ in 0..5 {
        assert_eq!(rig.plan(&machines.iter().collect::<Vec<_>>()), []);
        for machine in &machines {
            assert!(rig.claim(machine, "r1").is_none());
        }
        rig.wait(60_000);
    }
    let escalation = rig.store.escalation(LANE, "r1").unwrap().unwrap();
    assert!(
        !escalation.trusted_only,
        "there is no machine of the center"
    );
    // A second member settles it.
    let second = rig.run_out_of_memory(&other, "r1");
    assert!(
        matches!(second, SubmitOutcome::NeedsReceipt { .. }),
        "{second:?}"
    );
}

#[test]
fn legacy_low_peak_t4_stops_after_one_center_confirmation() {
    let rig = Rig::new();
    let mut a = node(1, T4);
    a.trusted = true;
    a.memory_cap_mb = 12_288;
    let mut b = node(2, T4);
    b.memory_cap_mb = a.memory_cap_mb;
    rig.join(&a);
    rig.join(&b);
    assert!(rig.plan(&[&a]).is_empty());
    rig.leaf("legacy", "env-a");
    let mut ids = HashSet::new();
    for (i, worker) in [&b, &a].into_iter().enumerate() {
        let claimed = rig.claim(worker, "legacy").unwrap();
        let lease = claimed.lease.lease_ref();
        assert!(ids.insert(lease.lease_id.clone()));
        assert_eq!(lease.attempt, 1);
        rig.store
            .start(&lease, &worker.worker_id, 90_000, rig.now())
            .unwrap();
        rig.wait(50_000);
        let held = rig.store.find_lease(&lease.lease_id).unwrap().unwrap();
        assert_eq!(held.memory_cap_mb, 12_288);
        let report = rig
            .scheduler
            .resource_report(
                &held,
                &worker.worker_id,
                worker.trusted,
                &OomReport {
                    trigger: OomTrigger::MemoryMax,
                    peak_rss_mb: 9791,
                    peak_zram_mb: 0,
                    samples: vec![],
                },
            )
            .unwrap();
        let reply = rig
            .store
            .submit(
                Submission {
                    digest: hex::encode(Sha256::digest(&lease.lease_id)),
                    lease,
                    worker_id: worker.worker_id.clone(),
                    report,
                },
                rig.now(),
            )
            .unwrap();
        if i == 0 {
            assert!(matches!(reply.outcome, SubmitOutcome::Escalated { .. }));
            assert!(
                !rig.store
                    .escalation(LANE, "legacy")
                    .unwrap()
                    .unwrap()
                    .trusted_only
            );
            let other = node(3, T4);
            rig.join(&other);
            assert!(rig.plan(&[&other]).is_empty());
            assert_eq!(
                rig.plan(&[&other, &a]),
                [(a.worker_id.clone(), "legacy".into())]
            );
            // An ineligible offer releases the preference immediately,
            // even if this center was eligible on the preceding poll.
            let mut small = a.clone();
            small.memory_cap_mb = 1_024;
            assert_eq!(
                rig.plan(&[&other, &small]),
                [(other.worker_id.clone(), "legacy".into())]
            );
            assert_eq!(
                rig.plan(&[&other, &a]),
                [(a.worker_id.clone(), "legacy".into())]
            );
            rig.wait(HOLD_MS);
            assert_eq!(rig.plan(&[&other]), [(other.worker_id, "legacy".into())]);
        } else {
            assert_eq!(
                reply.outcome,
                SubmitOutcome::NeedsReceipt {
                    outcome: pmev_contract::pm_v1::Outcome::InfraFault,
                    failure_class: pmev_contract::pm_v1::FailureClass::ResourceLimit,
                }
            );
        }
        rig.wait(31_000);
    }
    assert_eq!(ids.len(), 2);
    assert!(rig.claim(&a, "legacy").is_none());
    let job = rig.store.job(LANE, "legacy").unwrap().unwrap();
    assert_eq!((job.attempts, job.oom_escalations), (1, 0));
}
