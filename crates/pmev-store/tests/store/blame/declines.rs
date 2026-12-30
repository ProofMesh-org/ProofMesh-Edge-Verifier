/// Decision D35. Two machines of one member used to take turns for ever.
#[test]
fn a_member_cannot_hoard_a_job_it_never_starts() {
    let f = Fixture::new();
    add_worker(&f, "a2", "MEMBER-A");
    f.enqueue("r");
    f.claim("a", T0);
    f.store.reap_expired(T0 + TTL, 10).unwrap();
    // Once may be an accident of one machine.
    let none = MemberFaults::default();
    assert_eq!(f.store.member_faults("member-a", 0), Ok(none));
    assert_eq!(f.try_claim("a", T0 + TTL), None);
    f.claim("a2", T0 + TTL);
    let now = T0 + 2 * TTL;
    f.store.reap_expired(now, 10).unwrap();
    let f = f.reopen();
    for worker in ["a", "a2"] {
        assert_eq!(f.try_claim(worker, now + MEMBER_BACKOFF - 1), None);
    }
    let waiting = f.store.waiting_jobs(LANE, None, 10, now).unwrap();
    assert_eq!(waiting[0].spent_members, ["MEMBER-A"]);
    let once = MemberFaults { runs: 1, faults: 1 };
    assert_eq!(f.store.member_faults("member-a", now), Ok(once));
    assert_eq!(f.store.member_faults("member-a", now + 1), Ok(none));
    assert_eq!(state(&f, "r"), (JobState::Queued, 0));
    // Its first real fault still costs an attempt, and others are not affected.
    let lease = f.run("a", now + MEMBER_BACKOFF);
    f.submit(&lease, fault(), now + MEMBER_BACKOFF).unwrap();
    assert_eq!(state(&f, "r"), (JobState::Queued, 1));
    f.run("b", now + MEMBER_BACKOFF);
}

/// The attack of the review: the machines of one member are always first in line, every
/// minute for a day, and never start anything.
#[test]
fn an_honest_node_gets_its_turn_among_hoarders() {
    let f = Fixture::new();
    add_worker(&f, "a2", "MEMBER-A");
    f.enqueue("r");
    for minute in 0..25 * 60 {
        let now = T0 + minute * 60_000;
        f.store.reap_expired(now, 10).unwrap();
        for hoarder in ["a", "a2"] {
            f.try_claim(hoarder, now);
        }
        if f.try_claim("b", now).is_some() {
            assert_eq!(minute, 2, "after one lease of each machine");
            return;
        }
    }
    panic!("the honest node never got the job");
}

/// The same attack without waiting for the expiry: hand the job back just before the
/// next round. The attacker is always first in line.
#[test]
fn declining_is_no_way_around_the_hoarding_rule() {
    let f = Fixture::new();
    add_worker(&f, "a2", "MEMBER-A");
    f.enqueue("r");
    let mut turns = 0;
    for round in 0..4_500 {
        let now = T0 + round * 20_000;
        let claimed = ["a", "a2"].iter().find_map(|w| f.try_claim(w, now));
        if f.try_claim("b", now).is_some() {
            break;
        }
        let lease = claimed.expect("somebody has the job").lease;
        turns += 1;
        f.store
            .decline(&lease.lease_ref(), &lease.worker_id, Some(0), now + 19_999)
            .unwrap();
    }
    assert_eq!(turns, 2, "then the honest node gets it");
    let once = MemberFaults { runs: 1, faults: 1 };
    assert_eq!(f.store.member_faults("member-a", 0), Ok(once));
}

#[test]
fn expiry_and_decline_count_together() {
    for expire_first in [true, false] {
        let f = Fixture::new();
        add_worker(&f, "a2", "MEMBER-A");
        f.enqueue("r");
        let mut now = T0;
        for (worker, expires) in [("a", expire_first), ("a2", !expire_first)] {
            let lease = f.claim(worker, now);
            if expires {
                now += TTL;
                f.store.reap_expired(now, 10).unwrap();
            } else {
                f.store
                    .decline(&lease.lease_ref(), worker, Some(0), now)
                    .unwrap();
            }
        }
        let f = f.reopen();
        for worker in ["a", "a2"] {
            assert_eq!(f.try_claim(worker, now + MEMBER_BACKOFF - 1), None);
        }
        let once = MemberFaults { runs: 1, faults: 1 };
        assert_eq!(f.store.member_faults("member-a", 0), Ok(once));
        assert_eq!(state(&f, "r"), (JobState::Queued, 0));
        f.claim("a2", now + MEMBER_BACKOFF);
    }
}

#[test]
fn an_occasional_decline_costs_nothing() {
    let f = Fixture::new();
    add_worker(&f, "a2", "MEMBER-A");
    for id in ["r1", "r2", "r3"] {
        f.enqueue(id);
        let lease = f.claim("a", T0);
        assert_eq!(lease.request_id, id);
        f.store
            .decline(&lease.lease_ref(), "a", Some(0), T0)
            .unwrap();
        // Once per job: the member keeps its turn, on this machine as well.
        assert_eq!(f.run("a", T0).attempt, 1);
    }
    let none = MemberFaults { runs: 3, faults: 0 };
    assert_eq!(f.store.member_faults("member-a", 0), Ok(none));
}

#[test]
fn what_the_center_takes_back_is_not_held_against_the_member() {
    let f = Fixture::new();
    f.enqueue("r");
    for round in 0..5 {
        let lease = f.claim("a", T0 + round).lease_ref();
        f.store.give_back(&lease, "a", 1, T0 + round).unwrap();
        f.store.give_back(&lease, "a", 1, T0 + round).unwrap();
        assert_eq!(f.try_claim("a", T0 + round), None, "a short rest");
    }
    let lease = f.claim("a", T0 + 5).lease_ref();
    f.store.postpone(&lease, "a", 1, T0 + 5).unwrap();
    // None of these is the first decline of the member.
    let lease = f.claim("a", T0 + 6).lease_ref();
    f.store.decline(&lease, "a", Some(0), T0 + 6).unwrap();
    let none = MemberFaults::default();
    assert_eq!(f.store.member_faults("member-a", 0), Ok(none));
    f.store
        .start(&f.claim("a", T0 + 6).lease_ref(), "a", TTL, T0 + 6)
        .unwrap();
    stale(f.store.give_back(&lease, "b", 1, T0 + 6));
}

/// A worker that can never run the job stays away after the member is allowed back.
#[test]
fn a_second_decline_for_good_binds_the_worker_for_good() {
    let f = Fixture::new();
    add_worker(&f, "a2", "MEMBER-A");
    f.enqueue("r");
    for worker in ["a", "a2"] {
        let lease = f.claim(worker, T0).lease_ref();
        f.store.decline(&lease, worker, None, T0).unwrap();
    }
    add_worker(&f, "a3", "MEMBER-A");
    assert_eq!(f.try_claim("a3", T0 + MEMBER_BACKOFF - 1), None);
    for worker in ["a", "a2"] {
        assert_eq!(f.try_claim(worker, T0 + 1_000 * MEMBER_BACKOFF), None);
    }
    f.claim("a3", T0 + MEMBER_BACKOFF);
}
