/// D33 anti-timeout-spoofing redline:
/// 1. Honest untrusted wall-clock timeouts (>= 90% of `timeout_secs`) are NOT blamed while
///    awaiting center confirmation or after the center confirms `infra_fault/timeout`.
/// 2. Early/instant spoofed timeouts (< 90% elapsed) ARE blamed immediately.
/// 3. Patient spoofed timeouts (full 180s elapsed on an easy proof) ARE blamed the instant
///    the trusted center proves (`passed`) or refutes (`failed`) the job.
/// 4. Silent/expired leases (`lease_state = 'expired'`) remain blamed.
#[test]
fn d33_excludes_honest_timeouts_but_blames_spoofers_and_silence() {
    let f = Fixture::new();
    let timed_job = |id: &str| {
        let mut j = job(id, FORMAL);
        j.schedule.timeout_secs = 30; // 90% wall-clock threshold = 27s < TTL (60s)
        j
    };

    // Case 1 & 2: Honest 30s wall-clock timeout by member-a -> pending, then confirmed by trusted b.
    f.store.enqueue(timed_job("honest-to"), T0).unwrap();
    let l1 = f.run("a", T0);
    f.submit(&l1, timeout_fault(), T0 + 30_000).unwrap();
    assert_eq!(
        f.store.member_faults("member-a", 0),
        Ok(MemberFaults { runs: 1, faults: 0 }),
        "honest pending wall-clock timeout must not trigger D33"
    );
    assert_eq!(
        f.store.member_fault_status("member-a", 0, 1),
        Ok(MemberFaultStatus {
            faults: None,
            unconfirmed_timeouts: 1,
        }),
        "pending honest timeout consumes one unconfirmed-timeout slot until center confirms"
    );
    let c1 = f.run_trusted("b", T0 + 30_000);
    f.submit(&c1, timeout_fault(), T0 + 60_000).unwrap();
    f.settle(
        &c1,
        Outcome::InfraFault,
        Some(FailureClass::Timeout),
        T0 + 60_000,
    )
    .unwrap();
    assert_eq!(
        f.store.member_faults("member-a", 0),
        Ok(MemberFaults { runs: 1, faults: 0 }),
        "confirmed workload timeout must not trigger D33"
    );
    assert_eq!(
        f.store.member_fault_status("member-a", 0, 1),
        Ok(MemberFaultStatus {
            faults: None,
            unconfirmed_timeouts: 0,
        }),
        "confirmed workload timeout releases the member's unconfirmed-timeout slot"
    );

    // Case 3: Malicious early spoofer (member-c reports Timeout after 5s < 90% of 30s).
    f.store.enqueue(timed_job("early-spoof"), T0).unwrap();
    let s1 = f.run("c", T0);
    f.submit(&s1, timeout_fault(), T0 + 5_000).unwrap();
    assert_eq!(
        f.store.member_faults("member-c", 0),
        Ok(MemberFaults { runs: 1, faults: 1 }),
        "early spoofed timeout must be blamed immediately even while pending"
    );
    assert_eq!(
        f.store.member_fault_status("member-c", 0, 1),
        Ok(MemberFaultStatus {
            faults: Some(MemberFaults { runs: 1, faults: 1 }),
            unconfirmed_timeouts: 0,
        })
    );

    // Case 4: Patient malicious spoofer (member-d waits full 30s, lies on an easy job).
    f.store.enqueue(timed_job("patient-spoof"), T0).unwrap();
    let p1 = f.run("d", T0);
    f.submit(&p1, timeout_fault(), T0 + 30_000).unwrap();
    assert_eq!(
        f.store.member_faults("member-d", 0),
        Ok(MemberFaults { runs: 1, faults: 0 }),
        "pending until trusted confirmation"
    );
    assert_eq!(
        f.store.member_fault_status("member-d", 0, 5),
        Ok(MemberFaultStatus {
            faults: None,
            unconfirmed_timeouts: 1,
        }),
        "pending wall-clock timeout counts toward the R1 unconfirmed-timeout cap"
    );
    // Drain Case 3's queued `early-spoof` if it precedes `patient-spoof` in priority-30 FIFO.
    let mut c2 = f.run_trusted("b", T0 + 30_000);
    if c2.request_id == "early-spoof" {
        f.submit(&c2, kproof(), T0 + 35_000).unwrap();
        f.settle(&c2, Outcome::Passed, None, T0 + 35_000).unwrap();
        c2 = f.run_trusted("b", T0 + 35_000);
    }
    assert_eq!(c2.request_id, "patient-spoof");
    f.submit(&c2, kproof(), T0 + 40_000).unwrap();
    f.settle(&c2, Outcome::Passed, None, T0 + 40_000).unwrap();
    assert_eq!(
        f.store.member_faults("member-d", 0),
        Ok(MemberFaults { runs: 1, faults: 1 }),
        "disproved patient timeout spoof MUST be charged once center passes the job"
    );
    assert_eq!(
        f.store.member_fault_status("member-d", 0, 1),
        Ok(MemberFaultStatus {
            faults: Some(MemberFaults { runs: 1, faults: 1 }),
            unconfirmed_timeouts: 0,
        }),
        "disproved spoof moves from unconfirmed_timeouts to countable faults"
    );
}

/// Wave 12 RT-2 regression:
/// 1. 1st and 2nd unstarted expiries across distinct jobs (honest transient network blips)
///    must NOT mark `hoarded = 1` or charge faults.
/// 2. 3rd cross-`job_id` unstarted expiry within 1h marks `hoarded = 1`, charging D33 via
///    existing `idx_leases_hoarded` (0 DDL, 0 SCAN).
/// 3. Restarting `Store` does NOT reset an active hoarder's 1h probation: the 4th distinct
///    unstarted expiry immediately marks `hoarded = 1` via `USING INDEX idx_leases_hoarded`.
/// 4. Honest worker with 1 unstarted blip + 1 wall-clock confirmed timeout stays at 0 faults.
#[test]
fn cross_job_unstarted_expiries_trigger_hoarded_without_punishing_single_blip() {
    fn claim_named(f: &Fixture, worker: &str, request_id: &str, now: u64) -> JobLease {
        let named = ClaimFilter {
            request_id: Some(request_id.into()),
            ..filter(worker)
        };
        f.store.claim(named, now).unwrap().expect("named job").lease
    }
    fn run_named(
        f: &Fixture,
        worker: &str,
        request_id: &str,
        is_trusted: bool,
        now: u64,
    ) -> JobLease {
        let base = if is_trusted {
            trusted(worker)
        } else {
            filter(worker)
        };
        let named = ClaimFilter {
            request_id: Some(request_id.into()),
            ..base
        };
        let lease = f.store.claim(named, now).unwrap().expect("named job").lease;
        f.store.start(&lease.lease_ref(), worker, TTL, now).unwrap();
        lease
    }

    let f = Fixture::new();

    // 1st distinct job unstarted expiry -> honest blip tolerance (0 hoards, 0 faults).
    f.enqueue("rt2-0");
    let l0 = claim_named(&f, "a", "rt2-0", T0);
    assert_eq!(l0.request_id, "rt2-0");
    let t1 = T0 + TTL;
    assert_eq!(f.store.reap_expired(t1, 10).unwrap().requeued.len(), 1);
    assert_eq!(
        f.store.member_fault_status("member-a", T0, 1),
        Ok(MemberFaultStatus {
            faults: None,
            unconfirmed_timeouts: 0,
        }),
        "1st unstarted blip must not be charged"
    );

    // 2nd distinct job unstarted expiry -> still tolerated (0 hoards, 0 faults).
    f.enqueue("rt2-1");
    let l1 = claim_named(&f, "a", "rt2-1", t1 + 100);
    assert_eq!(l1.request_id, "rt2-1");
    let t2 = t1 + 100 + TTL;
    assert_eq!(f.store.reap_expired(t2, 10).unwrap().requeued.len(), 1);
    assert_eq!(
        f.store.member_fault_status("member-a", T0, 1),
        Ok(MemberFaultStatus {
            faults: None,
            unconfirmed_timeouts: 0,
        }),
        "2nd unstarted blip within 1h must still not be charged"
    );

    // 3rd distinct job unstarted expiry within 1h -> cross-job hoarding trips `hoarded = 1`!
    f.enqueue("rt2-2");
    let l2 = claim_named(&f, "a", "rt2-2", t2 + 100);
    assert_eq!(l2.request_id, "rt2-2");
    let t3 = t2 + 100 + TTL;
    assert_eq!(f.store.reap_expired(t3, 10).unwrap().requeued.len(), 1);
    assert_eq!(
        f.store.member_fault_status("member-a", T0, 1),
        Ok(MemberFaultStatus {
            faults: Some(MemberFaults { runs: 1, faults: 1 }),
            unconfirmed_timeouts: 0,
        }),
        "3rd cross-job unstarted expiry within 1h MUST mark hoarded=1"
    );

    // Restart Store: in-memory WriterCtx resets, but `idx_leases_hoarded` persists probation!
    let f = f.reopen();
    f.enqueue("rt2-3");
    let l3 = claim_named(&f, "a", "rt2-3", t3 + 100);
    assert_eq!(l3.request_id, "rt2-3");
    let t4 = t3 + 100 + TTL;
    assert_eq!(f.store.reap_expired(t4, 10).unwrap().requeued.len(), 1);
    assert_eq!(
        f.store.member_fault_status("member-a", T0, 1),
        Ok(MemberFaultStatus {
            faults: Some(MemberFaults { runs: 2, faults: 2 }),
            unconfirmed_timeouts: 0,
        }),
        "post-restart 4th cross-job unstarted expiry MUST remain hoarded via idx_leases_hoarded"
    );

    // Verify zero full-table scan on the restart-persistence probe via SQLite EXPLAIN QUERY PLAN.
    let conn = f.sql();
    let mut stmt = conn
        .prepare(
            "EXPLAIN QUERY PLAN
             SELECT EXISTS (
                 SELECT 1 FROM job_leases
                 WHERE hoarded
                   AND member_id = ?1 COLLATE NOCASE
                   AND released_at_ms >= ?2
             )",
        )
        .unwrap();
    let plan: Vec<String> = stmt
        .query_map(rusqlite::params!["member-a", T0 as i64], |r| r.get(3))
        .unwrap()
        .map(std::result::Result::unwrap)
        .collect();
    let joined = plan.join(" | ");
    assert!(
        joined.contains("idx_leases_hoarded"),
        "RT-2 probe must use partial index idx_leases_hoarded, got: {joined}"
    );
    assert!(
        !joined.contains("SCAN job_leases"),
        "RT-2 probe must never full-scan job_leases, got: {joined}"
    );

    // Honest worker `c` (`member-c`): 1 single unstarted blip + 1 honest wall-clock confirmed
    // timeout stays at strictly 0 countable faults.
    f.enqueue("honest-blip");
    let _hc = claim_named(&f, "c", "honest-blip", t4 + 100);
    let t5 = t4 + 100 + TTL;
    f.store.reap_expired(t5, 10).unwrap();
    let mut to_job = job("honest-to-w12", FORMAL);
    to_job.schedule.timeout_secs = 30;
    f.store.enqueue(to_job, t5).unwrap();
    let hto = run_named(&f, "c", "honest-to-w12", false, t5 + 100);
    f.submit(&hto, timeout_fault(), t5 + 30_100).unwrap();
    let c_confirm = run_named(&f, "b", "honest-to-w12", true, t5 + 30_200);
    f.submit(&c_confirm, timeout_fault(), t5 + 60_200).unwrap();
    f.settle(
        &c_confirm,
        Outcome::InfraFault,
        Some(FailureClass::Timeout),
        t5 + 60_200,
    )
    .unwrap();
    assert_eq!(
        f.store.member_fault_status("member-c", T0, 1),
        Ok(MemberFaultStatus {
            faults: None,
            unconfirmed_timeouts: 0,
        }),
        "honest member with 1 transient blip + 1 confirmed timeout must have 0 faults"
    );
}
