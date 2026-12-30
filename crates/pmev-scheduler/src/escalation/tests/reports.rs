#[test]
fn one_member_moves_a_job_at_most_one_tier() {
    let (mut s, mut b) = (leaf(T1), ReportBudget::new());
    s.observe(&mut b, &oom("evil", T1, false), true, 0);
    for _ in 0..5 {
        s.observe(&mut b, &oom("evil", T2, false), true, 0);
    }
    assert_eq!((s.min_tier(), s.preferred_tier()), (T1, T2));
    assert_eq!(s.escalations(), 1);
    assert!(s.trusted_only());
}

#[test]
fn member_quota_limits_false_reports_across_jobs() {
    let mut b = ReportBudget::new();
    let mut raised = |now| {
        let mut s = EscalationState::new(EscalationPolicy::leaf(now), T1, 0);
        s.observe(&mut b, &oom("evil", T1, false), true, now) == retry(T1, T2, false, true)
    };
    assert_eq!((0..50).filter(|_| raised(0)).count(), REPORT_QUOTA);
    assert!(!raised(REPORT_WINDOW_MS - 1));
    assert!(raised(REPORT_WINDOW_MS));
    // Another member and a trusted node are unaffected.
    for (r, min_tier) in [(oom("good", T1, false), T1), (oom("evil", T1, true), T2)] {
        assert_eq!(
            leaf(T1).observe(&mut b, &r, true, 0),
            retry(min_tier, T2, false, true)
        );
    }
}

#[test]
fn inconsistent_reports_do_not_escalate() {
    let stall = |stalled_percent, duration_ms| ResourceEvidence::PressureStall {
        stalled_percent,
        duration_ms,
    };
    let cases = [
        (ResourceEvidence::MemoryCap, 0, 8 * GIB),
        (ResourceEvidence::MemoryCap, u64::MAX, 0),
        (stall(19, 60_000), 8 * GIB, 8 * GIB),
        (stall(101, 60_000), 8 * GIB, 8 * GIB),
        (stall(50, 59_999), 8 * GIB, 8 * GIB),
        (stall(50, 60_000), GIB, 8 * GIB),
    ];
    for (evidence, peak_bytes, limit_bytes) in cases {
        let report = ResourceReport {
            evidence,
            peak_bytes,
            limit_bytes,
            ..oom("a", T1, false)
        };
        let decision = leaf(T1).observe(&mut ReportBudget::new(), &report, true, 0);
        assert_eq!(decision, retry(T1, T1, false, false), "{evidence:?}");
    }
    let report = ResourceReport {
        evidence: stall(20, 60_000),
        peak_bytes: 4 * GIB,
        ..oom("a", T1, false)
    };
    let decision = leaf(T1).observe(&mut ReportBudget::new(), &report, true, 0);
    assert_eq!(decision, retry(T1, T2, false, true));
}

#[test]
fn low_peak_memory_max_requests_one_center_check_without_proving_oom() {
    let mut budget = ReportBudget::new();
    let edge = ResourceReport {
        peak_bytes: 9791 * MIB,
        limit_bytes: 12288 * MIB,
        ..oom("edge", T4, false)
    };
    let center = ResourceReport {
        trusted: true,
        member_id: "center",
        worker_id: "center",
        ..edge
    };
    assert!(edge.low_peak_memory());
    let mut s = leaf(T4);
    assert_eq!(
        s.preview(&budget, &edge, true, 0),
        (retry(T4, T4, false, false), false)
    );
    assert_eq!(s.excluded_members(), ["edge"]);
    let mut restored = EscalationState::from_json(&s.to_json()).unwrap();
    assert_eq!(
        cause(restored.observe(&mut budget, &center, true, 1)),
        Some(TerminalCause::Unverifiable)
    );
    assert_eq!(restored.escalations(), 0);

    // The first center verdict also decides at T4 even without a live
    // center in the scheduler snapshot. An edge alone never does.
    let mut offline = leaf(T4);
    assert_eq!(
        offline.observe(&mut budget, &edge, false, 0),
        retry(T4, T4, false, false)
    );
    assert_eq!(
        cause(leaf(T4).observe(&mut budget, &center, false, 0)),
        Some(TerminalCause::Unverifiable)
    );

    // Actual center OOM still promotes, even after a suspect edge report.
    let suspect = ResourceReport {
        worker_tier: T1,
        ..edge
    };
    for restricted in [false, true] {
        let mut lower = leaf(T1);
        if restricted {
            lower.restrict_to_trusted();
        }
        assert_eq!(
            lower.observe(&mut budget, &suspect, true, 0),
            retry(T1, T1, restricted, false)
        );
        assert_eq!(
            lower.observe(&mut budget, &oom("center", T1, true), true, 1),
            retry(T2, T2, restricted, true)
        );
    }
}

#[test]
fn unbelieved_reports_lead_to_trusted_nodes_and_an_end() {
    let (mut s, mut b) = (leaf(T1), ReportBudget::new());
    let bad = |member, trusted| ResourceReport {
        peak_bytes: 0,
        ..oom(member, T1, trusted)
    };
    assert_eq!(
        s.observe(&mut b, &bad("a", false), true, 0),
        retry(T1, T1, false, false)
    );
    assert_eq!(
        s.observe(&mut b, &bad("b", false), true, 0),
        retry(T1, T1, false, false)
    );
    assert_eq!(
        s.observe(&mut b, &bad("c", false), true, 0),
        retry(T1, T1, true, false)
    );
    assert_eq!(
        cause(s.observe(&mut b, &bad("center", true), true, 0)),
        Some(TerminalCause::Unverifiable)
    );
}

#[test]
fn runaway_is_a_resource_limit_after_confirmation() {
    for evidence in [
        ResourceEvidence::RssSlope {
            bytes_per_second: 3 * GIB,
        },
        ResourceEvidence::FileSizeCap {
            written_bytes: 2 * GIB,
        },
    ] {
        let (mut s, mut b) = (leaf(T1), ReportBudget::new());
        let report = |member, trusted| ResourceReport {
            evidence,
            ..oom(member, T1, trusted)
        };
        assert_eq!(
            s.observe(&mut b, &report("a", false), true, 0),
            retry(T1, T1, true, false)
        );
        assert_eq!(
            cause(s.observe(&mut b, &report("center", true), true, 0)),
            Some(TerminalCause::Runaway)
        );
    }
}

#[test]
fn glue_never_climbs_and_one_untrusted_report_cannot_end_it() {
    let mut s = EscalationState::new(EscalationPolicy::glue(0), T1, 0);
    let mut b = ReportBudget::new();
    assert_eq!(
        s.observe(&mut b, &oom("a", T1, false), true, 1_000),
        retry(T1, T1, true, false)
    );
    assert_eq!(
        cause(s.observe(&mut b, &oom("center", T1, true), true, 2_000)),
        Some(TerminalCause::EscalationNotAllowed)
    );
    assert_eq!(s.escalations(), 0);
}

#[test]
fn without_central_nodes_a_second_member_decides_and_no_job_is_reserved() {
    let mut b = ReportBudget::new();
    let policy = EscalationPolicy::leaf(0);
    let mut s = EscalationState::new(policy, T4, 0);
    let first = s.observe(&mut b, &oom("a", T4, false), false, 0);
    assert_eq!(first, retry(T4, T4, false, false));
    let end = s.observe(&mut b, &oom("b", T4, false), false, 0);
    assert_eq!(cause(end), Some(TerminalCause::TopTier));

    // Runaway growth and glue checks fail alike on every tier.
    let runaway = |member, tier| ResourceReport {
        evidence: ResourceEvidence::RssSlope {
            bytes_per_second: 3 * GIB,
        },
        ..oom(member, tier, false)
    };
    let mut s = EscalationState::new(policy, T1, 0);
    let first = s.observe(&mut b, &runaway("a", T1), false, 0);
    assert_eq!(first, retry(T1, T1, false, false));
    let end = s.observe(&mut b, &runaway("b", T3), false, 0);
    assert_eq!(cause(end), Some(TerminalCause::Runaway));
    let mut s = EscalationState::new(EscalationPolicy::glue(0), T1, 0);
    let first = s.observe(&mut b, &oom("a", T1, false), false, 0);
    assert_eq!(first, retry(T1, T1, false, false));
    let end = s.observe(&mut b, &oom("b", T2, false), false, 0);
    assert_eq!(cause(end), Some(TerminalCause::EscalationNotAllowed));

    // However many members send reports that do not add up, the job stays open.
    let bad = |member| ResourceReport {
        peak_bytes: 0,
        ..oom(member, T1, false)
    };
    let mut s = EscalationState::new(policy, T1, 0);
    for member in ["a", "a", "a", "b", "c", "d"] {
        let decision = s.observe(&mut b, &bad(member), false, 0);
        assert_eq!(decision, retry(T1, T1, false, false));
    }
    // A lower tier's report does not confirm one on the largest.
    let mut s = EscalationState::new(policy, T3, 0);
    s.observe(&mut b, &oom("d", T3, false), false, 0);
    let decision = s.observe(&mut b, &oom("e", T4, false), false, 0);
    assert_eq!(decision, retry(T3, T4, false, false));
}

#[test]
fn the_time_budget_ends_the_chain() {
    let policy = EscalationPolicy::leaf(1_000);
    let last_start = policy.deadline_ms - policy.min_run_ms;
    let mut b = ReportBudget::new();
    let central = oom("center", T1, true);
    let new = || EscalationState::new(policy, T1, 0);
    assert_eq!(
        new().observe(&mut b, &central, true, last_start),
        retry(T2, T2, false, true)
    );
    assert_eq!(
        cause(new().observe(&mut b, &central, true, last_start + 1)),
        Some(TerminalCause::DeadlineExceeded)
    );
    // Members do not end the job this way, however late they report.
    let mut s = new();
    assert_eq!(
        s.observe(&mut b, &oom("a", T1, false), false, u64::MAX),
        retry(T1, T2, false, true)
    );
    assert_eq!(
        s.observe(&mut b, &oom("b", T2, false), false, u64::MAX),
        retry(T2, T3, false, true)
    );
}

#[test]
fn only_a_clear_trusted_run_contradicts_a_report() {
    let (mut s, mut b) = (leaf(T1), ReportBudget::new());
    s.observe(&mut b, &oom("a", T1, false), true, 0);
    assert!(s.contradicted_by(false, GIB).is_empty());
    assert!(s.contradicted_by(true, 4 * GIB + 1).is_empty());
    assert!(s.contradicted_by(true, 0).is_empty());
    assert_eq!(s.contradicted_by(true, 4 * GIB), ["a"]);
}
