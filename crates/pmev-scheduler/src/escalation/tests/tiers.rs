#[test]
fn climbs_every_tier_without_spending_attempts_then_ends() {
    let (mut s, mut b) = (leaf(T1), ReportBudget::new());
    assert_eq!(
        s.observe(&mut b, &oom("a", T1, false), true, 0),
        retry(T1, T2, false, true)
    );
    assert_eq!(
        s.observe(&mut b, &oom("b", T2, false), true, 0),
        retry(T2, T3, false, true)
    );
    assert_eq!(
        s.observe(&mut b, &oom("c", T3, false), true, 0),
        retry(T3, T4, false, true)
    );
    assert_eq!(s.escalations(), 3);
    assert_eq!(s.excluded_members(), ["a", "b", "c"]);
    // One untrusted T4 report is not enough; a trusted one is.
    assert_eq!(
        s.observe(&mut b, &oom("d", T4, false), true, 0),
        retry(T3, T4, true, false)
    );
    let end = s.observe(&mut b, &oom("center", T4, true), true, 0);
    assert_eq!(cause(end), Some(TerminalCause::TopTier));
    assert_eq!(Terminal::OUTCOME, Outcome::InfraFault);
    assert_eq!(Terminal::FAILURE_CLASS, FailureClass::ResourceLimit);
}

#[test]
fn saved_state_goes_on_exactly_where_it_stopped() {
    let (mut s, mut b) = (leaf(T3), ReportBudget::new());
    s.observe(&mut b, &oom("a", T3, false), true, 0);
    s.observe(&mut b, &oom("b", T4, false), true, 0);
    let text = s.to_json();
    let mut restored = EscalationState::from_json(&text).unwrap();
    assert_eq!(restored, s);
    assert_eq!(restored.excluded_members(), ["a", "b"]);
    assert!(restored.trusted_only());
    // The first T4 report still counts, so the second member settles it.
    let end = restored.observe(&mut b, &oom("c", T4, false), false, 0);
    assert_eq!(cause(end), Some(TerminalCause::TopTier));
    for bad in [
        String::new(),
        "{}".into(),
        text.replacen('{', "{\"x\":1,", 1),
        text.replace("\"preferred_tier\":4", "\"preferred_tier\":9"),
    ] {
        assert_ne!(bad, text);
        assert_eq!(EscalationState::from_json(&bad), None, "{bad}");
    }
}

#[test]
fn second_independent_member_confirms_the_top_tier() {
    let (mut s, mut b) = (leaf(T4), ReportBudget::new());
    s.observe(&mut b, &oom("a", T4, false), false, 0);
    // The same member on another machine confirms nothing.
    let mut again = oom("a", T4, false);
    again.worker_id = "a2";
    assert_eq!(cause(s.observe(&mut b, &again, false, 0)), None);
    assert_eq!(
        cause(s.observe(&mut b, &oom("b", T4, false), false, 0)),
        Some(TerminalCause::TopTier)
    );
    // While the center can take the job, its result decides.
    let mut s = leaf(T4);
    for member in ["a", "b", "c"] {
        let decision = s.observe(&mut b, &oom(member, T4, false), true, 0);
        assert_eq!(decision, retry(T4, T4, true, false));
    }
    let end = s.observe(&mut b, &oom("center", T4, true), true, 0);
    assert_eq!(cause(end), Some(TerminalCause::TopTier));
}

#[test]
fn escalates_past_the_tier_that_actually_failed() {
    let (mut s, mut b) = (leaf(T1), ReportBudget::new());
    assert_eq!(
        s.observe(&mut b, &oom("a", T3, false), true, 0),
        retry(T1, T4, false, true)
    );
    // T1 is confirmed as too small by a report from T1 and one from above.
    assert_eq!(
        s.observe(&mut b, &oom("b", T1, false), true, 0),
        retry(T2, T4, false, false)
    );
    assert_eq!(
        s.observe(&mut b, &oom("c", T1, false), true, 0),
        Decision::Stale
    );
    assert_eq!((s.min_tier(), s.preferred_tier()), (T2, T4));
    assert_eq!(s.escalations(), 1);
}

/// Decision D35: otherwise one false report would keep a job from every smaller node.
#[test]
fn only_a_second_member_or_the_center_raises_the_smallest_tier() {
    let mut b = ReportBudget::new();
    for central in [true, false] {
        let mut s = leaf(T2);
        let first = s.observe(&mut b, &oom("a", T2, false), central, 0);
        assert_eq!(first, retry(T2, T3, false, true));
        let again = s.observe(&mut b, &oom("A", T2, false), central, 0);
        assert_eq!(again, retry(T2, T3, false, false));
        let second = s.observe(&mut b, &oom("b", T2, false), central, 0);
        assert_eq!(second, retry(T3, T3, false, false));
        assert_eq!(s.escalations(), 1);
    }
    let center = leaf(T2).observe(&mut b, &oom("center", T2, true), true, 0);
    assert_eq!(center, retry(T3, T3, false, true));
    // A report that does not add up confirms nothing.
    let mut s = leaf(T2);
    s.observe(&mut b, &oom("c", T2, false), false, 0);
    let bad = ResourceReport {
        peak_bytes: 0,
        ..oom("d", T2, false)
    };
    let decision = s.observe(&mut b, &bad, false, 0);
    assert_eq!(decision, retry(T2, T3, false, false));
}

#[test]
fn t1_needs_two_full_leases_to_rule_out_the_whole_tier() {
    for (first, second) in [
        (3_072, 4_096),
        (4_096, 3_072),
        (4_096, 4_096),
        (7_167, 8_188),
    ] {
        let (mut s, mut b) = (leaf(T1), ReportBudget::new());
        let mut a = t1_oom("a", first);
        a.peak_bytes = u64::MAX; // The reported peak never sets the floor.
        assert_eq!(s.observe(&mut b, &a, true, 0), retry(T1, T2, false, true));
        let decision = s.observe(&mut b, &t1_oom("b", second), true, 0);
        assert_eq!(
            decision,
            Decision::Retry {
                attempt: 2,
                min_tier: T1,
                min_offer_mb: first.min(second) + 1,
                preferred_tier: T2,
                trusted_only: false,
                escalated: false,
            }
        );
    }

    let (mut s, mut b) = (leaf(T1), ReportBudget::new());
    s.observe(&mut b, &t1_oom("a", 4_096), false, 0);
    s.observe(&mut b, &t1_oom("b", 7_168), false, 0);
    assert_eq!(s.min_tier(), T1);
    let full = s.observe(&mut b, &t1_oom("c", 8_188), false, 0);
    assert_eq!(full, retry(T2, T2, false, false));
    assert_eq!(s.escalations(), 1);
    assert_eq!(
        s.observe(&mut b, &t1_oom("d", 4_096), false, 0),
        Decision::Stale
    );
}

#[test]
fn small_leases_on_any_tier_only_confirm_an_offer_floor() {
    for small in MemoryTier::ALL {
        for other in MemoryTier::ALL {
            for reverse in [false, true] {
                let (mut s, mut b) = (leaf(T1), ReportBudget::new());
                let mut reports = [
                    ResourceReport {
                        worker_tier: small,
                        ..t1_oom("small", 4_096)
                    },
                    oom("other", other, false),
                ];
                if reverse {
                    reports.reverse();
                }
                let first = s.observe(&mut b, &reports[0], false, 0);
                assert!(matches!(
                    first,
                    Decision::Retry {
                        min_offer_mb: 0,
                        ..
                    }
                ));
                let mut restored = EscalationState::from_json(&s.to_json()).unwrap();
                let second = restored.observe(&mut b, &reports[1], false, 1);
                assert!(
                    matches!(
                        second,
                        Decision::Retry {
                            min_tier: T1,
                            min_offer_mb: 4_097,
                            attempt: 2,
                            ..
                        }
                    ),
                    "{reports:?}: {second:?}"
                );
            }
        }
    }
}

#[test]
fn a_later_lease_must_itself_support_the_change() {
    for tier in [T1, T2, T3] {
        let (mut s, mut b) = (leaf(T1), ReportBudget::new());
        s.observe(&mut b, &oom("a", tier, false), false, 0);
        s.observe(&mut b, &oom("b", T4, false), false, 1);
        // The store cannot apply the old pair's tier jump to a smaller lease.
        let small = s.observe(&mut b, &t1_oom("c", 4_096), false, 2);
        assert!(matches!(
            small,
            Decision::Retry {
                min_tier: T1,
                min_offer_mb: 4_097,
                ..
            }
        ));
        let full = s.observe(&mut b, &oom("d", T1, false), false, 3);
        assert_eq!(full, retry(T2, tier.next().unwrap(), false, false));
    }
}

#[test]
fn a_small_top_tier_report_does_not_end_a_job() {
    let small = |member, trusted| ResourceReport {
        worker_tier: T4,
        trusted,
        ..t1_oom(member, 4_096)
    };
    let (mut s, mut b) = (leaf(T4), ReportBudget::new());
    for r in [small("a", false), small("b", false), small("center", true)] {
        let d = s.observe(&mut b, &r, false, 0);
        assert!(matches!(d, Decision::Retry { min_tier: T4, .. }));
    }
    let first = s.observe(&mut b, &oom("c", T4, false), false, 1);
    assert!(matches!(first, Decision::Retry { .. }));
    let second = s.observe(&mut b, &oom("d", T4, false), false, 2);
    assert_eq!(cause(second), Some(TerminalCause::TopTier));
}

#[test]
fn a_small_t1_center_lease_raises_only_the_floor() {
    let (mut s, mut b) = (leaf(T1), ReportBudget::new());
    s.restrict_to_trusted();
    let center = |mb| ResourceReport {
        trusted: true,
        ..t1_oom("center", mb)
    };
    assert_eq!(
        s.observe(&mut b, &center(4_096), true, 0),
        Decision::Retry {
            attempt: 2,
            min_tier: T1,
            min_offer_mb: 4_097,
            preferred_tier: T2,
            trusted_only: true,
            escalated: true,
        }
    );
    assert_eq!(
        s.observe(&mut b, &center(7_168), true, 0),
        retry(T2, T2, true, false)
    );
    assert!(s.excluded_members().is_empty());
}

#[test]
fn only_independent_believed_memory_reports_can_raise_the_t1_floor() {
    let (mut s, mut b) = (leaf(T1), ReportBudget::new());
    for _ in 0..REPORT_QUOTA {
        assert!(b.spend("spent", 0));
    }
    let mut bad = t1_oom("bad", 4_096);
    bad.peak_bytes = 0;
    let mut runaway = t1_oom("runaway", 4_096);
    runaway.evidence = ResourceEvidence::FileSizeCap {
        written_bytes: 2 * GIB,
    };
    for r in [bad, runaway, t1_oom("spent", 4_096)] {
        assert_eq!(s.observe(&mut b, &r, false, 0), retry(T1, T1, false, false));
    }
    let a = t1_oom("a", 4_096);
    assert_eq!(s.observe(&mut b, &a, false, 0), retry(T1, T2, false, true));
    let twin = ResourceReport {
        worker_id: "twin",
        member_id: "A",
        ..a
    };
    assert_eq!(
        s.observe(&mut b, &twin, false, 0),
        retry(T1, T2, false, false)
    );
}
