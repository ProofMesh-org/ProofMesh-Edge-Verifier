use super::comparison::{
    compare_replies, compare_verdicts, decode_mac, effective_category, EffectiveCategory, Reply,
    PASSED, REJECTED,
};
use super::journal::Journal;
use super::relay::Endpoint;
use super::report::effective_report_category;
use super::{Class, Report, StrictGateReason};

fn reply(status: u16, code: &str) -> Reply {
    Reply {
        status,
        code: code.into(),
        accepted: status == 200,
    }
}

#[test]
fn only_a_changed_decision_is_a_divergence() {
    use Class::*;
    for (primary, candidate, finding) in [
        ("passed", "passed", (Match, "verdict")),
        ("rejected", "rejected", (Match, "verdict")),
        ("fault:timeout", "fault:timeout", (Match, "verdict")),
        ("rejected", "passed", (Divergence, "candidate_accepts")),
        ("passed", "rejected", (Divergence, "candidate_rejects")),
        (
            "passed",
            "fault:timeout",
            (Divergence, "candidate_undecided"),
        ),
        ("rejected", "exhausted", (Divergence, "candidate_undecided")),
        ("passed", "not_run", (Divergence, "candidate_undecided")),
        (
            "fault:resource_limit",
            "passed",
            (Expected, "primary_undecided"),
        ),
        ("not_run", "rejected", (Expected, "primary_undecided")),
        ("fault:timeout", "exhausted", (Expected, "fault_kind")),
    ] {
        assert_eq!(
            compare_verdicts(primary, candidate),
            finding,
            "{primary} {candidate}"
        );
    }
}

#[test]
fn strict_classification_never_counts_faults_or_missing_verdicts_as_agreement() {
    use EffectiveCategory::*;
    for _ in 0..1_000 {
        assert_eq!(
            effective_category("fault:timeout", "fault:timeout"),
            CommonFault
        );
        assert_eq!(effective_category("not_run", "not_run"), CommonFault);
        assert_eq!(effective_category("not_run", PASSED), SingleSidedNoVerdict);
    }
    for (primary, candidate, category) in [
        (PASSED, PASSED, SamePassed),
        (REJECTED, REJECTED, SameRejected),
        (REJECTED, PASSED, Divergence),
        (PASSED, REJECTED, Divergence),
        (PASSED, "not_run", Divergence),
        ("fault:timeout", "fault:resource_limit", DifferentFaults),
        ("legacy", "legacy", Unknown),
    ] {
        assert_eq!(effective_category(primary, candidate), category);
    }
}

#[test]
fn strict_summary_has_independent_denominators_and_marks_legacy_rows_unknown() {
    let dir = tempfile::tempdir().unwrap();
    let journal = Journal::open(dir.path()).unwrap();
    let rows = [
        ("passed", "passed", "match", "effective_same_passed"),
        ("rejected", "rejected", "match", "effective_same_rejected"),
        ("fault:timeout", "fault:timeout", "match", "common_fault"),
        ("not_run", "passed", "expected", "single_sided_no_verdict"),
        (
            "fault:timeout",
            "fault:resource_limit",
            "expected",
            "different_faults",
        ),
    ];
    journal
        .with(|tx| {
            for (index, (primary, candidate, class, category)) in rows.into_iter().enumerate() {
                tx.execute(
                    "INSERT INTO jobs
                     (lane, request_id, request_sha256, capability, followed,
                      primary_verdict, candidate_verdict, class, kind, effective_category,
                      deadline_ms, at_ms)
                     VALUES ('L1', ?1, 'hash', 'cap', 1, ?2, ?3, ?4, 'verdict', ?5, 0, 0)",
                    rusqlite::params![index.to_string(), primary, candidate, class, category],
                )?;
            }
            tx.execute(
                "INSERT INTO jobs
                 (lane, request_id, request_sha256, capability, followed, class, kind,
                  effective_category, deadline_ms, at_ms)
                 VALUES ('L1', 'incomplete', 'hash', 'cap', 1, 'inconclusive',
                         'candidate_unsettled', 'incomplete', 0, 0)",
                [],
            )?;
            tx.execute(
                "INSERT INTO jobs
                 (lane, request_id, request_sha256, capability, followed,
                  primary_verdict, candidate_verdict, class, kind, deadline_ms, at_ms)
                 VALUES ('L1', 'legacy', 'hash', 'cap', 1, 'fault:timeout',
                         'fault:timeout', 'match', 'verdict', 0, 0)",
                [],
            )?;
            Ok::<_, rusqlite::Error>(())
        })
        .unwrap();
    journal.add_lost(2).unwrap();

    let report = Report::read(dir.path()).unwrap();
    let summary = report.strict_summary();
    assert_eq!(summary.total_compared, 6);
    assert_eq!(summary.effective_same_verdicts, 2);
    assert_eq!(summary.classified_compared, 5);
    assert_eq!(summary.missing, 2);
    assert_eq!(summary.incomplete, 1);
    assert_eq!(summary.unknown, 1);
    assert_eq!(
        (summary.coverage_numerator, summary.coverage_denominator),
        (2, 9)
    );
    assert!((summary.coverage_percent - 22.2222).abs() < 0.001);
    assert_eq!(report.strict_gate(5, 2, 22), StrictGateReason::Passed);
    assert_eq!(
        report.strict_gate(5, 3, 0),
        StrictGateReason::InsufficientEffective
    );
    assert_eq!(
        report.strict_gate(5, 2, 23),
        StrictGateReason::InsufficientCoverage
    );
}

#[test]
fn report_categories_require_a_matching_class_and_auditable_pair() {
    use EffectiveCategory as Category;
    assert_eq!(
        effective_report_category(
            "divergence",
            Some("effective_same_passed"),
            Some(PASSED),
            Some(REJECTED),
        ),
        Category::Divergence.as_str()
    );
    assert_eq!(
        effective_report_category(
            "pending",
            Some("effective_same_passed"),
            Some(PASSED),
            Some(PASSED)
        ),
        Category::Incomplete.as_str()
    );
    assert_eq!(
        effective_report_category(
            "match",
            Some("effective_same_passed"),
            Some("fault:timeout"),
            Some("fault:timeout"),
        ),
        Category::Unknown.as_str()
    );
    assert_eq!(
        effective_report_category("match", None, Some(PASSED), Some(PASSED)),
        Category::Unknown.as_str()
    );
}

#[test]
fn strict_gate_rejects_a_true_divergence() {
    let dir = tempfile::tempdir().unwrap();
    let journal = Journal::open(dir.path()).unwrap();
    journal
        .with(|tx| {
            tx.execute(
                "INSERT INTO jobs
                 (lane, request_id, request_sha256, capability, followed,
                  primary_verdict, candidate_verdict, class, kind, effective_category,
                  deadline_ms, at_ms)
                 VALUES ('L1', 'divergence', 'hash', 'cap', 1, 'rejected',
                         'passed', 'divergence', 'candidate_accepts', 'divergence', 0, 0)",
                [],
            )?;
            Ok::<_, rusqlite::Error>(())
        })
        .unwrap();
    let report = Report::read(dir.path()).unwrap();
    assert_eq!(report.strict_summary().divergences, 1);
    assert_eq!(report.strict_gate(1, 0, 0), StrictGateReason::Diverged);
}

#[test]
fn submissions_are_compared_by_what_the_host_does_with_them() {
    use Class::*;
    let ok = reply(200, "enqueued");
    let conflict = reply(409, "request_conflict");
    let compare = |primary: &Reply, candidate: &Reply| {
        compare_replies(Endpoint::EnqueueLean, primary, Some(candidate), true)
    };
    assert_eq!(compare(&ok, &ok).0, Match);
    assert_eq!(compare(&ok, &reply(200, "replayed")).0, Expected);
    assert_eq!(
        compare(&ok, &reply(422, "bad")),
        (Divergence, "candidate_refuses_request")
    );
    assert_eq!(
        compare(&conflict, &ok),
        (Divergence, "candidate_takes_request")
    );
    assert_eq!(compare(&conflict, &conflict).0, Match);
    assert_eq!(compare(&reply(400, "a"), &reply(422, "b")).0, Expected);
    assert_eq!(
        compare(&conflict, &reply(400, "b")),
        (Divergence, "error_status")
    );
    for status in [401, 403, 500, 503] {
        assert_eq!(compare(&ok, &reply(status, "")).0, Inconclusive, "{status}");
    }
    let lean = Endpoint::EnqueueLean;
    assert_eq!(compare_replies(lean, &ok, None, true).0, Inconclusive);
    // A conflict with something submitted before the shadow run.
    assert_eq!(
        compare_replies(lean, &conflict, Some(&ok), false).0,
        Inconclusive
    );
    // The Host deletes plan files. That excuse holds for plans only.
    let gone = reply(422, "plan_rejected");
    assert_eq!(
        compare_replies(Endpoint::Enqueue, &ok, Some(&gone), true).0,
        Inconclusive
    );
    assert_eq!(compare(&ok, &gone).0, Divergence);
}

#[test]
fn an_acknowledgement_must_name_the_request() {
    let ack = br#"{"status":"enqueued","request_id":"a"}"#;
    assert!(Reply::read(200, ack, Some("a")).accepted);
    for (status, body, id) in [
        (200, &ack[..], Some("b")),
        (200, &ack[..], None),
        (200, b"{}", Some("a")),
        (204, &ack[..], Some("a")),
    ] {
        assert!(!Reply::read(status, body, id).accepted);
    }
    // Free text of an error never reaches the journal.
    let text = br#"{"error":"bad token hunter2 given"}"#;
    assert_eq!(Reply::read(400, text, None).code, "");
    assert_eq!(
        Reply::read(409, br#"{"error":"conflict"}"#, None).code,
        "conflict"
    );
}

#[test]
fn macs_are_64_hex_digits() {
    assert_eq!(decode_mac(&"0f".repeat(32)), Some([15; 32]));
    for bad in [
        "",
        "0f",
        &"zz".repeat(32),
        &"0f".repeat(33),
        &"+1".repeat(32),
        &"é".repeat(32),
    ] {
        assert_eq!(decode_mac(bad), None, "{bad}");
    }
}
