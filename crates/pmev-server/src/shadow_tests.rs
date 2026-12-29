use super::*;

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

fn new_journal() -> (tempfile::TempDir, Journal) {
    let dir = tempfile::tempdir().unwrap();
    let journal = Journal::open(dir.path()).unwrap();
    (dir, journal)
}

fn add_followed_job(tx: &rusqlite::Transaction<'_>, request_id: &str) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO jobs
         (lane, request_id, request_sha256, capability, followed, deadline_ms, at_ms)
         VALUES ('L1', ?1, '', 'lean4:l1-formal', 1, 0, 0)",
        [request_id],
    )?;
    Ok(())
}

fn add_settled_jobs(
    journal: &Journal,
    prefix: &str,
    count: usize,
    primary: &'static str,
    candidate: &'static str,
) {
    journal
        .with(|tx| {
            for index in 0..count {
                let request_id = format!("{prefix}-{index}");
                add_followed_job(tx, &request_id)?;
                settle_in_tx(tx, "L1", &request_id, Side::Primary, primary)?;
                settle_in_tx(tx, "L1", &request_id, Side::Candidate, candidate)?;
            }
            Ok(())
        })
        .unwrap();
}

fn accepted_reply(code: &str) -> Reply {
    Reply {
        status: 200,
        code: code.into(),
        accepted: true,
    }
}

#[test]
fn strict_gate_does_not_count_faults_not_run_or_one_sided_decisions_as_agreements() {
    let (dir, journal) = new_journal();
    add_settled_jobs(&journal, "timeout", 1_000, "fault:timeout", "fault:timeout");
    add_settled_jobs(&journal, "not-run", 1_000, "not_run", "not_run");
    add_settled_jobs(
        &journal,
        "one-sided",
        1_000,
        "fault:resource_limit",
        "passed",
    );

    let report = Report::read(dir.path()).unwrap();
    assert_eq!(report.jobs.total_jobs, 3_000);
    assert_eq!(report.compared(), 3_000);
    assert_eq!(report.jobs.decisive_pairs, 0);
    assert_eq!(report.jobs.effective_agreements, 0);
    assert_eq!(report.jobs.common_undecided_pairs, 2_000);
    assert_eq!(report.jobs.one_sided_undecided_jobs, 1_000);
    assert_eq!(
        report.strict_gate(1, 10_000),
        StrictGate::InsufficientAgreements
    );
}

#[test]
fn strict_gate_counts_completed_decisions_and_uses_every_job_for_coverage() {
    let (dir, journal) = new_journal();
    add_settled_jobs(&journal, "pass", 1, "passed", "passed");
    add_settled_jobs(&journal, "reject", 1, "rejected", "rejected");
    journal
        .with(|tx| {
            add_followed_job(tx, "pending")?;
            tx.execute(
                "UPDATE jobs SET deadline_ms = 9223372036854775807 WHERE request_id = 'pending'",
                [],
            )?;
            add_followed_job(tx, "expired")?;
            Ok(())
        })
        .unwrap();
    journal.due("L1", 0).unwrap();

    let report = Report::read(dir.path()).unwrap();
    assert_eq!(report.jobs.total_jobs, 4);
    assert_eq!(report.compared(), 2);
    assert_eq!(report.jobs.decisive_pairs, 2);
    assert_eq!(report.jobs.effective_agreements, 2);
    assert_eq!(report.jobs.pending_jobs, 1);
    assert_eq!(report.jobs.inconclusive_jobs, 1);
    assert_eq!(report.coverage_basis_points(), 5_000);
    assert_eq!(report.strict_gate(2, 5_000), StrictGate::Passed);
    assert_eq!(
        report.strict_gate(2, 7_500),
        StrictGate::InsufficientCoverage
    );
    assert_eq!(
        report.strict_gate(3, 5_000),
        StrictGate::InsufficientAgreements
    );
}

#[test]
fn strict_gate_intercepts_job_and_submission_divergences() {
    let (job_dir, job_journal) = new_journal();
    add_settled_jobs(&job_journal, "opposite", 1, "rejected", "passed");
    let job_report = Report::read(job_dir.path()).unwrap();
    assert_eq!(job_report.divergence_count, 1);
    assert_eq!(job_report.jobs.decisive_disagreements, 1);
    assert_eq!(job_report.strict_gate(1, 10_000), StrictGate::Diverged);

    let (submission_dir, submission_journal) = new_journal();
    let primary = accepted_reply("enqueued");
    let refused = reply(422, "request_rejected");
    let mirrored = Mirrored {
        request_id: "submission-conflict".into(),
        sha256: "digest".into(),
        capability: "lean4:l1-formal".into(),
    };
    let id = submission_journal
        .submitted(
            "L1",
            Endpoint::EnqueueLean,
            &mirrored.request_id,
            Some(&mirrored),
            &primary,
            0,
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        submission_journal
            .mirrored(
                id,
                "L1",
                Endpoint::EnqueueLean,
                &mirrored.request_id,
                &primary,
                Some(&refused),
                None,
                0,
            )
            .unwrap(),
        (Class::Divergence, "candidate_refuses_request")
    );
    let submission_report = Report::read(submission_dir.path()).unwrap();
    assert_eq!(submission_report.divergence_count, 1);
    assert_eq!(
        submission_report.strict_gate(1, 10_000),
        StrictGate::Diverged
    );
}

#[test]
fn unknown_history_and_legacy_match_without_verdicts_stay_unknown() {
    let (dir, journal) = new_journal();
    let conflict = reply(409, "request_conflict");
    let candidate = accepted_reply("enqueued");
    let mirrored = Mirrored {
        request_id: "old-job".into(),
        sha256: "digest".into(),
        capability: "lean4:l1-formal".into(),
    };
    let id = journal
        .submitted(
            "L1",
            Endpoint::EnqueueLean,
            &mirrored.request_id,
            Some(&mirrored),
            &conflict,
            0,
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        journal
            .mirrored(
                id,
                "L1",
                Endpoint::EnqueueLean,
                &mirrored.request_id,
                &conflict,
                Some(&candidate),
                None,
                0,
            )
            .unwrap(),
        (Class::Inconclusive, "unknown_history")
    );
    journal
        .with(|tx| {
            tx.execute(
                "INSERT INTO jobs
                 (lane, request_id, request_sha256, capability, primary_verdict,
                  candidate_verdict, class, kind, deadline_ms, at_ms)
                 VALUES ('L1', 'old-match', '', 'lean4:l1-formal', NULL, NULL,
                         'match', 'verdict', 0, 0)",
                [],
            )?;
            Ok(())
        })
        .unwrap();

    let report = Report::read(dir.path()).unwrap();
    assert_eq!(report.unknown_history_submissions, 1);
    assert_eq!(report.jobs.unknown_match_jobs, 1);
    assert_eq!(report.jobs.effective_agreements, 0);
    assert_eq!(report.strict_gate(1, 10_000), StrictGate::UnknownRecords);
}

#[test]
fn lost_observations_fail_independently_and_do_not_change_job_coverage() {
    let (dir, journal) = new_journal();
    add_settled_jobs(&journal, "pass", 1, "passed", "passed");
    journal.add_lost(3).unwrap();

    let report = Report::read(dir.path()).unwrap();
    assert_eq!(report.jobs.total_jobs, 1);
    assert_eq!(report.jobs.decisive_pairs, 1);
    assert_eq!(report.jobs.effective_agreements, 1);
    assert_eq!(report.lost, 3);
    assert_eq!(report.strict_gate(1, 10_000), StrictGate::LostObservations);
}
