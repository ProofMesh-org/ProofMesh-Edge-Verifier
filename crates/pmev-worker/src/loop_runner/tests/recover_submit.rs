use super::*;

// 单槽重新领单，确认提交已自行结束，避免停机信号掩盖多余重试。
fn wait_for_next_claim(center: &Center) {
    wait_until("next claim", PATIENCE, || {
        center.with(|s| s.claims.len() > 1)
    });
}

#[test]
fn draft_retries_two_busy_replies_before_a_single_acceptance() {
    let center = Center::new();
    center.with(|s| {
        s.jobs.push_back(job(1));
        s.busy_submits = 2;
    });
    let engine = FakeEngine::new(|_, _| passed());
    drive(&center, &engine, &FakeHost::default(), quick(), |_| {
        wait_for_next_claim(&center);
    });
    assert_eq!(engine.executed(), 1);
    center.with(|s| {
        assert_eq!(s.submissions.len(), 1);
        let (accepted, meta) = &s.submissions[0];
        assert!(matches!(meta.result, EdgeResult::DraftPassed(_)));
        assert_eq!(s.submitted_leases, vec![job(1).lease.lease_ref(); 3]);
        assert_eq!(s.submit_attempts.len(), 3);
        for (_, _, body) in &s.submit_attempts {
            assert_eq!(body, accepted);
        }
        for pair in s.submit_attempts.windows(2) {
            assert!(pair[1].1.duration_since(pair[0].1) >= Duration::from_secs(1));
        }
    });
}

#[test]
fn draft_stops_after_refusal_or_lease_loss_during_backoff() {
    for (path, code, attempts) in [
        (PATH_SUBMIT_RESULT, EdgeErrorCode::InvalidRequest, 2),
        (PATH_SUBMIT_RESULT, EdgeErrorCode::StaleLease, 2),
        (PATH_RENEW, EdgeErrorCode::StaleLease, 1),
    ] {
        let center = Center::new();
        center.with(|s| {
            s.jobs.push_back(job(1));
            s.busy_submits = 1;
            s.refuse_after_busy = Some((path, code));
        });
        let engine = FakeEngine::new(|_, _| passed());
        drive(&center, &engine, &FakeHost::default(), quick(), |_| {
            center.wait("busy draft", |s| !s.submit_attempts.is_empty());
            wait_for_next_claim(&center);
            center.with(|s| {
                assert!(path != PATH_RENEW || s.renews.len() > s.renews_at_busy);
                assert_eq!(s.submitted_leases, vec![job(1).lease.lease_ref(); attempts]);
                assert!(s.submissions.is_empty());
            });
        });
    }
}
