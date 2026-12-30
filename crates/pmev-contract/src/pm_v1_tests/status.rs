#[test]
fn internal_states_map_to_the_four_public_ones() {
    use InternalJobState as I;
    for (internal, public) in [
        (I::Queued, "queued"),
        (I::Leased, "leased"),
        (I::VerifyingCentral, "leased"),
        (I::AwaitingQuorum, "leased"),
        (I::Completed, "completed"),
        (I::Exhausted, "exhausted"),
    ] {
        assert_eq!(
            serde_json::to_value(JobState::from(internal)).unwrap(),
            public
        );
    }
}

#[test]
fn enqueue_ack_shape() {
    let ack = |status, enqueue_seq| {
        serde_json::to_value(EnqueueAck {
            status,
            request_id: "r".into(),
            enqueue_seq,
        })
        .unwrap()
    };
    assert_eq!(
        ack(EnqueueStatus::Enqueued, Some(7)),
        json!({"status": "enqueued", "request_id": "r", "enqueue_seq": 7})
    );
    assert_eq!(
        ack(EnqueueStatus::Replayed, None),
        json!({"status": "replayed", "request_id": "r"})
    );
}

#[test]
fn status_view_rejects_impossible_answers() {
    let request = payload().request;
    let draft_request = Request {
        capability: DRAFT_CAPABILITY.into(),
        ..request.clone()
    };
    let result = DraftResult {
        outcome: Outcome::Passed,
        failure_class: None,
        detail: None,
        worker_id: "draft-a1b2c3d4e5f6".into(),
    };
    let signed = SignedReceipt {
        payload: "{}".into(),
        mac: "0".repeat(64),
        kid: None,
    };
    StatusView::draft(draft_request.clone(), 1, result.clone())
        .validate()
        .unwrap();
    for view in [
        StatusView::draft(request.clone(), 1, result.clone()),
        StatusView::signed(draft_request.clone(), 1, signed.clone()),
        StatusView::signed(request.clone(), 1, signed.clone()),
        StatusView::unsettled(request.clone(), JobState::Completed, 1),
        StatusView {
            signed: Some(signed),
            ..StatusView::unsettled(request.clone(), JobState::Exhausted, 3)
        },
        StatusView {
            draft_result: Some(result.clone()),
            ..StatusView::unsettled(draft_request.clone(), JobState::Leased, 1)
        },
    ] {
        assert!(view.encode().is_err(), "{view:?}");
    }
    for bad in [
        DraftResult {
            outcome: Outcome::NotRun,
            ..result.clone()
        },
        DraftResult {
            outcome: Outcome::Failed,
            ..result.clone()
        },
        DraftResult {
            failure_class: Some(FailureClass::Timeout),
            ..result.clone()
        },
        DraftResult {
            detail: Some("x".repeat(MAX_DETAIL_LEN + 1)),
            ..result.clone()
        },
        DraftResult {
            worker_id: "..".into(),
            ..result.clone()
        },
    ] {
        assert!(StatusView::draft(draft_request.clone(), 1, bad)
            .validate()
            .is_err());
    }
}
