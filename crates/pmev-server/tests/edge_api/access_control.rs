#[tokio::test]
async fn identity_is_checked_before_the_body_is_read() {
    let rig = rig().await;
    let head = |auth: &str| {
        format!(
            "POST {PATH_SUBMIT_RESULT} HTTP/1.1\r\nhost: x\r\nconnection: close\r\n{auth}content-type: {}\r\ncontent-length: 1000000\r\n\r\n",
            form_type()
        )
    };
    // The announced body never comes. Waiting for it would exceed the limit below.
    for auth in [
        "",
        "authorization: Bearer pmt_unknown\r\n",
        "authorization: Bearer something-else\r\n",
    ] {
        let mut stream = TcpStream::connect(rig.address).await.unwrap();
        stream.write_all(head(auth).as_bytes()).await.unwrap();
        let answer = tokio::time::timeout(Duration::from_secs(1), read_all(&mut stream))
            .await
            .expect("the server waits for the body");
        assert!(answer.starts_with("HTTP/1.1 401"), "{answer}");
        assert!(answer.contains(r#"{"error":"unauthorized"}"#), "{answer}");
    }
    // Members without a verifier role are refused like unknown ones.
    let member = rig.stranger(1, "member");
    refused(&member.heartbeat(true).await, 401, "unauthorized");
    // An unreachable Host is no reason to call a token wrong.
    *rig.members.down.lock().unwrap() = true;
    let node = rig.stranger(2, "trusted_verifier");
    refused(&node.heartbeat(true).await, 503, "server_busy");
}

#[tokio::test]
async fn a_forged_worker_id_is_refused_everywhere() {
    let rig = rig().await;
    let (owner, forger) = (rig.node(1).await, rig.node(2).await);
    rig.enqueue("r1");
    let lease = owner.begin().await;
    let victim = &owner.worker_id;
    let start = StartRequest {
        protocol_version: EDGE_PROTOCOL_VERSION,
        worker_id: victim.clone(),
        lease: lease.clone(),
    };
    let body = form(&submission(victim, &lease, failed("forged")), &[]);
    for answer in [
        forger.json(PATH_HEARTBEAT, &heartbeat(victim, true)).await,
        forger
            .json(PATH_CLAIM, &claim_request(victim, 1, "lean4:l1"))
            .await,
        forger.json(PATH_START, &start).await,
        forger
            .json(PATH_RENEW, &renew_request(victim, &lease))
            .await,
        forger
            .json(PATH_DECLINE, &decline_request(victim, &lease))
            .await,
        forger.send(PATH_SUBMIT_RESULT, &form_type(), body).await,
    ] {
        refused(&answer, 401, "unauthorized");
    }
    // The owner is not affected.
    assert_eq!(owner.renew(&lease).await.0, 200);
}

#[tokio::test]
async fn a_role_lost_at_the_host_takes_effect_at_once() {
    let rig = rig().await;
    let node = rig.node(1).await;
    rig.enqueue("r1");
    let lease = lease_of(&node.claim().await);
    rig.members.known.lock().unwrap().clear();
    // The cached identity would still be valid for a minute.
    refused(&node.start(&lease).await, 401, "unauthorized");
    refused(
        &node.submit(&lease, failed("x"), &[]).await,
        401,
        "unauthorized",
    );
    let calls = rig.members.calls.load(Ordering::SeqCst);
    let other = rig.node(2).await;
    for _ in 0..5 {
        assert_eq!(other.heartbeat(false).await.0, 200);
    }
    assert_eq!(rig.members.calls.load(Ordering::SeqCst), calls + 1);
}

#[tokio::test]
async fn drafts_are_all_an_untrusted_member_gets() {
    let rig = rig().await;
    let node = rig.stranger(1, "draft_verifier");
    assert_eq!(node.heartbeat(true).await.0, 200);
    rig.enqueue("formal");
    assert_eq!(node.claim_for(1, "lean4:l1").await.0, 204);
    let draft = lean_payload("draft", DRAFT_CAPABILITY, GOOD);
    rig.enqueue_as(draft, JobSchedule::default());
    let answer = node.claim_for(5, DRAFT_CAPABILITY).await;
    assert_eq!(answer.0, 200, "{:?}", code(&answer));
    let assignment = ClaimAssignment::decode(&answer.1).unwrap();
    assert_eq!(
        assignment.execution_spec.delivery_mode,
        DeliveryMode::DraftDiagnostics
    );
    let lease = lease_of(&assignment);
    assert_eq!(node.start(&lease).await.0, 200);
    // A draft has no certificate.
    let plain = kproof(100);
    let pass = uploaded(&plain, &plain, BlobEncoding::Identity);
    let wrong = node.submit(&lease, pass, &[(PART_KPROOF, &plain)]).await;
    refused(&wrong, 400, "invalid_request");
    let pass = EdgeResult::DraftPassed(DraftPassedReport { diagnostics: None });
    let answer = node.submit(&lease, pass, &[]).await;
    let disposition = SubmitResultResponse::decode(&answer.1).unwrap().disposition;
    assert_eq!(disposition, SubmitDisposition::Accepted);
    let view = rig.store.job_status("L1", "draft").unwrap().unwrap().view;
    assert_eq!(view.state, JobState::Completed);
    assert!(view.signed.is_none() && view.draft_result.is_some());
}

#[tokio::test]
async fn floods_are_slowed_down_per_node_and_per_source() {
    let rig = rig_with(EdgeHooks::default(), |c| c.worker_per_minute = 6).await;
    let (one, two) = (rig.stranger(1, "verifier"), rig.stranger(2, "verifier"));
    for _ in 0..3 {
        assert_eq!(one.heartbeat(true).await.0, 200);
    }
    let response = rig
        .http
        .post(format!("http://{}{PATH_HEARTBEAT}", rig.address))
        .bearer_auth(&one.token)
        .body(heartbeat(&one.worker_id, false).encode().unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 503);
    let wait: u64 = response.headers()["retry-after"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((1..=11).contains(&wait), "{wait}");
    assert_eq!(two.heartbeat(true).await.0, 200);

    // Guessing tokens is limited before the Host is asked.
    let rig = rig_with(EdgeHooks::default(), |c| c.source_per_minute = 12).await;
    let mut guess = rig.stranger(1, "verifier");
    rig.members.known.lock().unwrap().clear();
    for n in 0..10 {
        guess.token = format!("pmt_guess{n}");
        let expected = if n < 3 { 401 } else { 503 };
        assert_eq!(guess.heartbeat(false).await.0, expected);
    }
    assert_eq!(rig.members.calls.load(Ordering::SeqCst), 3);
}
