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

#[tokio::test]
async fn identity_progress_is_private_and_read_only() {
    let rig = rig_with(EdgeHooks::default(), |c| c.draft_probation = true).await;
    let node = rig.stranger(3, "draft_verifier");
    let me =
        |body: &'static str| node.send("/edge/v2/me", "application/json", body.as_bytes().to_vec());
    for invalid in ["[]", r#"{"worker_id":"other"}"#, "null"] {
        refused(&me(invalid).await, 400, "invalid_request");
    }
    let status = me("{}").await;
    assert_eq!(status.0, 200);
    assert_eq!(
        serde_json::from_slice::<Value>(&status.1).unwrap(),
        json!({
            "member_id":"member-3", "worker_id":node.worker_id,
            "trusted":false, "draft_state":"waiting", "formal_state":"disabled"
        })
    );
    assert!(rig.store.worker(&node.worker_id).unwrap().is_none());
    rig.members.known.lock().unwrap().clear();
    refused(&me("not json").await, 401, "unauthorized");
}

#[tokio::test]
async fn identity_rebinding_without_profile_is_refused() {
    let rig = rig_with(EdgeHooks::default(), |c| c.auth_ttl = Duration::ZERO).await;
    let node = rig.node(4).await;
    rig.members
        .known
        .lock()
        .unwrap()
        .get_mut(&node.token)
        .unwrap()
        .0 = "unrelated".into();
    refused(&node.heartbeat(false).await, 401, "unauthorized");
    refused(&node.heartbeat(true).await, 401, "unauthorized");
    let record = rig.store.worker(&node.worker_id).unwrap().unwrap();
    assert_eq!(record.profile.member_id, "member-4");
}

#[tokio::test]
async fn identity_renewal_is_fresh_and_host_outage_does_not_fail_a_proof() {
    let rig = rig().await;
    let node = rig.node(5).await;
    rig.enqueue("renew");
    let lease = node.begin().await;
    *rig.members.down.lock().unwrap() = true;
    refused(&node.renew(&lease).await, 503, "server_busy");
    *rig.members.down.lock().unwrap() = false;
    assert_eq!(node.renew(&lease).await.0, 200);
    rig.members
        .known
        .lock()
        .unwrap()
        .get_mut(&node.token)
        .unwrap()
        .1 = "draft_verifier".into();
    refused(&node.renew(&lease).await, 401, "unauthorized");
    let view = rig.store.job_status("L1", "renew").unwrap().unwrap().view;
    assert!(view.signed.is_none());
    assert_eq!(
        rig.store.lease_history("L1", "renew").unwrap()[0].state,
        LeaseState::Started
    );
}

#[tokio::test]
async fn identity_old_heartbeat_cannot_restore_revoked_capacity() {
    let rig = rig_with(EdgeHooks::default(), |c| c.auth_ttl = Duration::ZERO).await;
    let node = rig.node(6).await;
    let report = CapacityReport {
        configured_slots: 1,
        effective_slots: 1,
        active_slots: 0,
        available_slots: 1,
        capabilities: ["lean4:l1".to_owned()].into(),
        toolchains: [TOOLCHAIN.to_owned()].into(),
        private_packs: false,
        capacity_reason: "ok".into(),
    };
    let body = heartbeat(&node.worker_id, false).encode().unwrap();
    let head = format!(
        "POST {PATH_HEARTBEAT} HTTP/1.1\r\nhost: x\r\nconnection: close\r\nauthorization: Bearer {}\r\n{HEADER_CAPACITY_REPORT}: {}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n",
        node.token, serde_json::to_string(&report).unwrap(), body.len()
    );
    let mut stream = TcpStream::connect(rig.address).await.unwrap();
    stream.write_all(head.as_bytes()).await.unwrap();
    rig.eventually("Host saw the old heartbeat", |rig| {
        rig.members.calls.load(Ordering::SeqCst) >= 2
    })
    .await;
    // A second fresh check acts as a barrier for the first check.
    let me = || node.send("/edge/v2/me", "application/json", b"{}".to_vec());
    assert_eq!(me().await.0, 200);
    rig.members.known.lock().unwrap().clear();
    refused(&me().await, 401, "unauthorized");
    stream.write_all(&body).await.unwrap();
    let answer = read_all(&mut stream).await;
    assert!(answer.starts_with("HTTP/1.1 401"));
    assert!(rig
        .capacity_reports
        .get(&node.worker_id, now_ms())
        .is_none());
}
