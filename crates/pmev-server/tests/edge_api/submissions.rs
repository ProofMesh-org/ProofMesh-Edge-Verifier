#[tokio::test]
async fn compile_metrics_follow_the_accepted_lease_and_survive_replay() {
    use pmev_contract::metrics::COMPILE_HEADER;
    let rig = rig().await;
    let node = rig.stranger(1, "draft_verifier");
    assert_eq!(node.heartbeat(true).await.0, 200);
    rig.enqueue_as(
        lean_payload("draft", DRAFT_CAPABILITY, GOOD),
        JobSchedule::default(),
    );
    let view = || rig.store.job_status("L1", "draft").unwrap().unwrap().view;
    assert_eq!(view().metrics, None);
    let answer = node.claim_for(5, DRAFT_CAPABILITY).await;
    let lease = lease_of(&ClaimAssignment::decode(&answer.1).unwrap());
    assert_eq!(node.start(&lease).await.0, 200);
    let running = view().metrics.unwrap();
    assert!(running.queue_wait_ms.is_some());
    assert_eq!(running.compile_ms, None);

    let pass = EdgeResult::DraftPassed(DraftPassedReport { diagnostics: None });
    let body = form(&submission(&node.worker_id, &lease, pass.clone()), &[]);
    let request = node
        .post(PATH_SUBMIT_RESULT)
        .header("content-type", form_type())
        .header(
            COMPILE_HEADER,
            json!({
                "wall_ms": 82, "peak_bytes": 17 * 1048576 + 524288,
                "limit_bytes": 512 * 1048576, "stop": "memory_limit"
            })
            .to_string(),
        )
        .body(body);
    let response = request.try_clone().unwrap().send().await.unwrap();
    assert_eq!(response.status(), 200);
    // The center committed, but the worker never read the disposition.
    drop(response);
    let completed = view();
    let status: Value = serde_json::from_slice(&completed.encode().unwrap()).unwrap();
    assert_eq!(
        status["metrics"],
        json!({
            "queue_wait_ms": running.queue_wait_ms,
            "compile_ms": 82, "peak_rss_mb": 17.5, "memory_limit_mb": 512.0
        })
    );
    assert_eq!(status["state"], "completed");
    assert_eq!(status.get("signed"), Some(&Value::Null));
    assert_eq!(completed.attempts, 1);
    assert_eq!(status["draft_result"]["outcome"], "passed");
    let history = rig.store.lease_history("L1", "draft").unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].lease.lease_id, lease.lease_id);
    assert_eq!(history[0].state, LeaseState::Submitted);
    assert!(!history[0].active);
    assert!(rig.rendered().contains("pmev_draft_reports_total 1\n"));

    // Retry the exact multipart bytes and headers before trying a changed result.
    let retry = request.send().await.unwrap();
    assert_eq!(retry.status(), 200);
    let reply = SubmitResultResponse::decode(&retry.bytes().await.unwrap()).unwrap();
    assert_eq!(reply.disposition, SubmitDisposition::Accepted);
    assert_eq!(view(), completed);
    // Same result with its advisory header stripped in transit.
    assert_eq!(node.submit(&lease, pass, &[]).await.0, 200);
    assert_eq!(view(), completed);
    refused(
        &node.submit(&lease, failed("changed result"), &[]).await,
        409,
        "stale_lease",
    );
    assert_eq!(view(), completed);
    assert_eq!(rig.store.lease_history("L1", "draft").unwrap(), history);
    assert!(rig.rendered().contains("pmev_draft_reports_total 1\n"));
}

#[tokio::test]
async fn bad_uploads_leave_nothing_behind_and_can_be_repeated() {
    let rig = rig().await;
    let node = rig.node(1).await;
    rig.enqueue("r1");
    let lease = node.begin().await;
    let plain = kproof(1000);
    let report = |f: &dyn Fn(&mut KproofReport)| {
        let mut report = KproofReport {
            kproof_sha256: sha(&plain),
            kproof_size_bytes: 1000,
            encoding: BlobEncoding::Identity,
            encoded_size_bytes: 1000,
        };
        f(&mut report);
        EdgeResult::KproofUploaded(report)
    };
    let good = report(&|_| {});
    let wrong_hash = report(&|r| r.kproof_sha256 = sha(b"other"));
    let mut longer = plain.clone();
    longer.push(0);
    let invalid = (400, "invalid_request".to_owned());
    let submit = |result: &EdgeResult, bytes: &[u8]| {
        let (node, lease, result, bytes) = (&node, &lease, result.clone(), bytes.to_vec());
        async move { code(&node.submit(lease, result, &[(PART_KPROOF, &bytes)]).await) }
    };
    assert_eq!(submit(&wrong_hash, &plain).await, invalid);
    assert_eq!(submit(&good, &plain[..999]).await, invalid);
    assert_eq!(submit(&good, &longer).await, invalid);
    assert_eq!(code(&node.submit(&lease, good.clone(), &[]).await), invalid);
    // 64 MiB of zeros in a few KiB, announced as a small file.
    let bomb = zstd::bulk::compress(&vec![0; 64 << 20], 3).unwrap();
    assert!(bomb.len() < 16 * 1024);
    let bomb_report = report(&|r| {
        r.encoding = BlobEncoding::Zstd;
        r.encoded_size_bytes = bomb.len() as u64;
    });
    assert_eq!(submit(&bomb_report, &bomb).await, invalid);
    // Not a certificate at all, though it is what was announced.
    let text = vec![b'x'; 1000];
    let text_report = report(&|r| r.kproof_sha256 = sha(&text));
    assert_eq!(submit(&text_report, &text).await, invalid);
    // More than was announced. The server may close before all of it is sent.
    let huge = vec![0; 20 << 20];
    let response = rig
        .http
        .post(format!("http://{}{PATH_SUBMIT_RESULT}", rig.address))
        .bearer_auth(&node.token)
        .header("content-type", form_type())
        .body(form(
            &submission(&node.worker_id, &lease, good.clone()),
            &[(PART_KPROOF, &huge)],
        ))
        .send()
        .await;
    if let Ok(response) = response {
        assert_eq!(response.status(), 400);
    }
    let oversized = vec![b' '; HeartbeatRequest::MAX_BYTES + 1];
    let answer = node
        .send(PATH_HEARTBEAT, "application/json", oversized)
        .await;
    refused(&answer, 413, "payload_too_large");
    assert_eq!(rig.staged(), 0);
    assert_eq!(rig.state("r1"), InternalJobState::Leased);
    // None of this used up the lease.
    assert_eq!(submit(&good, &plain).await.0, 200);
}

#[tokio::test]
async fn a_broken_connection_leaves_no_file_and_no_result() {
    let rig = rig().await;
    let node = rig.node(1).await;
    rig.enqueue("r1");
    let lease = node.begin().await;
    let plain = kproof(4 << 20);
    let result = uploaded(&plain, &plain, BlobEncoding::Identity);
    let body = form(
        &submission(&node.worker_id, &lease, result.clone()),
        &[(PART_KPROOF, &plain)],
    );
    let head = format!(
        "POST {PATH_SUBMIT_RESULT} HTTP/1.1\r\nhost: x\r\nauthorization: Bearer {}\r\ncontent-type: {}\r\ncontent-length: {}\r\n\r\n",
        node.token,
        form_type(),
        body.len()
    );
    let mut stream = TcpStream::connect(rig.address).await.unwrap();
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(&body[..body.len() / 2]).await.unwrap();
    let end = Instant::now() + Duration::from_secs(5);
    while rig.staged() == 0 {
        assert!(Instant::now() < end, "the upload never started");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    drop(stream);
    while rig.staged() != 0 {
        assert!(Instant::now() < end, "a partial file remains");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(rig.state("r1"), InternalJobState::Leased);
    let answer = node.submit(&lease, result, &[(PART_KPROOF, &plain)]).await;
    assert_eq!(answer.0, 200, "{:?}", code(&answer));
}

#[tokio::test]
async fn unstarted_submit_has_no_vault_db_or_scheduler_side_effects() {
    let central = |c: &mut EdgeConfig| c.central_members = ["member-9".to_owned()].into();
    let rig = rig_with(EdgeHooks::default(), central).await;
    let attacker = rig.node(1).await;
    let helper = rig.node(2).await;
    let center = rig.node(9).await;
    // Register central worker availability so `scheduler.center_can_run` is true.
    assert_eq!(center.claim_for(1, "lean4:l1").await.0, 204);

    // 1. Unstarted KproofUploaded MUST return 409 not_started WITHOUT writing to Vault.
    rig.enqueue("vault-guard");
    let unstarted = lease_of(&attacker.claim().await);
    let plain = kproof(200_000);
    let pass = uploaded(&plain, &plain, BlobEncoding::Identity);
    refused(
        &attacker
            .submit(&unstarted, pass.clone(), &[(PART_KPROOF, &plain)])
            .await,
        409,
        "not_started",
    );
    assert!(
        rig.vault.read(&sha(&plain)).is_err(),
        "unstarted submit must not persist kproof into Vault"
    );
    assert_eq!(rig.staged(), 0);

    // 2. Unstarted Failed MUST return 409 not_started WITHOUT flipping `center_confirms = 1`.
    refused(
        &attacker
            .submit(&unstarted, failed("unstarted-fail"), &[])
            .await,
        409,
        "not_started",
    );

    // 3. Unstarted OomExceededTier MUST return 409 not_started WITHOUT setting `held_back`.
    let oom = EdgeResult::OomExceededTier(OomReport {
        trigger: OomTrigger::MemoryMax,
        peak_rss_mb: 7_000,
        peak_zram_mb: 0,
        samples: vec![MemorySample {
            at_ms: 1,
            rss_mb: 7_000,
        }],
    });
    refused(
        &attacker.submit(&unstarted, oom, &[]).await,
        409,
        "not_started",
    );
    // Decline unstarted lease (204): job MUST be immediately claimable by `helper` (no 30s held_back).
    assert_eq!(attacker.decline(&unstarted).await.0, 204);
    let helper_lease = lease_of(&helper.claim().await);
    assert_eq!(rig.behind(&helper_lease).0, "vault-guard");

    // Submit two started failures directly to the store (which reads `jobs.center_confirms`
    // without touching HTTP `should_ask_center`): must settle as `NeedsReceipt`, proving
    // the earlier unstarted HTTP `Failed` did NOT flip `jobs.center_confirms = 1`.
    assert_eq!(helper.start(&helper_lease).await.0, 200);
    let real_helper = rig
        .store
        .find_lease(&helper_lease.lease_id)
        .unwrap()
        .unwrap()
        .lease;
    let store_fail = WorkerReport::Failed {
        detail: "real-fail".into(),
        confirmations: 2,
    };
    let s1 = rig
        .store
        .submit(
            pmev_store::Submission {
                lease: real_helper.lease_ref(),
                worker_id: helper.worker_id.clone(),
                digest: sha(b"s1"),
                report: store_fail.clone(),
            },
            now_ms(),
        )
        .unwrap();
    assert_eq!(s1.outcome, pmev_store::SubmitOutcome::AwaitingConfirmation);
    let other = rig.node(3).await;
    let other_lease = other.begin().await;
    let real_other = rig
        .store
        .find_lease(&other_lease.lease_id)
        .unwrap()
        .unwrap()
        .lease;
    let s2 = rig
        .store
        .submit(
            pmev_store::Submission {
                lease: real_other.lease_ref(),
                worker_id: other.worker_id.clone(),
                digest: sha(b"s2"),
                report: store_fail.clone(),
            },
            now_ms(),
        )
        .unwrap();
    assert_eq!(
        s2.outcome,
        pmev_store::SubmitOutcome::NeedsReceipt {
            outcome: Outcome::Failed,
            failure_class: FailureClass::ProofRejected,
        },
        "unstarted HTTP Failed must not flip jobs.center_confirms = 1"
    );

    // 4. Started lease with a malformed/unexpected multipart attachment for `Failed` or
    //    `OomExceededTier` MUST fail in `receive_attachments` WITHOUT mutating
    //    `center_confirms` or `held_back`.
    rig.enqueue("aborted-multipart");
    let started_bad = attacker.begin().await;
    refused(
        &attacker
            .submit(&started_bad, failed("aborted-fail"), &[("extra", b"junk")])
            .await,
        400,
        "invalid_request",
    );
    let oom_aborted = EdgeResult::OomExceededTier(OomReport {
        trigger: OomTrigger::MemoryMax,
        peak_rss_mb: 7_000,
        peak_zram_mb: 0,
        samples: vec![MemorySample {
            at_ms: 1,
            rss_mb: 7_000,
        }],
    });
    refused(
        &attacker
            .submit(&started_bad, oom_aborted, &[("extra", b"junk")])
            .await,
        400,
        "invalid_request",
    );
    // Submit valid `Failed` directly to store for `attacker` then claim with `helper`:
    // immediate claim proves no 30s `held_back` was inserted, and 2nd store failure
    // returning `NeedsReceipt` proves `center_confirms` stayed 0.
    let real_bad = rig
        .store
        .find_lease(&started_bad.lease_id)
        .unwrap()
        .unwrap()
        .lease;
    let b1 = rig
        .store
        .submit(
            pmev_store::Submission {
                lease: real_bad.lease_ref(),
                worker_id: attacker.worker_id.clone(),
                digest: sha(b"b1"),
                report: store_fail.clone(),
            },
            now_ms(),
        )
        .unwrap();
    assert_eq!(b1.outcome, pmev_store::SubmitOutcome::AwaitingConfirmation);
    let helper_lease2 = lease_of(&helper.claim().await);
    assert_eq!(rig.behind(&helper_lease2).0, "aborted-multipart");
    assert_eq!(helper.start(&helper_lease2).await.0, 200);
    let real_helper2 = rig
        .store
        .find_lease(&helper_lease2.lease_id)
        .unwrap()
        .unwrap()
        .lease;
    let b2 = rig
        .store
        .submit(
            pmev_store::Submission {
                lease: real_helper2.lease_ref(),
                worker_id: helper.worker_id.clone(),
                digest: sha(b"b2"),
                report: store_fail,
            },
            now_ms(),
        )
        .unwrap();
    assert_eq!(
        b2.outcome,
        pmev_store::SubmitOutcome::NeedsReceipt {
            outcome: Outcome::Failed,
            failure_class: FailureClass::ProofRejected,
        },
        "aborted multipart Failed must not flip jobs.center_confirms = 1"
    );

    // 5. Started lease whose submit fails as stale MUST leave zero orphan files in Vault.
    rig.enqueue("expire-cleanup");
    let started = attacker.begin().await;
    let orphan = kproof(150_000);
    let orphan_pass = uploaded(&orphan, &orphan, BlobEncoding::Identity);
    rig.store.reap_expired(now_ms() + 3_600_000, 10).unwrap();
    refused(
        &attacker
            .submit(&started, orphan_pass, &[(PART_KPROOF, &orphan)])
            .await,
        409,
        "stale_lease",
    );
    assert!(
        rig.vault.read(&sha(&orphan)).is_err(),
        "stale/failed commit must not leave orphan kproof in Vault"
    );
}
