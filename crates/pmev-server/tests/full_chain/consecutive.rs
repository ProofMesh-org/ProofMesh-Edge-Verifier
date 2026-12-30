/// The same claim with and without a lemma. Two real compilations must confirm
/// the missing declaration when there is no designated center-owned worker.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs real sandboxed workers, PMEV_TEST_LEAN, PMEV_KPROOF_EXPORT and PMEV_REPLAY"]
async fn consecutive_missing_parent_requires_independent_confirmation() {
    drop(confirmed_consecutive_pair().await);
}

async fn confirmed_consecutive_pair() -> (RealChain, Value, Value) {
    let rig = real_chain(false).await;
    let host = &rig.host;
    let source = include_str!("../../../../deploy/pilot/consecutive/Consecutive.lean");
    let submit = |id: &str, code: &str| {
        let mut job = payload_for(id, FORMAL, "env-v1", code);
        let signatures: Vec<_> = code
            .lines()
            .filter_map(|line| {
                line.strip_suffix(" := by")
                    .filter(|line| line.starts_with("theorem "))
            })
            .collect();
        job["signatures"] = json!(signatures);
        job
    };
    let good = submit("consecutive", source);
    let (_, tail) = source.split_once("theorem tripleStep ").unwrap();
    let (step, _) = tail.split_once("theorem pairEven ").unwrap();
    let (_, root) = source
        .split_once("theorem sixDividesThreeConsecutive ")
        .unwrap();
    let missing = submit(
        "missing-parent",
        &format!("theorem tripleStep {step}theorem sixDividesThreeConsecutive {root}"),
    );
    assert_eq!(missing["signatures"][1], good["signatures"][3]);
    assert_eq!(host.enqueue(&good).await.1["status"], "enqueued");
    let first = start_worker(rig.home.path(), &rig.config);
    let both = [&rig.server, &first];
    let status = until(180, "complete proof not settled", both, async || {
        let status = judged(host, &good).await;
        (!matches!(status, TrustedJobStatus::Pending { .. })).then_some(status)
    })
    .await;
    assert!(matches!(
        status,
        TrustedJobStatus::Completed { verified: true, .. }
    ));
    let original = host.status("consecutive").await;
    assert_eq!(host.enqueue(&missing).await.1["status"], "enqueued");
    let database = rusqlite::Connection::open_with_flags(
        rig.dir.path().join("store").join(DATABASE),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let votes = || {
        database
            .query_row(
                "SELECT COUNT(DISTINCT l.member_id) FROM job_leases l JOIN jobs j USING(job_id)
         WHERE j.request_id='missing-parent' AND l.lease_state='submitted'
           AND l.reported_outcome='failed' AND l.reported_failure_class='proof_rejected'",
                [],
                |row| row.get::<_, u32>(0),
            )
            .unwrap()
    };
    until(120, "no initial negative vote", both, async || {
        (votes() == 1).then_some(())
    })
    .await;
    assert!(matches!(
        judged(host, &missing).await,
        TrustedJobStatus::Pending { .. }
    ));
    assert!(host.status("missing-parent").await.1["signed"].is_null());
    drop(first);

    let other_home = tempfile::tempdir().unwrap();
    let config = other_home.path().join("worker.json");
    fs::copy(&rig.config, &config).unwrap();
    let other = start_member(other_home.path(), &config, OTHER_TOKEN);
    let status = until(
        120,
        "missing independent decision",
        [&rig.server, &other],
        async || {
            let status = judged(host, &missing).await;
            (!matches!(status, TrustedJobStatus::Pending { .. })).then_some(status)
        },
    )
    .await;
    assert!(matches!(status, TrustedJobStatus::Completed {
        outcome, failure_class: Some(class), trusted: true, verified: false, ..
    } if outcome == "failed" && class == "proof_rejected"));
    assert_eq!(votes(), 2);
    assert_eq!(host.enqueue(&good).await.1["status"], "replayed");
    assert_eq!(host.status("consecutive").await, original);
    drop(other);
    drop(database);
    (rig, good, missing)
}
/// Check two signed decisions on a fresh snapshot only. This cannot assess
/// the availability of historical keys or the state of another deployment.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PMEV_PREVIOUS_SERVER and the real two-member Lean test prerequisites"]
async fn rollback_preserves_independently_confirmed_pair() {
    let (rig, good, missing) = confirmed_consecutive_pair().await;
    let host = &rig.host;
    let original = host.status("consecutive").await;
    let negative = host.status("missing-parent").await;
    for (view, task, outcome) in [
        (&original, &good, "passed"),
        (&negative, &missing, "failed"),
    ] {
        assert_eq!(view.0, 200);
        let signed = &view.1["signed"];
        assert!(mac_is_valid(RECEIPT, signed));
        let payload: Value = serde_json::from_str(signed["payload"].as_str().unwrap()).unwrap();
        assert_eq!(payload.as_object().unwrap().len(), 19);
        assert_eq!(payload["outcome"], outcome);
        assert!(payload["request_id"] == task["request"]["request_id"]);
        assert!(payload["content_sha256"] == task["request"]["content_sha256"]);
        assert_eq!(payload["attempt"], view.1["attempts"]);
    }
    let snapshot = tempfile::tempdir().unwrap();
    let target = snapshot.path().join("store");
    fs::create_dir(&target).unwrap();
    let source = rig.dir.path().join("store");
    let start = Instant::now();
    {
        let db = rusqlite::Connection::open_with_flags(
            source.join(DATABASE),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        db.execute("VACUUM INTO ?1", [target.join(DATABASE).to_str().unwrap()])
            .unwrap();
    }
    {
        let db = rusqlite::Connection::open_with_flags(
            target.join(DATABASE),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        assert_eq!(
            db.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))
                .unwrap(),
            "ok"
        );
    }
    for entry in fs::read_dir(&source).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target.join(entry.file_name()));
        }
    }
    let backup = start.elapsed().as_millis();
    let previous = setting("PMEV_PREVIOUS_SERVER");
    assert_ne!(sha256(&previous), sha256(&common::real_server_binary()));
    let clock = Instant::now();
    drop(rig.server);
    let mut cmd = Command::new(previous);
    cmd.env_clear().envs(common::vars(snapshot.path()));
    let old = Process::spawn(cmd);
    let restored = Host::new(old.address("L1"), SUBMIT);
    assert_eq!(restored.get("/healthz").await.0, 200);
    let ready = clock.elapsed().as_millis();
    for (id, before) in [("consecutive", &original), ("missing-parent", &negative)] {
        let after = restored.status(id).await;
        assert_eq!(after.0, 200);
        assert!(after.1["signed"] == before.1["signed"]);
        assert!(mac_is_valid(RECEIPT, &after.1["signed"]));
    }
    assert!(says_passed(&judged(&restored, &good).await));
    assert!(
        matches!(judged(&restored,&missing).await, TrustedJobStatus::Completed {
        outcome, failure_class: Some(class), trusted: true, verified: false, ..
    } if outcome=="failed" && class=="proof_rejected")
    );
    println!("[rollback-pair] passed=1 rejected=1 votes=2 sqlite_ms={backup} ready_ms={ready} verified_ms={}",clock.elapsed().as_millis());
}
