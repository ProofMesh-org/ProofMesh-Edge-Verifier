//! The Host endpoints are loopback test doubles. The worker, SQLite store,
//! signed packs, Lean, independent statement check, replay and signer are real.
use super::*;
use axum::Json;

const REVIEWER: &str = "central-reviewer";
const MEMBER: &str = "formal-applicant";
const CENTER: &str = "formal-center";
const POOL: &str = "test-pool";
const PERMIT: &str = "45e93d74-1ad5-4da8-97fd-8dc588ed3c76";
const REJECTION: &str = "9209b7f7-17b8-414f-8ceb-63b25efaa924";
const DECISION: &str = "4302decd-c673-460b-ae48-ed2e52347dec";

#[derive(Default)]
struct Authority {
    expires: u64,
    enabled: AtomicBool,
    denials: AtomicUsize,
    decisions: Mutex<Vec<Value>>,
}

fn bearer(headers: &HeaderMap, expected: &str) -> bool {
    headers
        .get(header::AUTHORIZATION)
        .is_some_and(|h| h.as_bytes() == format!("Bearer {expected}").as_bytes())
}

async fn health(headers: HeaderMap) -> Result<Json<Value>, StatusCode> {
    if bearer(&headers, OTHER_TOKEN) {
        return Ok(Json(
            json!({"ok": true, "member_id": REVIEWER, "role": "trusted_verifier"}),
        ));
    }
    if !bearer(&headers, WORKER_TOKEN) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(Json(
        json!({"ok":true,"member_id":MEMBER,"role":"draft_verifier"}),
    ))
}

async fn permit(
    State(auth): State<Arc<Authority>>,
    headers: HeaderMap,
    Json(request): Json<Value>,
) -> Result<Json<Value>, StatusCode> {
    if !bearer(&headers, CALLBACK)
        || headers
            .get("x-pmev-worker-token")
            .is_none_or(|h| h != WORKER_TOKEN)
        || request["member_id"] != MEMBER
        || request["worker_id"] != edge_worker_id(WORKER_TOKEN)
        || request["scope"].as_str().is_none_or(|s| s.len() != 64)
    {
        return Err(StatusCode::UNAUTHORIZED);
    }
    if !auth.enabled.load(Ordering::SeqCst) {
        auth.denials.fetch_add(1, Ordering::SeqCst);
        return Err(StatusCode::FORBIDDEN);
    }
    let expires = auth.expires;
    Ok(Json(json!({
        "permit_id": PERMIT, "generation": 7, "expires_at": expires,
        "worker_id": request["worker_id"], "member_id": MEMBER, "scope": request["scope"],
    })))
}

async fn decide(
    State(auth): State<Arc<Authority>>,
    headers: HeaderMap,
    Json(request): Json<Value>,
) -> Result<Json<Value>, StatusCode> {
    if !bearer(&headers, CALLBACK) || headers.contains_key("x-pmev-worker-token") {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let decision = if request["passed"] == true {
        DECISION
    } else {
        REJECTION
    };
    auth.decisions.lock().unwrap().push(request);
    Ok(Json(
        json!({"decision_id":decision,"approved":auth.enabled.load(Ordering::SeqCst)}),
    ))
}

async fn host_double(auth: Arc<Authority>) -> String {
    let app = axum::Router::new()
        .route("/api/health", axum::routing::get(health))
        .route(
            "/api/internal/verifiers/formal/permit",
            axum::routing::post(permit),
        )
        .route(
            "/api/internal/verifiers/formal/decide",
            axum::routing::post(decide),
        )
        .with_state(auth);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    origin
}

fn request(seed: &str, submitter: &str) -> Value {
    let id = format!("pmformal-{}", hex::encode(Sha256::digest(seed)));
    let mut payload = job(
        &id,
        FORMAL,
        "theorem Demo.firstFormal : Chain.two + Chain.two = 4",
        "rfl",
        &["Chain.Base"],
    );
    payload["submitter_member_id"] = json!(submitter);
    payload
}

async fn admit(server: &Process, payload: &Value, expected: StatusCode) -> Value {
    let response = reqwest::Client::builder()
        .no_proxy()
        .build()
        .unwrap()
        .post(format!("http://{}/v1/admit-lean", server.address("L1")))
        .bearer_auth(SUBMIT)
        .header("content-type", "application/json")
        .header("x-proofmesh-pool-id", POOL)
        .header("x-proofmesh-public-l1", "1")
        .body(payload.to_string())
        .send()
        .await
        .unwrap();
    let status = response.status();
    let view: Value = serde_json::from_slice(&response.bytes().await.unwrap()).unwrap();
    assert_eq!(status, expected, "{view}");
    if expected == StatusCode::SERVICE_UNAVAILABLE {
        assert_eq!(view["sealed"], true);
        assert_eq!(view["request_id"], payload["request"]["request_id"]);
    }
    view
}

async fn free_formal(host: &Host) -> u64 {
    let (code, text) = host.get("/v1/stats").await;
    assert_eq!(code, 200);
    let stats: Value = serde_json::from_str(&text).unwrap();
    let miner = stats["workers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["worker_id"] == edge_worker_id(WORKER_TOKEN))
        .unwrap();
    assert_eq!(miner["trusted"], false);
    stats["pool_v2"]["formal_compute"]["free"].as_u64().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs pmev-worker, a sandbox, PMEV_TEST_LEAN, PMEV_KPROOF_EXPORT and PMEV_REPLAY"]
async fn real_formal_compute_requires_a_permit_and_independent_review() {
    let auth = Arc::new(Authority {
        expires: std::time::UNIX_EPOCH.elapsed().unwrap().as_secs() + 1800,
        ..Default::default()
    });
    let origin = host_double(auth.clone()).await;
    let rig = real_chain_configured(false, false, &origin, |vars| {
        for (name, value) in [
            ("PM_VERIFY_EDGE_DRAFT_PROBATION", "1"),
            ("PM_VERIFY_EDGE_FORMAL_COMPUTE", "1"),
            ("PM_VERIFY_WORKER_ID", CENTER),
            (
                "PM_VERIFY_FORMAL_REVIEWER_WORKER",
                edge_worker_id(OTHER_TOKEN).as_str(),
            ),
            ("PM_VERIFY_EDGE_CENTRAL_MEMBERS", REVIEWER),
            ("PMEV_ADMIT_POOL_ID", POOL),
        ] {
            vars.insert(name.into(), value.into());
        }
    })
    .await;
    let db = probe_db(&rig);
    let count = |sql: &str| db.query_row(sql, [], |r| r.get::<_, u32>(0)).unwrap();
    assert_eq!(count("SELECT count(*) FROM jobs"), 0);
    let worker = start_worker(rig.home.path(), &rig.config);
    let both = [&rig.server, &worker];

    // Explicitly refusing a formal permit must not block drafts.
    until(480, "no draft-only capacity", both, async || {
        let stats = draft_pool(&rig.host).await;
        (stats["draft_workers"] == 1 && auth.denials.load(Ordering::SeqCst) > 0).then_some(())
    })
    .await;
    assert_eq!(free_formal(&rig.host).await, 0);
    assert_eq!(
        count("SELECT count(*) FROM jobs WHERE canary_kind='draft_probe' AND state='completed'"),
        8
    );
    assert_eq!(
        count(
            "SELECT count(*) FROM job_leases JOIN jobs USING(job_id) WHERE capability='lean4:l1'"
        ),
        0
    );
    let denied = request("denied", "someone");
    admit(&rig.server, &denied, StatusCode::SERVICE_UNAVAILABLE).await;
    let draft = job(
        "before-permit",
        DRAFT,
        "theorem Demo.draft : Chain.two = 2",
        "rfl",
        &["Chain.Base"],
    );
    assert_eq!(rig.host.enqueue(&draft).await.1["status"], "enqueued");
    until(180, "draft not processed", both, async || {
        matches!(
            judged(&rig.host, &draft).await,
            TrustedJobStatus::DraftCompleted { outcome, worker_id: Some(id), .. }
            if outcome == "passed" && id == edge_worker_id(WORKER_TOKEN)
        )
        .then_some(())
    })
    .await;
    assert_eq!(
        rig.host.status("before-permit").await.1.get("signed"),
        Some(&Value::Null)
    );
    println!("permit refused: eight draft probes and one real draft, no formal lease");

    auth.enabled.store(true, Ordering::SeqCst);
    until(360, "no formal trial", both, async || {
        (count("SELECT count(*) FROM jobs WHERE canary_kind='formal_probe' AND state='completed'")
            == 2)
            .then_some(())
    })
    .await;
    assert_eq!(
        count(
            "SELECT count(*) FROM formal_progress WHERE positive=1 AND negative=1
        AND caught=0 AND approved=0 AND failed=0"
        ),
        1
    );
    let unsigned_probes = count(
        "SELECT count(*) FROM jobs j JOIN job_leases l USING(job_id)
         JOIN formal_leases f USING(lease_id) WHERE j.canary_kind='formal_probe'
         AND f.purpose='probe' AND NOT l.trusted AND j.state='completed'
         AND j.signed_mac IS NULL AND j.signed_payload IS NULL
         AND ((j.outcome='passed' AND l.kproof_size_bytes>0)
           OR (j.outcome='failed' AND l.kproof_sha256 IS NULL))",
    );
    assert_eq!(unsigned_probes, 2);
    assert!(auth.decisions.lock().unwrap().is_empty());
    assert_eq!(free_formal(&rig.host).await, 0);
    admit(
        &rig.server,
        &request("offline", "someone"),
        StatusCode::SERVICE_UNAVAILABLE,
    )
    .await;
    let review_home = tempfile::tempdir().unwrap();
    let reviewer = start_member(review_home.path(), &rig.config, OTHER_TOKEN);
    until(
        120,
        "no capacity when reviewer came online",
        [&rig.server, &reviewer],
        async || (free_formal(&rig.host).await == 1).then_some(()),
    )
    .await;
    println!("reviewer offline: no formal admission; online: restricted capacity");
    admit(&rig.server, &denied, StatusCode::SERVICE_UNAVAILABLE).await;
    admit(
        &rig.server,
        &request("self", MEMBER),
        StatusCode::SERVICE_UNAVAILABLE,
    )
    .await;
    let work = request("first", "someone");
    assert_eq!(
        admit(&rig.server, &work, StatusCode::OK).await["status"],
        "enqueued"
    );
    let verdict = until(240, "no independently signed answer", both, async || {
        let status = judged(&rig.host, &work).await;
        (!matches!(status, TrustedJobStatus::Pending { .. })).then_some(status)
    })
    .await;
    assert!(
        matches!(
            &verdict,
            TrustedJobStatus::Completed { outcome, verified: true, trusted: true, .. }
            if outcome == "passed"
        ),
        "{verdict:?}"
    );
    let id = work["request"]["request_id"].as_str().unwrap();
    let view = rig.host.status(id).await.1;
    assert!(mac_is_valid(RECEIPT, &view["signed"]));
    let receipt: Value = serde_json::from_str(view["signed"]["payload"].as_str().unwrap()).unwrap();
    assert_eq!(receipt["worker_id"], CENTER);
    assert_eq!(
        receipt["detail"].as_str().unwrap().lines().next(),
        Some(format!("pmev-decision-v1 {DECISION}").as_str())
    );
    let (lease, digest): (String, String) = db.query_row(
        "SELECT l.lease_id,l.kproof_sha256
         FROM jobs j JOIN job_leases l ON j.winner_lease_id=l.lease_id
         JOIN formal_leases f ON f.lease_id=l.lease_id JOIN formal_decisions d ON d.lease_id=l.lease_id
         WHERE j.request_id=?1 AND d.decision_id=?2 AND f.purpose='work'
         AND l.worker_id=?3 AND NOT l.trusted AND l.kproof_size_bytes>0 AND l.central_attempts>0",
        [id, DECISION, &edge_worker_id(WORKER_TOKEN)],
        |r| Ok((r.get(0)?, r.get(1)?)),
    ).unwrap();
    {
        let decisions = auth.decisions.lock().unwrap();
        assert_eq!(decisions.len(), 1);
        let d = &decisions[0];
        assert_eq!(d["request_id"], id);
        assert_eq!(d["lease_id"], lease);
        assert_eq!(d["generation"], 7);
        assert_eq!(d["permit_id"], PERMIT);
        assert_eq!(d["passed"], true);
        assert_eq!(d["certificate_sha256"], digest);
    }
    assert_eq!(
        count("SELECT count(*) FROM formal_progress WHERE approved=1 AND caught=0"),
        1
    );
    assert_eq!(
        count("SELECT count(*) FROM workers WHERE member_id='formal-applicant' AND trust_state='probation' AND canary_passed=0"),
        1
    );
    println!("real formal probes, independent replay, one signed decision; worker still untrusted");

    rejected_by_reviewer(&rig, &worker, &auth).await;
    assert_eq!(
        count("SELECT count(*) FROM formal_progress WHERE approved=1 AND caught=0"),
        1
    );
    auth.enabled.store(false, Ordering::SeqCst);
    until(
        120,
        "withdrawn generation remains active",
        both,
        async || {
            (count("SELECT count(*) FROM formal_permits WHERE revoked AND generation=7") == 1
                && free_formal(&rig.host).await == 0)
                .then_some(())
        },
    )
    .await;
    admit(
        &rig.server,
        &request("after-revocation", "someone"),
        StatusCode::SERVICE_UNAVAILABLE,
    )
    .await;
    assert_eq!(
        admit(&rig.server, &work, StatusCode::OK).await["status"],
        "replayed"
    );
    assert_eq!(rig.host.status(id).await.1, view);
    assert_eq!(auth.decisions.lock().unwrap().len(), 2);
    println!("withdrawal stops new orders; accepted work replays once");
}

async fn rejected_by_reviewer(rig: &RealChain, worker: &Process, authority: &Authority) {
    let id = format!("pmformal-{}", hex::encode(Sha256::digest("wrong")));
    let mut wrong = job(
        &id,
        FORMAL,
        "theorem Demo.wrong : (5 : Nat) + 3 = 9",
        "by exact Eq.refl 8",
        &[],
    );
    wrong["request"]["work_id"] = json!("wrong-work");
    let both = [&rig.server, worker];
    until(120, "capacity after signed pass", both, async || {
        (free_formal(&rig.host).await == 1).then_some(())
    })
    .await;
    assert_eq!(
        admit(&rig.server, &wrong, StatusCode::OK).await["status"],
        "enqueued"
    );
    let verdict = until(240, "no independent rejection", both, async || {
        let status = judged(&rig.host, &wrong).await;
        (!matches!(status, TrustedJobStatus::Pending { .. })).then_some(status)
    })
    .await;
    assert!(
        matches!(
            &verdict,
            TrustedJobStatus::Completed {
                outcome, failure_class: Some(reason), verified: false, trusted: true, ..
            } if outcome == "failed" && reason == "proof_rejected"
        ),
        "{verdict:?}"
    );
    let db = probe_db(rig);
    let count: u32 = db
        .query_row(
            "SELECT count(*) FROM jobs j
            JOIN job_leases a USING(job_id)
            JOIN job_leases b ON b.lease_id=j.winner_lease_id
            JOIN formal_decisions d ON d.lease_id=b.lease_id
            WHERE j.request_id=?1 AND a.epoch<b.epoch AND NOT a.trusted AND b.trusted
              AND a.worker_id=?2 AND b.worker_id=?3 AND a.started_at_ms IS NOT NULL
              AND b.reported_outcome='failed' AND d.decision_id=?4",
            [
                id.as_str(),
                &edge_worker_id(WORKER_TOKEN),
                &edge_worker_id(OTHER_TOKEN),
                REJECTION,
            ],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 1);
    let replies = authority.decisions.lock().unwrap();
    assert_eq!(replies.len(), 2);
    assert_eq!(replies[1]["request_id"], id);
    assert_eq!(replies[1]["worker_id"], edge_worker_id(OTHER_TOKEN));
    assert_eq!(replies[1]["permit_id"], Value::Null);
    assert_eq!(replies[1]["passed"], false);
    println!("two real leases, only the independent reviewer could reject");
}
