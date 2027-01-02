#[tokio::test]
async fn admission_pool_auth_scope_and_durable_refusal() {
    use sha2::{Digest, Sha256};
    let dir = tempfile::tempdir().unwrap();
    let mut settings = vars(dir.path());
    let server = Running::start(config(&settings)).await;
    let host = server.host("L1");
    let mut draft = payload("control");
    draft["request"]["capability"] = json!("lean4:l1-draft");
    assert_eq!(host.post("/v1/admit-lean", &draft).await.0, 404);
    assert!(read_stats(&host).await.get("pool_v2").is_none());
    server.stop().await;

    settings.insert("PMEV_ADMIT_POOL_ID".into(), "pool".into());
    let server = Running::start(config(&settings)).await;
    let host = server.host("L1");
    let l1 = read_stats(&host).await;
    let ax = read_stats(&server.host("AXIOMS")).await;
    assert_eq!(l1["pool_id"], "pool");
    assert_eq!(l1["details_lane_id"], "L1");
    assert_eq!(ax["details_lane_id"], "AXIOMS");
    assert_eq!(ax["pool_v2"]["pool_id"], "pool");
    assert_eq!(ax["pool_v2"]["l1_environment"], "env-v1");
    assert_eq!(ax["pool_v2"]["cohort"], l1["pool_v2"]["cohort"]);
    assert_eq!(l1["pool_v2"]["shared_free"], 0);
    assert_eq!(l1["pool_v2"]["review_ready"], false);
    assert_eq!(host.post("/v1/admit-lean", &draft).await.0, 422);
    let address = server.address("L1");
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let bytes = serde_json::to_vec_pretty(&draft).unwrap();
    let post = |pool: &str| {
        client
            .post(format!("http://{address}/v1/admit-lean"))
            .bearer_auth(SUBMIT)
            .header("x-proofmesh-pool-id", pool)
    };
    let wrong = post("wrong").body(bytes.clone()).send().await.unwrap();
    assert_eq!(wrong.status(), 422);
    let duplicate = post("pool")
        .header("x-proofmesh-pool-id", "pool")
        .body(bytes.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(duplicate.status(), 422);
    let formal = payload(&format!("pmformal-{}", "1".repeat(64)));
    assert_eq!(host.enqueue(&formal).await.0, 422);
    let unauthorized = post("pool")
        .header("x-proofmesh-public-l1", "1")
        .body(formal.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(unauthorized.status(), 422);

    let refused = post("pool").body(bytes.clone()).send().await.unwrap();
    assert_eq!(refused.status(), 503);
    let body: Value = serde_json::from_slice(&refused.bytes().await.unwrap()).unwrap();
    assert_eq!(
        body,
        json!({"error":"queue_capacity_exceeded","pool_id":"pool",
        "request_id":"control","body_sha256":hex::encode(Sha256::digest(&bytes)),"sealed":true})
    );
    let mut changed = draft.clone();
    changed["request"]["delivery_id"] = json!("another");
    assert_eq!(
        post("pool")
            .body(changed.to_string())
            .send()
            .await
            .unwrap()
            .status(),
        409
    );
    assert_eq!(host.status("control").await.0, 404);
    server.stop().await;

    // Turning the feature off does not lift a refusal on another lane.
    settings.remove("PMEV_ADMIT_POOL_ID");
    let server = Running::start(config(&settings)).await;
    assert_eq!(server.host("L1").enqueue(&draft).await.0, 409);
    assert_eq!(
        server
            .host("AXIOMS")
            .enqueue(&axioms_payload("control"))
            .await
            .0,
        409
    );
    assert_eq!(server.host("L1").enqueue(&payload("legacy")).await.0, 200);
    server.stop().await;
}
