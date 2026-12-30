#[tokio::test]
async fn a_job_is_accepted_replayed_and_reported() {
    let dir = tempfile::tempdir().unwrap();
    let running = Running::start(config(&vars(dir.path()))).await;
    let host = running.host("L1");
    let body = payload("req-1");

    let (status, reply) = host.enqueue(&body).await;
    assert_eq!(status, 200);
    assert_eq!(
        (&reply["status"], &reply["request_id"]),
        (&json!("enqueued"), &json!("req-1"))
    );
    let (status, reply) = host.enqueue(&body).await;
    assert_eq!(status, 200);
    assert_eq!(
        (&reply["status"], &reply["request_id"]),
        (&json!("replayed"), &json!("req-1"))
    );

    let (status, view) = host.status("req-1").await;
    assert_eq!(status, 200);
    assert_eq!(view["request"], body["request"]);
    assert_eq!(view["state"], "queued");
    assert_eq!(view["attempts"], 0);
    assert!(view.as_object().unwrap().contains_key("signed") && view["signed"].is_null());

    assert_eq!(host.status("req-unknown").await, (404, error("not_found")));
    running.stop().await;
}

#[tokio::test]
async fn every_changed_request_field_is_a_conflict() {
    let dir = tempfile::tempdir().unwrap();
    let running = Running::start(config(&vars(dir.path()))).await;
    let host = running.host("L1");
    assert_eq!(host.enqueue(&payload("req-1")).await.0, 200);

    for (field, value) in [
        ("project_id", json!("project-2")),
        ("bench_id", json!("lean4-glue")),
        ("manifest_version", json!("m2")),
        ("work_id", json!("work-2")),
        ("work_version", json!(2)),
        ("delivery_id", json!("delivery-2")),
    ] {
        let mut changed = payload("req-1");
        changed["request"][field] = value;
        assert_eq!(
            host.enqueue(&changed).await,
            (409, error("request_conflict")),
            "{field}"
        );
    }
    // Another source changes content_sha256.
    let other = payload_for(
        "req-1",
        "lean4:l1",
        "env-v1",
        "theorem Demo.ok : True := by trivial\n",
    );
    assert_eq!(host.enqueue(&other).await, (409, error("request_conflict")));
    // The stored job is untouched.
    assert_eq!(
        host.status("req-1").await.1["request"],
        payload("req-1")["request"]
    );
    running.stop().await;
}

#[tokio::test]
async fn invalid_requests_get_the_codes_of_the_previous_verifier() {
    let dir = tempfile::tempdir().unwrap();
    let running = Running::start(config(&vars(dir.path()))).await;
    let host = running.host("L1");
    let lean = "/v1/enqueue-lean";

    let trailing = format!("{}}}", payload("req-1"));
    for bytes in [&b""[..], b"{", b"\xff\xfe", trailing.as_bytes()] {
        assert_eq!(
            host.post_bytes(lean, bytes.to_vec()).await.0,
            400,
            "{bytes:?}"
        );
    }
    // Well-formed JSON of the wrong shape.
    let mut unknown = payload("req-1");
    unknown["directory"] = json!("/srv/lean");
    let mut missing = payload("req-1");
    missing["request"]
        .as_object_mut()
        .unwrap()
        .remove("work_id");
    for body in [json!([]), json!({}), unknown, missing] {
        assert_eq!(host.post(lean, &body).await.0, 422, "{body}");
    }
    // Right shape, invalid content.
    let mut digest = payload("req-1");
    digest["source"] = json!("theorem Demo.ok : True := sorry\n");
    let mut id = payload("req-1");
    id["request"]["request_id"] = json!("../../etc/passwd");
    let mut version = payload("req-1");
    version["request"]["work_version"] = json!(0);
    let mut sorry = payload("req-1");
    sorry["allow_sorry"] = json!(true);
    for body in [digest, id, version, sorry] {
        assert_eq!(
            host.post(lean, &body).await,
            (400, error("invalid_request")),
            "{body}"
        );
    }
    assert_eq!(host.status("../x").await, (400, error("invalid_request")));
    assert_eq!(
        host.post("/v1/status", &json!({"request_id": 7})).await.0,
        422
    );
    // Without same-host plans, `/v1/enqueue` points to the data-only endpoint.
    let request = payload("req-1")["request"].clone();
    assert_eq!(
        host.post("/v1/enqueue", &request).await,
        (422, error("lean_payload_required"))
    );
    assert_eq!(host.post("/v1/nothing", &json!({})).await.0, 404);
    assert_eq!(host.get("/v1/status").await.0, 405);
    assert_eq!(host.status("req-1").await.0, 404, "nothing was stored");
    running.stop().await;
}

#[test]
fn requests_round_trip_through_the_contract() {
    let request: Request = serde_json::from_value(payload("req-1")["request"].clone()).unwrap();
    assert!(request.validate().is_ok());
}
