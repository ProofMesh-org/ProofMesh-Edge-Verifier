use super::*;
use crate::config::Secret;
use axum::{
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
    routing::post as route,
    Json, Router,
};
use serde_json::{json, Value};

const ID: &str = "20300119-0000-4000-8000-000000000001";

async fn callback() -> CallbackConfig {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = CallbackConfig {
        origin: format!("http://{}", listener.local_addr().unwrap()),
        token: Secret::new("t".repeat(40)).unwrap(),
    };
    let app = Router::new()
        .route("/api/internal/verifiers/formal/permit", route(permit))
        .route("/api/internal/verifiers/formal/decide", route(decision));
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    endpoint
}

fn center(headers: &HeaderMap) -> bool {
    headers["authorization"] == format!("Bearer {}", "t".repeat(40))
}

async fn permit(headers: HeaderMap, Json(input): Json<Value>) -> Response {
    if !center(&headers)
        || headers.get_all("x-pmev-worker-token").iter().count() != 1
        || headers["x-pmev-worker-token"] != "pmt_mock"
        || input.as_object().unwrap().len() != 3
        || input.to_string().contains("pmt_")
    {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    match input["member_id"].as_str() {
        Some("granted") => Json(json!({
            "member_id": input["member_id"], "worker_id": input["worker_id"],
            "scope": input["scope"], "generation": 1, "permit_id": ID,
            "expires_at": (now_ms() / 1000 + 60)
        }))
        .into_response(),
        Some("denied") => StatusCode::FORBIDDEN.into_response(),
        Some("redirect") => {
            Redirect::temporary("/api/internal/verifiers/formal/permit").into_response()
        }
        _ => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

async fn decision(headers: HeaderMap, Json(input): Json<Value>) -> Response {
    if !center(&headers) || headers.contains_key("x-pmev-worker-token") {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let answer = |approved| Json(json!({"decision_id":ID,"approved":approved})).into_response();
    match input["attempt"].as_u64() {
        Some(1) => answer(true),
        Some(2) => answer(false),
        Some(3) => StatusCode::FORBIDDEN.into_response(),
        Some(4) => StatusCode::CONFLICT.into_response(),
        Some(5) => Json(json!({"approved":true})).into_response(),
        Some(8) => Json(json!({"approved":false,"retired":true,"decision_id":ID})).into_response(),
        Some(9) => Json(json!({"approved":true,"retired":true,"decision_id":ID})).into_response(),
        Some(6) => Json(json!({"approved":true,"decision_id":"invalid\n"})).into_response(),
        _ => Json(json!({"approved":true,"decision_id":ID,"ignored":"x".repeat(MAX_REPLY)}))
            .into_response(),
    }
}

#[tokio::test]
async fn formal_host_permit_keeps_credentials_out_of_json() {
    let callback = callback().await;
    let client = HostAuth::http_client().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert("authorization", "Bearer pmt_mock".parse().unwrap());
    let token = AccessToken::from_headers(&headers).unwrap();
    assert!(token.worker_header().unwrap().is_sensitive());
    let worker = token.worker_id();
    let scope = sha256_hex(b"test");
    for member in ["granted", "denied", "redirect", "down"] {
        let request = PermitRequest {
            worker_id: &worker,
            member_id: member,
            scope: &scope,
        };
        let result = post(&client, &callback, "permit", Some(&token), &request).await;
        match member {
            "granted" => {
                let grant: Grant = serde_json::from_slice(&result.unwrap().unwrap()).unwrap();
                assert_eq!(grant.permit_id, ID);
                assert_eq!(grant.worker_id, worker);
                assert_eq!(grant.scope, scope);
                assert_eq!(grant.member_id, member);
            }
            "denied" => assert_eq!(result, Ok(None)),
            _ => assert_eq!(result, Err(UNKNOWN)),
        }
    }
}

#[tokio::test]
async fn formal_host_only_explicit_decisions_thaw_reviews() {
    let callback = callback().await;
    tokio::task::spawn_blocking(move || {
        for attempt in 1..=9 {
            let request = DecisionRequest {
                request_id: "pmformal-test".into(),
                request_sha256: sha256_hex(b"test"),
                worker_id: "draft-abbaabbaabba".into(),
                member_id: "worker".into(),
                scope: sha256_hex(b"scope"),
                permit_id: Some(ID.into()),
                generation: 1,
                lease_id: "lease-1234567890abcdef".into(),
                lease_epoch: 1,
                attempt,
                certificate_sha256: Some(sha256_hex(b"cert")),
                passed: true,
            };
            let decision = decide(&callback, &request);
            if attempt <= 2 || attempt == 8 {
                assert_eq!(
                    decision,
                    Ok(Decision {
                        decision_id: ID.into(),
                        approved: attempt == 1,
                        retired: attempt == 8,
                    })
                );
            } else {
                assert_eq!(decision, Err(UNKNOWN));
            }
        }
    })
    .await
    .unwrap();
}

#[test]
fn formal_host_canonical_envelope_binds_all_request_fields() {
    let canonical = format!(
        concat!(
            r#"{{"bench_id":"b","capability":"lean4:l1","content_sha256":"{}","#,
            r#""delivery_id":"d","environment_id":"env","manifest_version":"v1","#,
            r#""project_id":"p","request_id":"pmformal-r","schema_version":1,"work_id":"w","work_version":1}}"#
        ),
        "a".repeat(64)
    );
    let mut request: Request = serde_json::from_str(&canonical).unwrap();
    assert_eq!(request_sha256(&request), sha256_hex(canonical.as_bytes()));
    request.delivery_id = "other".into();
    assert_ne!(request_sha256(&request), sha256_hex(canonical.as_bytes()));
}
