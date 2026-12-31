use super::*;
use futures_util::future::BoxFuture;
use tokio::time::timeout;

const FIRST: &str = "0123456789abcdef0123456789abcdef";
const NEXT: &str = "fedcba9876543210fedcba9876543210";

fn withdrawal(node: &Node<'_>, id: &str) -> ClaimWithdrawRequest {
    ClaimWithdrawRequest {
        protocol_version: EDGE_PROTOCOL_VERSION,
        worker_id: node.worker_id.clone(),
        poll_id: id.into(),
    }
}

async fn withdraw(node: &Node<'_>, id: &str) -> Answer {
    node.json(PATH_CLAIM_WITHDRAW, &withdrawal(node, id)).await
}

fn claim(node: &Node<'_>, id: Option<&str>) -> reqwest::RequestBuilder {
    timed_claim(node, id, 20)
}

fn timed_claim(node: &Node<'_>, id: Option<&str>, wait_secs: u8) -> reqwest::RequestBuilder {
    let body = claim_request(&node.worker_id, wait_secs, "lean4:l1")
        .encode()
        .unwrap();
    let request = node
        .post(PATH_CLAIM)
        .header("content-type", "application/json")
        .body(body);
    match id {
        Some(id) => request.header(HEADER_CLAIM_ID, id),
        None => request,
    }
}

async fn send(request: reqwest::RequestBuilder) -> Answer {
    let response = request.send().await.unwrap();
    (
        response.status().as_u16(),
        response.bytes().await.unwrap().to_vec(),
    )
}

fn registrations(rig: &Rig) -> u64 {
    rig.rendered()
        .lines()
        .find_map(|line| line.strip_prefix("pmev_edge_claims_queued_total "))
        .expect("missing dispatch registration count")
        .parse()
        .unwrap()
}

/// Keep the upstream HTTP request alive like a relay that has not propagated
/// the miner's disconnect. Do not consume its response until the test asks.
struct Upstream(BoxFuture<'static, Answer>);

impl Upstream {
    fn new(request: reqwest::RequestBuilder) -> Self {
        Self(Box::pin(send(request)))
    }

    async fn finish(self) -> Answer {
        timeout(Duration::from_secs(5), self.0)
            .await
            .expect("20s poll was not woken")
    }
}

async fn queued(node: &Node<'_>, id: Option<&str>) -> Upstream {
    let rig = node.rig;
    let before = registrations(rig);
    let mut poll = Upstream::new(claim(node, id));
    tokio::select! {
        reply = &mut poll.0 => panic!("poll exited before registration: {:?}", code(&reply)),
        () = rig.eventually("claim queued", |r| registrations(r) > before) => {}
    }
    poll
}

fn assignment(answer: &Answer) -> LeaseRef {
    assert_eq!(answer.0, 200, "{:?}", code(answer));
    lease_of(&ClaimAssignment::decode(&answer.1).unwrap())
}

#[tokio::test]
async fn a_normally_expired_tagged_poll_is_no_longer_withdrawable() {
    let rig = rig().await;
    let node = rig.node(1).await;
    let before = registrations(&rig);
    let answer = send(timed_claim(&node, Some(FIRST), 1)).await;
    assert_eq!(answer, (204, vec![]));
    assert_eq!(registrations(&rig), before + 1);
    refused(&withdraw(&node, FIRST).await, 409, "invalid_request");
    let next = queued(&node, Some(NEXT)).await;
    assert_eq!(withdraw(&node, NEXT).await, (204, vec![]));
    assert_eq!(next.finish().await, (204, vec![]));
}

#[tokio::test]
async fn a_withdrawn_poll_behind_a_buffering_relay_never_takes_the_next_job() {
    let rig = rig().await;
    let (a, b) = (rig.node(1).await, rig.node(2).await);
    let upstream = queued(&a, Some(FIRST)).await;
    assert_eq!(withdraw(&a, FIRST).await, (204, vec![]));
    rig.enqueue("after-stop");
    assert_eq!(upstream.finish().await, (204, vec![]));

    // Inspect the ledger before B polls. A replacement poll must not be
    // needed to free this job, even transiently.
    assert_eq!(rig.state("after-stop"), InternalJobState::Queued);
    assert!(rig
        .store
        .lease_history("L1", "after-stop")
        .unwrap()
        .is_empty());
    assert_eq!(rig.store.active_leases(&a.worker_id, now_ms()), Ok(0));
    refused(&withdraw(&a, FIRST).await, 409, "invalid_request");
    let lease = lease_of(&b.claim().await);
    let history = rig.store.lease_history("L1", "after-stop").unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].lease.worker_id, b.worker_id);
    assert_eq!(history[0].lease.lease_id, lease.lease_id);
    assert_eq!(history[0].lease.attempt, 1);
    assert_eq!(b.start(&lease).await.0, 200);
}

#[tokio::test]
async fn a_duplicate_already_in_flight_cannot_outlive_a_successful_withdrawal() {
    let rig = rig().await;
    let node = rig.node(1).await;
    let original = queued(&node, Some(FIRST)).await;
    // A buffering intermediary sent the same poll twice. Both have reached
    // the dispatcher. An arrival *after* withdrawal is a separate limitation.
    let duplicate = queued(&node, Some(FIRST)).await;
    assert_eq!(withdraw(&node, FIRST).await, (204, vec![]));
    rig.enqueue("after-duplicate");
    assert_eq!(original.finish().await, (204, vec![]));
    assert_eq!(duplicate.finish().await, (204, vec![]));
    assert!(rig
        .store
        .lease_history("L1", "after-duplicate")
        .unwrap()
        .is_empty());
    let next = send(claim(&node, Some(NEXT))).await;
    let lease = assignment(&next);
    assert_eq!(rig.behind(&lease), ("after-duplicate".into(), false));
}

#[tokio::test]
async fn an_early_withdrawal_does_not_cancel_a_future_claim_or_a_delivered_lease() {
    let rig = rig().await;
    let node = rig.node(1).await;
    refused(&withdraw(&node, FIRST).await, 409, "invalid_request");
    let poll = queued(&node, Some(FIRST)).await;
    rig.enqueue("won");
    let lease = assignment(&poll.finish().await);
    refused(&withdraw(&node, FIRST).await, 409, "invalid_request");
    assert_eq!(node.start(&lease).await.0, 200);
    assert_eq!(node.renew(&lease).await.0, 200);
}

#[tokio::test]
async fn a_stale_id_and_repeated_withdrawals_cannot_affect_other_slots() {
    let rig = rig().await;
    let node = rig.node(1).await;
    rig.enqueue("running");
    let running = node.begin().await;
    let old = queued(&node, Some(FIRST)).await;
    let current = queued(&node, Some(NEXT)).await;
    assert_eq!(old.finish().await, (204, vec![]));
    refused(&withdraw(&node, FIRST).await, 409, "invalid_request");
    let (one, two) = tokio::join!(withdraw(&node, NEXT), withdraw(&node, NEXT));
    let (won, lost) = if one.0 == 204 { (one, two) } else { (two, one) };
    assert_eq!(won, (204, vec![]));
    refused(&lost, 409, "invalid_request");
    assert_eq!(current.finish().await, (204, vec![]));
    assert_eq!(rig.store.active_leases(&node.worker_id, now_ms()), Ok(1));
    assert_eq!(node.renew(&running).await.0, 200);
    rig.enqueue("other-slot");
    let other = node.begin().await;
    refused(&withdraw(&node, NEXT).await, 409, "invalid_request");
    assert_eq!(rig.store.active_leases(&node.worker_id, now_ms()), Ok(2));
    assert_eq!(node.renew(&other).await.0, 200);
}

#[tokio::test]
async fn a_poll_waiting_outside_the_queue_can_also_be_woken() {
    let rig = rig().await;
    let node = rig.node(1).await;
    fill_pending_certificates(&rig, &node).await;
    let before = registrations(&rig);
    assert!(!rig.metrics.formal_limited("member-1"));
    let mut poll = Upstream::new(claim(&node, Some(FIRST)));
    tokio::select! {
        reply = &mut poll.0 => panic!("poll exited before cap: {:?}", code(&reply)),
        () = rig.eventually("formal limit", |r| r.metrics.formal_limited("member-1")) => {}
    }
    assert_eq!(withdraw(&node, FIRST).await, (204, vec![]));
    assert_eq!(poll.finish().await, (204, vec![]));
    assert_eq!(registrations(&rig), before);
}

#[tokio::test]
async fn delivery_and_withdrawal_are_mutually_exclusive() {
    let rig = rig().await;
    let node = rig.node(1).await;
    let poll = queued(&node, Some(FIRST)).await;
    rig.enqueue("racing");
    let (cancel, result) = tokio::join!(withdraw(&node, FIRST), poll.finish());
    if cancel.0 == 204 {
        assert_eq!(result, (204, vec![]));
        // An offer already in preparation can still be returning asynchronously.
        rig.eventually("unclaimed job returned", |r| {
            let job = r.store.job("L1", "racing").unwrap().unwrap();
            job.state == InternalJobState::Queued
                && job.attempts == 0
                && r.store.active_leases(&node.worker_id, now_ms()) == Ok(0)
        })
        .await;
        let b = rig.node(2).await;
        assert_eq!(rig.behind(&lease_of(&b.claim().await)).0, "racing");
    } else {
        refused(&cancel, 409, "invalid_request");
        let lease = assignment(&result);
        assert_eq!(node.start(&lease).await.0, 200);
    }
}

#[tokio::test]
async fn no_id_keeps_legacy_claims_working_without_allowing_a_guessed_withdrawal() {
    let rig = rig().await;
    let node = rig.node(1).await;
    let poll = queued(&node, None).await;
    refused(&withdraw(&node, FIRST).await, 409, "invalid_request");
    rig.enqueue("legacy");
    let lease = assignment(&poll.finish().await);
    assert_eq!(rig.behind(&lease).0, "legacy");
}

#[tokio::test]
async fn only_successful_heartbeats_advertise_withdrawal_once() {
    let rig = rig().await;
    let node = rig.stranger(1, "trusted_verifier");
    for profile in [true, false] {
        let response = node
            .post(PATH_HEARTBEAT)
            .header("content-type", "application/json")
            .body(heartbeat(&node.worker_id, profile).encode().unwrap())
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert!(response
            .headers()
            .get_all(HEADER_ACCEPT_CLAIM_WITHDRAW)
            .iter()
            .map(|v| v.as_bytes())
            .eq([ACCEPT_CLAIM_WITHDRAW_VALUE.as_bytes()]));
        HeartbeatResponse::decode(&response.bytes().await.unwrap()).unwrap();
    }
    let rejected = node
        .post(PATH_HEARTBEAT)
        .header("content-type", "application/json")
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(rejected.status(), 400);
    assert!(!rejected
        .headers()
        .contains_key(HEADER_ACCEPT_CLAIM_WITHDRAW));
}

#[tokio::test]
async fn invalid_or_ambiguous_claim_ids_cannot_replace_a_valid_poll() {
    let rig = rig().await;
    let node = rig.node(1).await;
    let poll = queued(&node, Some(FIRST)).await;
    for bad in [
        String::new(),
        "0".repeat(32),
        "g".repeat(32),
        FIRST.to_uppercase(),
        FIRST[..31].to_owned(),
        format!("{FIRST}0"),
        format!("{FIRST}, {NEXT}"),
    ] {
        refused(
            &Upstream::new(claim(&node, Some(&bad))).finish().await,
            400,
            "invalid_request",
        );
        let body = serde_json::to_vec(&withdrawal(&node, &bad)).unwrap();
        refused(
            &node
                .send(PATH_CLAIM_WITHDRAW, "application/json", body)
                .await,
            400,
            "invalid_request",
        );
    }
    for second in [FIRST, NEXT] {
        let duplicate = claim(&node, Some(FIRST)).header(HEADER_CLAIM_ID, second);
        refused(
            &Upstream::new(duplicate).finish().await,
            400,
            "invalid_request",
        );
    }
    assert_eq!(registrations(&rig), 1);
    assert_eq!(withdraw(&node, FIRST).await.0, 204);
    assert_eq!(poll.finish().await, (204, vec![]));
}

#[tokio::test]
async fn withdrawal_requires_an_authenticated_worker_and_a_matching_current_id() {
    let rig = rig().await;
    let (owner, other) = (rig.node(1).await, rig.node(2).await);
    let poll = queued(&owner, Some(FIRST)).await;
    let forged = withdrawal(&owner, FIRST);
    refused(
        &other.json(PATH_CLAIM_WITHDRAW, &forged).await,
        401,
        "unauthorized",
    );
    refused(&withdraw(&other, FIRST).await, 409, "invalid_request");
    refused(&withdraw(&owner, NEXT).await, 409, "invalid_request");

    // An identical ID under a different authenticated worker is a separate poll.
    let other_poll = queued(&other, Some(FIRST)).await;
    assert_eq!(withdraw(&other, FIRST).await, (204, vec![]));
    assert_eq!(other_poll.finish().await, (204, vec![]));
    rig.enqueue("untouched");
    let lease = assignment(&poll.finish().await);
    assert_eq!(owner.start(&lease).await.0, 200);
}

#[tokio::test]
async fn withdrawal_authenticates_before_reading_and_bounds_the_message() {
    let rig = rig().await;
    let node = rig.node(1).await;
    let mut stream = TcpStream::connect(rig.address).await.unwrap();
    let head = format!("POST {PATH_CLAIM_WITHDRAW} HTTP/1.1\r\nhost: x\r\nconnection: close\r\ncontent-length: 100\r\n\r\n");
    stream.write_all(head.as_bytes()).await.unwrap();
    let answer = timeout(Duration::from_secs(2), read_all(&mut stream))
        .await
        .expect("unauthenticated body was awaited");
    assert!(answer.starts_with("HTTP/1.1 401"), "{answer}");

    let get = rig
        .http
        .get(format!("http://{}{PATH_CLAIM_WITHDRAW}", rig.address));
    refused(&send(get).await, 405, "invalid_request");
    let post = |body| node.send(PATH_CLAIM_WITHDRAW, "application/json", body);
    let mut message = serde_json::to_value(withdrawal(&node, FIRST)).unwrap();
    message["extra"] = json!(true);
    refused(
        &post(serde_json::to_vec(&message).unwrap()).await,
        400,
        "invalid_request",
    );
    let mut wrong = withdrawal(&node, FIRST);
    wrong.protocol_version += 1;
    refused(
        &post(serde_json::to_vec(&wrong).unwrap()).await,
        426,
        "unsupported_version",
    );
    let mut body = withdrawal(&node, FIRST).encode().unwrap();
    body.resize(ClaimWithdrawRequest::MAX_BYTES, b' ');
    refused(&post(body.clone()).await, 409, "invalid_request");
    body.push(b' ');
    refused(&post(body).await, 413, "payload_too_large");
}

#[tokio::test]
async fn withdrawal_shares_the_worker_rate_limit_with_heartbeats() {
    let rig = rig_with(EdgeHooks::default(), |c| c.worker_per_minute = 4).await;
    let node = rig.node(1).await;
    refused(&withdraw(&node, FIRST).await, 409, "invalid_request");
    refused(&withdraw(&node, FIRST).await, 503, "server_busy");
    let other = rig.node(2).await;
    refused(&withdraw(&other, FIRST).await, 409, "invalid_request");
}
