/// What a fake verifier does wrong.
#[derive(Clone, Copy, PartialEq)]
enum Fault {
    None,
    Status(u16),
    Hang,
    Forged,
    LostJobs,
    OtherWorker,
    OtherRequest,
    Oversized,
    Padded(usize),
}

struct FakeState {
    token: &'static str,
    key: &'static str,
    fault: Mutex<Fault>,
    verdict: Mutex<(&'static str, Option<&'static str>)>,
    jobs: Mutex<HashMap<String, Value>>,
    /// Path, all headers and body of every request.
    seen: Mutex<Vec<(String, String, String)>>,
}

struct Fake {
    address: SocketAddr,
    state: Arc<FakeState>,
    task: JoinHandle<()>,
}

impl Fake {
    async fn start(token: &'static str, key: &'static str) -> Self {
        let state = Arc::new(FakeState {
            token,
            key,
            fault: Mutex::new(Fault::None),
            verdict: Mutex::new(PASSED),
            jobs: Mutex::default(),
            seen: Mutex::default(),
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = Router::new().fallback(fake).with_state(state.clone());
        let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self {
            address,
            state,
            task,
        }
    }

    async fn old() -> Self {
        Self::start(OLD_TOKEN, OLD_KEY).await
    }

    async fn new() -> Self {
        Self::start(SUBMIT, RECEIPT).await
    }

    fn fail(&self, fault: Fault) {
        *self.state.fault.lock().unwrap() = fault;
    }

    fn decide(&self, verdict: (&'static str, Option<&'static str>)) {
        *self.state.verdict.lock().unwrap() = verdict;
    }

    fn seen(&self, path: &str) -> usize {
        let seen = self.state.seen.lock().unwrap();
        seen.iter().filter(|(p, _, _)| p == path).count()
    }
}

async fn fake(State(state): State<Arc<FakeState>>, request: HttpRequest<Body>) -> Response<Body> {
    let (head, body) = request.into_parts();
    let path = head.uri.path().to_owned();
    let body = to_bytes(body, usize::MAX).await.unwrap();
    let text = String::from_utf8_lossy(&body).into_owned();
    let headers = format!("{:?}", head.headers);
    state
        .seen
        .lock()
        .unwrap()
        .push((path.clone(), headers, text));
    let fault = *state.fault.lock().unwrap();
    if fault == Fault::Hang {
        std::future::pending::<()>().await;
    }
    let authorized = head
        .headers
        .get("authorization")
        .is_some_and(|value| value == &format!("Bearer {}", state.token));
    let (status, answer) = match (path.as_str(), fault) {
        (_, Fault::Status(status)) => (status, error("scripted")),
        (_, Fault::Oversized) => (200, json!("x".repeat(300_000))),
        ("/healthz", Fault::Padded(_)) => (200, json!({ "ok": true })),
        _ if !authorized => (401, error("unauthorized")),
        ("/v1/enqueue-lean", _) => state.enqueue(&body),
        ("/v1/enqueue", Fault::Padded(_)) => (422, error("lean_payload_required")),
        ("/v1/status", _) => state.status(&body, fault),
        ("/v1/stats", Fault::Padded(_)) => (
            200,
            json!({
                "total_workers": 1, "online_workers": 1, "workers": [{"worker_id": "worker-1"}]
            }),
        ),
        ("/v1/stats", _) => (200, json!({ "queue_depth": 7 })),
        _ => (404, error("not_found")),
    };
    // Odd spacing shows whether the relay passes the bytes on as they are.
    let answer = format!(" {answer}\n");
    let body = if let Fault::Padded(size) = fault {
        // Valid JSON at an exact byte boundary, without a Content-Length hint.
        let padding = " ".repeat(size - answer.len());
        Body::from_stream(futures_util::stream::iter([
            Ok::<_, std::convert::Infallible>(answer),
            Ok(padding),
        ]))
    } else {
        Body::from(answer)
    };
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .header("x-pm-signature-kid", "old-kid")
        .header("x-internal", "1")
        .body(body)
        .unwrap()
}

impl FakeState {
    fn enqueue(&self, body: &[u8]) -> (u16, Value) {
        let body: Value = serde_json::from_slice(body).unwrap();
        let id = body["request"]["request_id"].as_str().unwrap().to_owned();
        let mut jobs = self.jobs.lock().unwrap();
        let status = match jobs.get(&id) {
            Some(known) if *known != body["request"] => return (409, error("request_conflict")),
            Some(_) => "replayed",
            None => "enqueued",
        };
        jobs.insert(id.clone(), body["request"].clone());
        (200, json!({ "status": status, "request_id": id }))
    }

    fn status(&self, body: &[u8], fault: Fault) -> (u16, Value) {
        let body: Value = serde_json::from_slice(body).unwrap();
        let jobs = self.jobs.lock().unwrap();
        let Some(request) = jobs.get(body["request_id"].as_str().unwrap()) else {
            return (404, error("not_found"));
        };
        if fault == Fault::LostJobs {
            return (404, error("not_found"));
        }
        let mut request = request.clone();
        if fault == Fault::OtherRequest {
            request["delivery_id"] = json!("delivery-2");
        }
        let (outcome, failure) = *self.verdict.lock().unwrap();
        let mut receipt = request.clone();
        for (name, value) in [
            ("lease_id", json!("lease-00000000000000a1")),
            (
                "worker_id",
                json!(if fault == Fault::OtherWorker {
                    "stranger"
                } else {
                    "trusted"
                }),
            ),
            ("epoch", json!(1)),
            ("attempt", json!(1)),
            ("outcome", json!(outcome)),
            ("failure_class", json!(failure)),
            ("trusted", json!(true)),
            ("detail", json!("detail-of-the-verdict")),
        ] {
            receipt[name] = value;
        }
        let payload = receipt.to_string();
        let key = if fault == Fault::Forged {
            "another key"
        } else {
            self.key
        };
        let mut mac = Hmac::<Sha256>::new_from_slice(key.as_bytes()).unwrap();
        mac.update(b"pm-verifier-v1\n");
        mac.update(payload.as_bytes());
        let mac = hex::encode(mac.finalize().into_bytes());
        let view = json!({
            "request": request, "state": "completed", "attempts": 1,
            "signed": { "payload": payload, "mac": mac },
        });
        (200, view)
    }
}
