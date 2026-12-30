use super::{Mirror, ShadowLane, StartError};
use crate::config::Secret;
use crate::http_util::{read_body, ApiError, TokenDigest};
use axum::body::{Body, Bytes};
use axum::extract::{Request as HttpRequest, State};
use axum::http::{header, HeaderMap, HeaderName, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use pmev_contract::pm_v1::{MAX_LEAN_PAYLOAD_BYTES, MAX_RESPONSE_BYTES};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::oneshot;

const SMALL_BODY_BYTES: usize = 64 * 1024;
/// Host pool snapshots have their own read budget (pm-service live/verifiers.rs, D9).
const MAX_PRIMARY_STATS_RESPONSE_BYTES: usize = 1_048_576;

/// Headers of the previous verifier that the Host or an operator may look at.
const RELAYED_HEADERS: [HeaderName; 5] = [
    header::CONTENT_TYPE,
    header::CACHE_CONTROL,
    header::RETRY_AFTER,
    header::WWW_AUTHENTICATE,
    HeaderName::from_static("x-pm-signature-kid"),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Endpoint {
    EnqueueLean,
    Enqueue,
    Status,
    Stats,
    Health,
}

impl Endpoint {
    fn from_path(path: &str) -> Option<Self> {
        let all = [
            Self::EnqueueLean,
            Self::Enqueue,
            Self::Status,
            Self::Stats,
            Self::Health,
        ];
        all.into_iter().find(|endpoint| endpoint.path() == path)
    }

    pub(super) fn path(self) -> &'static str {
        match self {
            Self::EnqueueLean => "/v1/enqueue-lean",
            Self::Enqueue => "/v1/enqueue",
            Self::Status => "/v1/status",
            Self::Stats => "/v1/stats",
            Self::Health => "/healthz",
        }
    }

    fn method(self) -> Method {
        match self {
            Self::Stats | Self::Health => Method::GET,
            _ => Method::POST,
        }
    }

    fn body_limit(self) -> usize {
        match self {
            Self::EnqueueLean => MAX_LEAN_PAYLOAD_BYTES,
            Self::Stats | Self::Health => 0,
            _ => SMALL_BODY_BYTES,
        }
    }
}

#[derive(Clone)]
pub(super) struct Answer {
    pub(super) status: StatusCode,
    headers: HeaderMap,
    pub(super) body: Bytes,
}

/// One client per side. Nothing is retried or redirected, and an idle connection is
/// never reused: reusing one the server just closed would look like a fault.
pub(super) fn http_client(timeout: Duration) -> Result<reqwest::Client, StartError> {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .pool_max_idle_per_host(0)
        .timeout(timeout)
        .build()
        .map_err(|_| StartError::Client)
}

pub(super) async fn ask(
    http: &reqwest::Client,
    origin: &str,
    token: &Secret,
    endpoint: Endpoint,
    body: Bytes,
    response_limit: usize,
) -> Option<Answer> {
    let mut request = http.request(endpoint.method(), format!("{origin}{}", endpoint.path()));
    if endpoint != Endpoint::Health {
        request = request.bearer_auth(token.expose());
    }
    if endpoint.method() == Method::POST {
        request = request
            .header(header::CONTENT_TYPE, "application/json")
            .body(body);
    }
    let mut response = request.send().await.ok()?;
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        if bytes.len().saturating_add(chunk.len()) > response_limit {
            return None; // The Host refuses such an answer as well.
        }
        bytes.extend_from_slice(&chunk);
    }
    Some(Answer {
        status: response.status(),
        headers: std::mem::take(response.headers_mut()),
        body: bytes.into(),
    })
}

pub(super) struct Relay {
    pub(super) lane: ShadowLane,
    pub(super) host_token: TokenDigest,
    pub(super) primary_http: reqwest::Client,
    pub(super) body_timeout: Duration,
    pub(super) mirror: Option<Arc<Mirror>>,
}

/// The Host reacts to 5xx by asking again. It must never see a 404 made up here: it
/// treats that as a lost job.
const PRIMARY_UNAVAILABLE: ApiError =
    ApiError::new(StatusCode::BAD_GATEWAY, "verifier_unavailable");

pub(super) async fn relay(State(relay): State<Arc<Relay>>, request: HttpRequest) -> Response {
    match forward(relay, request).await {
        Ok(answer) => {
            let mut response = Response::new(Body::from(answer.body));
            *response.status_mut() = answer.status;
            for name in RELAYED_HEADERS {
                if let Some(value) = answer.headers.get(&name) {
                    response.headers_mut().insert(name, value.clone());
                }
            }
            response
        }
        Err(error) => error.into_response(),
    }
}

async fn forward(relay: Arc<Relay>, request: HttpRequest) -> Result<Answer, ApiError> {
    let endpoint = Endpoint::from_path(request.uri().path()).ok_or(ApiError::NOT_FOUND)?;
    if endpoint != Endpoint::Health && !relay.host_token.authorizes(request.headers()) {
        return Err(ApiError::UNAUTHORIZED);
    }
    if request.method() != endpoint.method() {
        return Err(ApiError::METHOD);
    }
    let body = read_body(
        request.into_body(),
        endpoint.body_limit(),
        relay.body_timeout,
    )
    .await?;
    let (reply, answered) = oneshot::channel();
    // Detached: a Host that hangs up early must not leave a job unmirrored.
    tokio::spawn(async move {
        let (lane, http) = (&relay.lane, &relay.primary_http);
        let response_limit = match endpoint {
            Endpoint::Stats => MAX_PRIMARY_STATS_RESPONSE_BYTES,
            _ => MAX_RESPONSE_BYTES,
        };
        let answer = ask(
            http,
            &lane.primary,
            &lane.submit_token,
            endpoint,
            body.clone(),
            response_limit,
        )
        .await;
        // The Host has its answer before anything below runs.
        let _ = reply.send(answer.clone());
        if let Some(mirror) = &relay.mirror {
            mirror.observe(endpoint, body, answer).await;
        }
    });
    match answered.await {
        Ok(Some(answer)) => Ok(answer),
        _ => Err(PRIMARY_UNAVAILABLE),
    }
}
