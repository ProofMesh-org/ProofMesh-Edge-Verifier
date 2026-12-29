//! Listener, authentication and body handling shared by all listeners.

use crate::config::{ConnectionLimits, Secret};
use axum::body::{Body, Bytes};
use axum::extract::ConnectInfo;
use axum::http::{header, HeaderMap, HeaderValue, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Router;
use http_body_util::BodyExt;
use hyper::body::{Body as _, Incoming};
use hyper_util::rt::{TokioIo, TokioTimer};
use pmev_contract::pm_v1::MAX_RESPONSE_BYTES;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout, Instant};
use tower::ServiceExt;

/// Digest of a bearer token. Comparing digests hides the length of the token too.
#[derive(Clone)]
pub struct TokenDigest([u8; 32]);

impl TokenDigest {
    pub fn new(secret: &Secret) -> Self {
        Self(Sha256::digest(secret.expose().as_bytes()).into())
    }

    /// Requires exactly one `Authorization: Bearer <token>` header.
    pub fn authorizes(&self, headers: &HeaderMap) -> bool {
        let mut values = headers.get_all(header::AUTHORIZATION).iter();
        let (Some(value), None) = (values.next(), values.next()) else {
            return false;
        };
        let Some(token) = value.as_bytes().strip_prefix(b"Bearer ") else {
            return false;
        };
        let digest: [u8; 32] = Sha256::digest(token).into();
        digest.ct_eq(&self.0).into()
    }
}

/// An error answer. It carries a fixed code only, so nothing from the request,
/// a parser or the database can leak through it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: &'static str,
}

impl ApiError {
    pub const fn new(status: StatusCode, code: &'static str) -> Self {
        Self { status, code }
    }

    pub const INVALID: Self = Self::new(StatusCode::BAD_REQUEST, "invalid_request");
    pub const UNAUTHORIZED: Self = Self::new(StatusCode::UNAUTHORIZED, "unauthorized");
    pub const NOT_FOUND: Self = Self::new(StatusCode::NOT_FOUND, "not_found");
    pub const METHOD: Self = Self::new(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed");
    pub const CONFLICT: Self = Self::new(StatusCode::CONFLICT, "request_conflict");
    pub const TOO_LARGE: Self = Self::new(StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large");
    pub const UNPROCESSABLE: Self = Self::new(StatusCode::UNPROCESSABLE_ENTITY, "invalid_request");
    pub const SCOPE: Self = Self::new(StatusCode::UNPROCESSABLE_ENTITY, "scope_mismatch");
    pub const LEAN_REQUIRED: Self =
        Self::new(StatusCode::UNPROCESSABLE_ENTITY, "lean_payload_required");
    pub const PLAN_REJECTED: Self = Self::new(StatusCode::UNPROCESSABLE_ENTITY, "plan_rejected");
    pub const PLAN_UNREADABLE: Self = Self::new(StatusCode::SERVICE_UNAVAILABLE, "plan_unreadable");
    pub const BUSY: Self = Self::new(StatusCode::SERVICE_UNAVAILABLE, "queue_busy");
    pub const CAPACITY: Self =
        Self::new(StatusCode::SERVICE_UNAVAILABLE, "queue_capacity_exceeded");
    /// The Host reacts to 5xx by polling, so a slow upload is not a verdict.
    pub const TIMEOUT: Self = Self::new(StatusCode::SERVICE_UNAVAILABLE, "request_timeout");
    pub const INTERNAL: Self = Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        // Codes are plain identifiers and need no escaping.
        raw_json(
            self.status,
            format!("{{\"error\":\"{}\"}}", self.code).into_bytes(),
        )
    }
}

/// Send already serialized JSON. The Host refuses larger answers, so they become
/// an error here instead of a transport failure there.
pub fn raw_json(status: StatusCode, bytes: Vec<u8>) -> Response {
    if bytes.len() >= MAX_RESPONSE_BYTES {
        tracing::error!(size = bytes.len(), "answer exceeds the response limit");
        return ApiError::INTERNAL.into_response();
    }
    let mut response = Response::new(Body::from(bytes));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

pub fn json<T: Serialize>(status: StatusCode, value: &T) -> Response {
    match serde_json::to_vec(value) {
        Ok(bytes) => raw_json(status, bytes),
        Err(_) => ApiError::INTERNAL.into_response(),
    }
}

/// Parse a body. Broken JSON is 400, JSON of the wrong shape is 422. The parser
/// message is dropped because it can quote the body.
pub fn parse_json<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, ApiError> {
    serde_json::from_slice(bytes).map_err(|error| match error.classify() {
        serde_json::error::Category::Data => ApiError::UNPROCESSABLE,
        _ => ApiError::INVALID,
    })
}

/// Bytes of an oversized body that are read and thrown away. Closing earlier would
/// reset the connection and could destroy the 413 before the client reads it.
const MAX_DISCARD_BYTES: u64 = 16 * 1024 * 1024;

/// Read a body of at most `limit` bytes. Call it only after authentication.
pub async fn read_body(mut body: Body, limit: usize, wait: Duration) -> Result<Bytes, ApiError> {
    let deadline = Instant::now() + wait;
    let mut oversized = body.size_hint().lower() > limit as u64;
    let mut seen: u64 = 0;
    let mut buffer = Vec::new();
    loop {
        let frame = match tokio::time::timeout_at(deadline, body.frame()).await {
            Err(_) if oversized => return Err(ApiError::TOO_LARGE),
            Err(_) => return Err(ApiError::TIMEOUT),
            Ok(None) => break,
            Ok(Some(Err(_))) => return Err(ApiError::INVALID),
            Ok(Some(Ok(frame))) => frame,
        };
        let Ok(data) = frame.into_data() else {
            continue;
        };
        seen = seen.saturating_add(data.len() as u64);
        if seen > limit as u64 {
            oversized = true;
        }
        if !oversized {
            buffer.extend_from_slice(&data);
        } else {
            buffer = Vec::new();
            if seen > MAX_DISCARD_BYTES {
                break;
            }
        }
    }
    if oversized {
        return Err(ApiError::TOO_LARGE);
    }
    Ok(Bytes::from(buffer))
}

/// Runs blocking work on the blocking pool with bounded concurrency. The slot is
/// held until the work ends, even when the client has gone away.
#[derive(Clone)]
pub struct BlockingGate {
    slots: Arc<Semaphore>,
    wait: Duration,
}

impl BlockingGate {
    pub fn new(slots: usize, wait: Duration) -> Self {
        Self {
            slots: Arc::new(Semaphore::new(slots)),
            wait,
        }
    }

    pub async fn run<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> Result<T, ApiError> + Send + 'static,
    ) -> Result<T, ApiError> {
        let permit = match timeout(self.wait, self.slots.clone().acquire_owned()).await {
            Ok(Ok(permit)) => permit,
            _ => return Err(ApiError::BUSY),
        };
        Self::run_permitted(permit, work).await
    }

    /// Best-effort reads never queue behind normal requests.
    pub(crate) async fn try_run<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> Result<T, ApiError> + Send + 'static,
    ) -> Result<T, ApiError> {
        let permit = self
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| ApiError::BUSY)?;
        Self::run_permitted(permit, work).await
    }

    async fn run_permitted<T: Send + 'static>(
        permit: OwnedSemaphorePermit,
        work: impl FnOnce() -> Result<T, ApiError> + Send + 'static,
    ) -> Result<T, ApiError> {
        let task = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            work()
        });
        match task.await {
            Ok(result) => result,
            Err(_) => {
                tracing::error!("blocking task failed");
                Err(ApiError::INTERNAL)
            }
        }
    }
}

/// Resolves once shutdown was requested or the sender is gone.
pub async fn stopped(shutdown: &mut watch::Receiver<bool>) {
    let _ = shutdown.wait_for(|stop| *stop).await;
}

/// Serve `app` until shutdown, then let running requests finish. A connection slot
/// is taken before accepting, so excess clients wait in the kernel backlog and use
/// no memory here. Handlers can extract `ConnectInfo<SocketAddr>`.
pub async fn serve(
    listener: TcpListener,
    app: Router,
    limits: ConnectionLimits,
    mut shutdown: watch::Receiver<bool>,
) {
    let slots = Arc::new(Semaphore::new(limits.max_connections));
    let mut connections = JoinSet::new();
    loop {
        let permit = tokio::select! {
            biased;
            () = stopped(&mut shutdown) => break,
            Some(_) = connections.join_next(), if !connections.is_empty() => continue,
            permit = slots.clone().acquire_owned() => match permit {
                Ok(permit) => permit,
                Err(_) => break,
            },
        };
        let (stream, peer) = tokio::select! {
            biased;
            () = stopped(&mut shutdown) => break,
            accepted = listener.accept() => match accepted {
                Ok(accepted) => accepted,
                Err(error) => {
                    // Usually out of file descriptors. Retrying at once would spin.
                    tracing::warn!(kind = ?error.kind(), "accept failed");
                    sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
        };
        let app = app.clone();
        let shutdown = shutdown.clone();
        connections.spawn(async move {
            let _permit = permit;
            serve_one(stream, peer, app, limits, shutdown).await;
        });
    }
    drop(listener);
    if timeout(limits.drain_timeout, async {
        while connections.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        tracing::warn!(
            open = connections.len(),
            "closing connections that did not finish"
        );
        connections.shutdown().await;
    }
}

async fn serve_one(
    stream: TcpStream,
    peer: std::net::SocketAddr,
    app: Router,
    limits: ConnectionLimits,
    mut shutdown: watch::Receiver<bool>,
) {
    let _ = stream.set_nodelay(true);
    let service = hyper::service::service_fn(move |mut request: Request<Incoming>| {
        request.extensions_mut().insert(ConnectInfo(peer));
        app.clone().oneshot(request)
    });
    let connection = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(limits.header_timeout)
        .keep_alive(limits.keep_alive)
        .max_buf_size(64 * 1024)
        .serve_connection(TokioIo::new(stream), service);
    tokio::pin!(connection);
    let life = sleep(limits.connection_timeout);
    tokio::pin!(life);
    tokio::select! {
        // Client errors are expected and carry nothing worth logging.
        _ = connection.as_mut() => return,
        () = life.as_mut() => {
            if !limits.keep_alive {
                return;
            }
            // Under keep-alive, finish the active request cleanly with Connection: close
            // instead of hard-dropping an in-flight long-poll or upload mid-response.
            connection.as_mut().graceful_shutdown();
            let _ = timeout(limits.drain_timeout, connection.as_mut()).await;
            return;
        }
        () = stopped(&mut shutdown) => connection.as_mut().graceful_shutdown(),
    }
    tokio::select! {
        _ = connection => {}
        () = life => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(values: &[&str]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for value in values {
            map.append(header::AUTHORIZATION, value.parse().unwrap());
        }
        map
    }

    #[test]
    fn bearer_token_must_match_exactly_once() {
        let token = "0123456789abcdef0123456789abcdef";
        let digest = TokenDigest::new(&Secret::new(token).unwrap());
        let good = format!("Bearer {token}");
        assert!(digest.authorizes(&headers(&[&good])));
        for bad in [
            vec![],
            vec![good.as_str(), good.as_str()],
            vec![token],
            vec!["Bearer "],
            vec!["bearer 0123456789abcdef0123456789abcdef"],
            vec!["Bearer 0123456789abcdef0123456789abcde"],
            vec!["Bearer 0123456789abcdef0123456789abcdef0"],
            vec!["Bearer  0123456789abcdef0123456789abcdef"],
        ] {
            assert!(!digest.authorizes(&headers(&bad)), "{bad:?}");
        }
    }

    #[test]
    fn json_errors_split_into_syntax_and_shape() {
        for broken in [&b""[..], b"7 8", b"nul"] {
            assert_eq!(parse_json::<u32>(broken), Err(ApiError::INVALID));
        }
        assert_eq!(parse_json::<u32>(b"\"x\""), Err(ApiError::UNPROCESSABLE));
        assert_eq!(parse_json::<u32>(b"7"), Ok(7));
    }

    #[tokio::test]
    async fn body_limit_is_exact() {
        let wait = Duration::from_secs(5);
        assert_eq!(
            read_body(Body::from(vec![0; 8]), 8, wait)
                .await
                .unwrap()
                .len(),
            8
        );
        assert_eq!(
            read_body(Body::from(vec![0; 9]), 8, wait).await,
            Err(ApiError::TOO_LARGE)
        );
    }

    #[tokio::test]
    async fn a_full_gate_answers_busy() {
        let gate = BlockingGate::new(1, Duration::from_millis(20));
        let (release, blocked) = std::sync::mpsc::channel::<()>();
        let holder = tokio::spawn({
            let gate = gate.clone();
            async move {
                gate.run(move || {
                    let _ = blocked.recv();
                    Ok(())
                })
                .await
            }
        });
        while gate.slots.available_permits() > 0 {
            tokio::task::yield_now().await;
        }
        assert_eq!(gate.run(|| Ok(())).await, Err(ApiError::BUSY));
        release.send(()).unwrap();
        assert_eq!(holder.await.unwrap(), Ok(()));
        assert_eq!(gate.run(|| Ok(())).await, Ok(()));
    }
}
