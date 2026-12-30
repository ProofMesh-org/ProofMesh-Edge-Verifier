//! Shadow run (plan pattern 1, M7 stage 1): a relay in front of the previous
//! verifier that also shows the new one the same submissions and compares verdicts.
//!
//! It runs as its own process, `pmev-shadow`. The Host points `PM_VERIFY_URL` here.
//! Every answer the Host gets is the previous verifier's, byte for byte. Everything
//! about the new verifier happens after that answer was handed over, with bounded
//! memory, and its failure only costs a comparison.
//!
//! Mirrored submissions use the new verifier's own token. The journal holds request
//! ids, HTTP statuses, error codes and verdicts, but no source, detail or credential.

mod candidate;
mod comparison;
mod config;
mod journal;
mod relay;
mod report;

#[cfg(test)]
mod tests;

pub use comparison::Class;
pub use config::{ShadowConfig, ShadowLane};
pub use report::{
    Divergence, EffectiveTally, Gate, Report, StrictGateReason, StrictSummary, Tally,
};

use self::comparison::{mirrored_request, read_status, Reply};
use self::journal::{Journal, Side, Sql};
use self::relay::{http_client, relay, Answer, Endpoint, Relay};
use crate::http_util::{serve, ApiError, BlockingGate, TokenDigest};
use crate::now_ms;
use axum::body::Bytes;
use axum::http::StatusCode;
use axum::Router;
use serde::Deserialize;
use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;

/// The Host gives up after 15 seconds.
const PRIMARY_TIMEOUT: Duration = Duration::from_secs(14);
const CANDIDATE_TIMEOUT: Duration = Duration::from_secs(15);
/// Answers being looked at after they were relayed.
const OBSERVERS: usize = 256;

#[derive(Debug)]
pub enum StartError {
    Bind(String, std::io::Error),
    Client,
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bind(lane, error) => write!(f, "cannot listen for lane {lane}: {error}"),
            Self::Client => f.write_str("cannot set up the HTTP client"),
        }
    }
}

impl std::error::Error for StartError {}

pub struct ShadowServer {
    /// Bound address of every lane.
    pub addresses: Vec<(String, SocketAddr)>,
    listeners: JoinSet<()>,
    mirrors: Vec<Arc<Mirror>>,
    /// Aborted when the server is dropped.
    _background: JoinSet<()>,
}

impl ShadowServer {
    pub fn address(&self, lane: &str) -> Option<SocketAddr> {
        let mut addresses = self.addresses.iter();
        addresses.find(|(name, _)| name == lane).map(|(_, a)| *a)
    }

    /// Wait until shutdown was requested and the Host has its answers.
    pub async fn wait(mut self) {
        while self.listeners.join_next().await.is_some() {}
        for mirror in &self.mirrors {
            // Let records of answers that were just given reach the journal.
            let idle = mirror.observers.acquire_many(OBSERVERS as u32);
            let _ = tokio::time::timeout(Duration::from_secs(5), idle).await;
        }
    }
}

pub async fn start(
    config: ShadowConfig,
    shutdown: watch::Receiver<bool>,
) -> Result<ShadowServer, StartError> {
    let state_dir = config.state_dir.clone();
    let journal = tokio::task::spawn_blocking(move || Journal::open(&state_dir)).await;
    let journal = match journal {
        Ok(Ok(journal)) => Some(Arc::new(journal)),
        // The Host keeps its verifier even if nothing can be compared.
        _ => {
            tracing::error!("cannot open the shadow journal; relaying without comparison");
            None
        }
    };
    let gate = BlockingGate::new(4, Duration::from_secs(10));
    let mut server = ShadowServer {
        addresses: Vec::new(),
        listeners: JoinSet::new(),
        mirrors: Vec::new(),
        _background: JoinSet::new(),
    };
    for lane in config.lanes {
        let bind_error = |error| StartError::Bind(lane.name.clone(), error);
        let listener = TcpListener::bind(lane.bind).await.map_err(bind_error)?;
        let address = listener.local_addr().map_err(bind_error)?;
        tracing::info!(lane = %lane.name, %address, "relaying to the previous verifier");
        server.addresses.push((lane.name.clone(), address));

        let mut mirror = None;
        if let Some(journal) = &journal {
            let (queue, submissions) = mpsc::channel(config.queue_len.max(1));
            let lane_mirror = Arc::new(Mirror {
                lane: lane.clone(),
                http: http_client(CANDIDATE_TIMEOUT)?,
                journal: journal.clone(),
                gate: gate.clone(),
                queue,
                queued_kib: Arc::new(Semaphore::new(config.queue_bytes / 1024)),
                observers: Arc::new(Semaphore::new(OBSERVERS)),
                order: tokio::sync::Mutex::new(()),
                lost: AtomicU64::new(0),
                follow_ms: u64::try_from(config.follow.as_millis()).unwrap_or(u64::MAX),
                first_poll_ms: u64::try_from(config.first_poll.as_millis()).unwrap_or(u64::MAX),
            });
            server
                ._background
                .spawn(lane_mirror.clone().run_queue(submissions));
            server._background.spawn(lane_mirror.clone().run_follower());
            server.mirrors.push(lane_mirror.clone());
            mirror = Some(lane_mirror);
        }
        let state = Arc::new(Relay {
            host_token: TokenDigest::new(&lane.submit_token),
            primary_http: http_client(PRIMARY_TIMEOUT)?,
            body_timeout: config.limits.body_timeout,
            lane,
            mirror,
        });
        let app = Router::new().fallback(relay).with_state(state);
        server
            .listeners
            .spawn(serve(listener, app, config.limits, shutdown.clone()));
    }
    Ok(server)
}

/// Everything of one lane that concerns the new verifier.
struct Mirror {
    lane: ShadowLane,
    http: reqwest::Client,
    journal: Arc<Journal>,
    gate: BlockingGate,
    queue: mpsc::Sender<Submission>,
    queued_kib: Arc<Semaphore>,
    observers: Arc<Semaphore>,
    /// Taken in the order the Host was answered, so that a conflicting repeat never
    /// reaches the new verifier before the original.
    order: tokio::sync::Mutex<()>,
    /// Observations that could not even be recorded. Written out by the follower.
    lost: AtomicU64,
    follow_ms: u64,
    first_poll_ms: u64,
}

struct Submission {
    id: i64,
    endpoint: Endpoint,
    /// Empty when the body carries no valid request.
    request_id: String,
    primary: Reply,
    body: Bytes,
    _memory: OwnedSemaphorePermit,
}

impl Mirror {
    async fn journal<T: Send + 'static>(
        &self,
        work: impl FnOnce(&Journal) -> Sql<T> + Send + 'static,
    ) -> Option<T> {
        let journal = self.journal.clone();
        let done = self
            .gate
            .run(move || {
                work(&journal).map_err(|error| {
                    tracing::error!(%error, "shadow journal failed");
                    ApiError::INTERNAL
                })
            })
            .await;
        done.ok()
    }

    fn lose(&self) {
        self.lost.fetch_add(1, Ordering::Relaxed);
        tracing::warn!(lane = %self.lane.name, "shadow observation lost");
    }

    async fn observe(&self, endpoint: Endpoint, body: Bytes, answer: Option<Answer>) {
        if matches!(endpoint, Endpoint::Stats | Endpoint::Health) {
            return; // Numbers of two different fleets.
        }
        let Ok(_slot) = self.observers.try_acquire() else {
            return self.lose();
        };
        match (endpoint, answer) {
            (Endpoint::Status, Some(answer)) if answer.status == StatusCode::OK => {
                self.observe_status(answer.body).await;
            }
            (Endpoint::Status, _) => {}
            (_, answer) => self.observe_submission(endpoint, body, answer).await,
        }
    }

    /// Keep the first settled answer the Host was given.
    async fn observe_status(&self, body: Bytes) {
        #[derive(Deserialize)]
        struct Head {
            request: Id,
            state: String,
        }
        #[derive(Deserialize)]
        struct Id {
            request_id: String,
        }
        let Ok(head) = serde_json::from_slice::<Head>(&body) else {
            return; // Not a verdict for the Host either.
        };
        if head.state == "queued" || head.state == "leased" {
            return;
        }
        let id = head.request.request_id;
        // The record of the submission may still be on its way.
        for wait in [Duration::ZERO, Duration::from_secs(1)] {
            tokio::time::sleep(wait).await;
            let (lane, request_id) = (self.lane.name.clone(), id.clone());
            let known = self.journal(move |j| j.request_sha256(&lane, &request_id));
            match known.await {
                None => return self.lose(),
                Some(None) => {}
                Some(Some(sha256)) => {
                    let read = read_status(&body, &self.lane.primary_keys, None, &sha256);
                    return self.record(id, Side::Primary, read).await;
                }
            }
        }
        // Submitted before the shadow run began.
    }

    async fn record(
        &self,
        request_id: String,
        side: Side,
        read: Result<Option<&'static str>, &'static str>,
    ) {
        let (lane, id) = (self.lane.name.clone(), request_id.clone());
        let finding = match read {
            Ok(None) => return,
            Ok(Some(verdict)) => {
                self.journal(move |j| j.settled(&lane, &id, side, verdict))
                    .await
            }
            Err(kind) => {
                let kind = match side {
                    Side::Primary => format!("primary_{kind}"),
                    Side::Candidate => format!("candidate_{kind}"),
                };
                tracing::warn!(lane = %self.lane.name, request_id, kind, "shadow divergence");
                self.journal(move |j| j.broken(&lane, &id, &kind).map(|()| None))
                    .await
            }
        };
        match finding {
            None => self.lose(),
            Some(Some((Class::Divergence, kind))) => {
                tracing::warn!(lane = %self.lane.name, request_id, kind, "shadow divergence");
            }
            _ => {}
        }
    }

    async fn observe_submission(&self, endpoint: Endpoint, body: Bytes, answer: Option<Answer>) {
        let _in_order = self.order.lock().await;
        let lane = self.lane.name.clone();
        let deadline = now_ms().saturating_add(self.follow_ms);
        let parsed = body.clone();
        let recorded = self.journal(move |journal| {
            let job = mirrored_request(endpoint, &parsed);
            let key = job.as_ref().map(|job| job.request_id.clone());
            let primary = answer.map_or(
                Reply {
                    status: 502,
                    code: String::new(),
                    accepted: false,
                },
                |answer| Reply::read(answer.status.as_u16(), &answer.body, key.as_deref()),
            );
            let key = key.unwrap_or_default();
            let id = journal.submitted(&lane, endpoint, &key, job.as_ref(), &primary, deadline)?;
            Ok((id, key, primary))
        });
        let Some((Some(id), request_id, primary)) = recorded.await else {
            return self.lose();
        };
        let (key, reply) = (request_id.clone(), primary.clone());
        let skipped = 'queue: {
            // Not an answer about the request, so there is nothing to compare.
            if primary.status >= 500 || matches!(primary.status, 401 | 403) {
                break 'queue "primary_unavailable";
            }
            let kib = u32::try_from(body.len() / 1024 + 1).unwrap_or(u32::MAX);
            let Ok(memory) = self.queued_kib.clone().try_acquire_many_owned(kib) else {
                break 'queue "queue_full";
            };
            let submission = Submission {
                id,
                endpoint,
                request_id,
                primary,
                body,
                _memory: memory,
            };
            if self.queue.try_send(submission).is_ok() {
                return;
            }
            "queue_full"
        };
        self.finish(id, endpoint, key, reply, None, Some(skipped))
            .await;
    }

    async fn finish(
        &self,
        id: i64,
        endpoint: Endpoint,
        request_id: String,
        primary: Reply,
        candidate: Option<Reply>,
        skipped: Option<&'static str>,
    ) {
        let (lane, key) = (self.lane.name.clone(), request_id.clone());
        let next = now_ms().saturating_add(self.first_poll_ms);
        let recorded = self.journal(move |journal| {
            journal.mirrored(
                id,
                &lane,
                endpoint,
                &key,
                &primary,
                candidate.as_ref(),
                skipped,
                next,
            )
        });
        match recorded.await {
            None => self.lose(),
            Some((class @ (Class::Divergence | Class::Inconclusive), kind)) => {
                let class = class.as_str();
                tracing::warn!(lane = %self.lane.name, request_id, class, kind, "shadow submission");
            }
            _ => {}
        }
    }
}
