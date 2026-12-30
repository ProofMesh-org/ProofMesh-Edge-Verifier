//! Direct Points /v1/claims delivery. SQLite seals the entire roster before
//! the first network request. A lost reply or interrupted ack is safe to replay.
use crate::{
    config::{CallbackConfig, ConfigError, Secret},
    http_util::stopped,
    now_ms,
};
use jiff::Timestamp;
use pmev_store::{Store, UptimeWindow, UptimeWorker};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tokio::sync::watch;

const POLL: Duration = Duration::from_secs(15);
const MAX_BACKOFF: Duration = Duration::from_secs(600);

#[derive(Serialize)]
struct WorkerReceipt<'a> {
    worker_id: &'a str,
    user_id: &'a str,
    member_login: &'a str,
    uptime_ratio: f64,
    env_fault_count: u32,
    timeout_reject_count: u32,
    verified_jobs_weighted: u32,
    sandbox_ok: bool,
    lcas_warm: bool,
}

impl<'a> From<&'a UptimeWorker> for WorkerReceipt<'a> {
    fn from(worker: &'a UptimeWorker) -> Self {
        Self {
            worker_id: &worker.worker_id,
            // /api/health authenticates member_id only. Never trust the node's display name.
            user_id: &worker.member_id,
            member_login: &worker.member_id,
            uptime_ratio: worker.uptime_ratio,
            env_fault_count: worker.env_fault_count,
            timeout_reject_count: worker.timeout_reject_count,
            verified_jobs_weighted: worker.verified_jobs_weighted,
            sandbox_ok: worker.sandbox_ok,
            lcas_warm: worker.lcas_warm,
        }
    }
}

#[derive(Serialize)]
struct Claim<'a> {
    idempotency_key: String,
    user_id: &'a str,
    member_login: &'a str,
    claim_type: &'static str,
    target_key: String,
    evidence: Evidence<'a>,
}

#[derive(Serialize)]
struct Evidence<'a> {
    window_start: &'a str,
    worker_id: &'a str,
    workers: &'a [WorkerReceipt<'a>],
}

#[derive(Deserialize)]
struct Decision {
    idempotency_key: String,
    user_id: String,
    granted: bool,
    decision_code: String,
}

// Never propagate request URLs, credentials, remote bodies or free-form errors to tracing.
#[derive(Debug, PartialEq, Eq)]
enum Failure {
    Store,
    Transport,
    Status(u16),
    InvalidReply,
    InvalidWindow,
}

impl Failure {
    fn delay(&self, failures: u32) -> Duration {
        match self {
            Self::Status(400..=407 | 409..=428 | 430..=499) | Self::InvalidWindow => MAX_BACKOFF,
            _ => Duration::from_secs(5 << failures.min(7)).min(MAX_BACKOFF),
        }
    }
}

pub(crate) struct Pusher {
    http: reqwest::Client,
    url: String,
    token: Secret,
}

impl Pusher {
    pub(crate) fn new(config: &CallbackConfig) -> Result<Self, ConfigError> {
        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|_| ConfigError::new("cannot initialize Points client"))?;
        Ok(Self {
            http,
            url: format!("{}/v1/claims", config.origin),
            token: config.token.clone(),
        })
    }

    async fn send(&self, claim: &Claim<'_>) -> Result<(), Failure> {
        let body = serde_json::to_vec(claim).map_err(|_| Failure::InvalidWindow)?;
        let mut response = self
            .http
            .post(&self.url)
            .bearer_auth(self.token.expose())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .map_err(|_| Failure::Transport)?;
        if response.status() != reqwest::StatusCode::OK {
            return Err(Failure::Status(response.status().as_u16()));
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| Failure::Transport)? {
            if bytes.len() + chunk.len() > 64 * 1024 {
                return Err(Failure::InvalidReply);
            }
            bytes.extend_from_slice(&chunk);
        }
        let decision: Decision =
            serde_json::from_slice(&bytes).map_err(|_| Failure::InvalidReply)?;
        if decision.idempotency_key != claim.idempotency_key || decision.user_id != claim.user_id {
            return Err(Failure::InvalidReply);
        }
        // A health rejection is a settled decision too. Protocol errors can
        // also arrive as HTTP 200, and must never advance the window.
        match (decision.granted, decision.decision_code.as_str()) {
            (true, "GRANTED_REALTIME")
            | (
                false,
                "REJECTED_VERIFIER_HEALTH"
                | "REJECTED_ENV_FAULT_IN_WINDOW"
                | "REJECTED_TIMEOUT_IN_WINDOW"
                | "REJECTED_ZERO_AWARD",
            ) => Ok(()),
            _ => Err(Failure::InvalidWindow),
        }
    }

    async fn deliver(&self, store: &Store, window: UptimeWindow) -> Result<(), Failure> {
        let start = window.start_ms;
        let time = Timestamp::from_millisecond(start as i64).map_err(|_| Failure::InvalidWindow)?;
        let iso = time.strftime("%Y-%m-%dT%H:%M:00+00:00").to_string();
        let prefix = time.strftime("%Y%m%dT%H%M").to_string();
        let roster: Vec<_> = window.workers.iter().map(WorkerReceipt::from).collect();
        for worker in &roster[window.next..] {
            let id = worker.worker_id;
            self.send(&Claim {
                idempotency_key: format!("pmev:win:{prefix}:{id}"),
                user_id: worker.user_id,
                member_login: worker.member_login,
                claim_type: "VERIFIER_UPTIME_30M",
                target_key: format!("uptime:{id}:{iso}"),
                evidence: Evidence {
                    window_start: &iso,
                    worker_id: id,
                    workers: &roster,
                },
            })
            .await?;
            let (store, id) = (store.clone(), id.to_owned());
            tokio::task::spawn_blocking(move || store.acknowledge_uptime(start, &id))
                .await
                .map_err(|_| Failure::Store)?
                .map_err(|_| Failure::Store)?;
        }
        Ok(())
    }

    async fn pass(&self, store: &Store, now: u64) -> Result<bool, Failure> {
        let db = store.clone();
        let window = tokio::task::spawn_blocking(move || db.uptime_window(now))
            .await
            .map_err(|_| Failure::Store)?
            .map_err(|error| {
                tracing::error!(%error, "cannot seal Points window");
                Failure::Store
            })?;
        let Some(window) = window else {
            return Ok(false);
        };
        self.deliver(store, window).await?;
        Ok(true)
    }

    pub(crate) async fn run(self, store: Store, mut shutdown: watch::Receiver<bool>) {
        let mut failures: u32 = 0;
        loop {
            // Leave one heartbeat interval for writes already in flight at the boundary.
            let result = tokio::select! {
                biased;
                () = stopped(&mut shutdown) => return,
                result = self.pass(&store, now_ms().saturating_sub(15_000)) => result,
            };
            let delay = match result {
                Ok(caught_up_one) => {
                    failures = 0;
                    if caught_up_one {
                        continue;
                    }
                    POLL
                }
                Err(error) => {
                    let delay = error.delay(failures);
                    failures = failures.saturating_add(1);
                    tracing::warn!(
                        ?error,
                        retry_secs = delay.as_secs(),
                        "Points settlement pending"
                    );
                    delay
                }
            };
            tokio::select! {
                () = stopped(&mut shutdown) => return,
                () = tokio::time::sleep(delay) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests;
