//! Host authorization for ordinary L1 compute. A permit is a lease constraint,
//! never a change of role. No callback holds the SQLite writer.
use super::auth::{AccessToken, HostAuth};
use super::{
    blocking, canary, sha256_hex, Caller, Edge, EdgeError, LeaseRef, EDGE_ATTEMPT, EDGE_EPOCH,
    SLOT_WAIT,
};
use crate::config::CallbackConfig;
use crate::now_ms;
use pmev_contract::pm_v1::{Request, DRAFT_CAPABILITY};
use pmev_store::FormalPermit;
use serde::{Deserialize, Serialize};
use tokio::time::timeout;

#[cfg(test)]
mod tests;

const MAX_REPLY: usize = 8 * 1024;
const UNKNOWN: &str = "formal Host decision unavailable";

#[derive(Serialize)]
struct PermitRequest<'a> {
    worker_id: &'a str,
    member_id: &'a str,
    scope: &'a str,
}

#[derive(Deserialize)]
struct Grant {
    permit_id: String,
    worker_id: String,
    member_id: String,
    scope: String,
    generation: u64,
    expires_at: u64,
}

#[derive(Clone, Serialize)]
pub(crate) struct DecisionRequest {
    pub request_id: String,
    pub request_sha256: String,
    pub worker_id: String,
    pub member_id: String,
    pub scope: String,
    pub permit_id: Option<String>,
    pub generation: u64,
    pub lease_id: String,
    pub lease_epoch: u64,
    pub attempt: u32,
    pub certificate_sha256: Option<String>,
    pub passed: bool,
}

#[derive(Deserialize, Debug, PartialEq, Eq)]
pub(crate) struct Decision {
    pub decision_id: String,
    pub approved: bool,
    #[serde(default)]
    pub retired: bool,
}

pub(crate) fn request_sha256(request: &Request) -> String {
    // Explicitly sort even if another crate enables serde_json/preserve_order.
    let mut object =
        serde_json::to_value(request).expect("Request contains only strings and integers");
    object.sort_all_objects();
    sha256_hex(&serde_json::to_vec(&object).expect("JSON value"))
}

pub(crate) fn center_scope(environment_id: &str) -> String {
    sha256_hex(format!("formal-center-v1\n{environment_id}").as_bytes())
}

fn valid_id(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte),
        })
        && id != "00000000-0000-0000-0000-000000000000"
}

async fn post<T: Serialize>(
    client: &reqwest::Client,
    callback: &CallbackConfig,
    action: &str,
    token: Option<&AccessToken>,
    body: &T,
) -> Result<Option<Vec<u8>>, &'static str> {
    let url = format!("{}/api/internal/verifiers/formal/{action}", callback.origin);
    let mut request = client
        .post(url)
        .bearer_auth(callback.token.expose())
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(serde_json::to_vec(body).map_err(|_| UNKNOWN)?);
    if let Some(token) = token {
        request = request.header(
            "X-PMEV-Worker-Token",
            token.worker_header().map_err(|_| UNKNOWN)?,
        );
    }
    let mut response = request.send().await.map_err(|_| UNKNOWN)?;
    match response.status().as_u16() {
        200 => {}
        403 if token.is_some() => return Ok(None),
        _ => return Err(UNKNOWN),
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| UNKNOWN)? {
        if chunk.len() > MAX_REPLY - bytes.len() {
            return Err(UNKNOWN);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(Some(bytes))
}

/// Called by the center on its blocking review thread. Only a complete, explicit
/// Host decision can thaw a frozen lease. Timeouts and 409s remain unresolved.
pub(crate) fn decide(
    callback: &CallbackConfig,
    request: &DecisionRequest,
) -> Result<Decision, &'static str> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| UNKNOWN)?;
    let client = HostAuth::http_client().map_err(|_| UNKNOWN)?;
    let bytes = runtime
        .block_on(post(&client, callback, "decide", None, request))?
        .ok_or(UNKNOWN)?;
    let decision: Decision = serde_json::from_slice(&bytes).map_err(|_| UNKNOWN)?;
    if !valid_id(&decision.decision_id) || (decision.approved && decision.retired) {
        return Err(UNKNOWN);
    }
    Ok(decision)
}

impl Edge {
    pub(super) async fn withdraw_permit(&self, worker: String) -> Result<(), EdgeError> {
        self.metrics.capacity_reports().formal_offer(&worker, None);
        let store = self.store.clone();
        let old = blocking(&self.reads, move || {
            Ok(store.formal_permit(&worker, now_ms())?)
        })
        .await?;
        if let Some(permit) = old {
            let store = self.store.clone();
            blocking(&self.writes, move || {
                Ok(store.revoke_formal_permit(&permit, now_ms())?)
            })
            .await?;
            self.wake.notify_waiters();
        }
        Ok(())
    }

    pub(super) fn formal_scope(&self, environment_id: &str) -> Option<String> {
        if !self.config.formal_compute
            || self.config.formal_reviewer_worker.is_none()
            || self.config.formal_callback.is_none()
            || !self
                .review
                .as_ref()
                .is_some_and(|review| review.formal_ready(environment_id))
            || !self.lanes.iter().any(|lane| {
                lane.id == "L1"
                    && lane.capability == "lean4:l1"
                    && lane.environment == environment_id
                    && !lane.private_packs
            })
        {
            return None;
        }
        self.metrics
            .capacity_reports()
            .draft_scope()
            .map(|scope| canary::formal_scope(&scope))
    }

    pub(super) async fn formal_permit(
        &self,
        caller: &Caller,
        environment_id: &str,
        scope: &str,
    ) -> Result<Option<FormalPermit>, EdgeError> {
        let member = &caller.identity;
        if member.trusted
            || self.config.formal_reviewer_worker.as_ref() == Some(&member.worker_id)
            || self.is_central(member)
            || !self.config.draft_probation_for(&member.member_id)
            || self.formal_scope(environment_id).as_deref() != Some(scope)
        {
            return Ok(None);
        }
        let Some(callback) = &self.config.formal_callback else {
            return Ok(None);
        };
        // Keep permit responses in order through the SQLite commit, including
        // explicit revocations. Never hold a SQLite transaction over HTTP.
        let _guard = self.auth.ordered(&caller.token).await?;
        if !self.auth.still_confirmed(&caller.token, member) {
            return Err(EdgeError::UNAUTHORIZED);
        }
        let busy = || EdgeError::busy(5);
        let request = PermitRequest {
            worker_id: &member.worker_id,
            member_id: &member.member_id,
            scope,
        };
        let reply = {
            let _slot = timeout(SLOT_WAIT, self.auth.slots.acquire())
                .await
                .map_err(|_| busy())?
                .map_err(|_| busy())?;
            post(
                &self.auth.client,
                callback,
                "permit",
                Some(&caller.token),
                &request,
            )
            .await
            .map_err(|_| busy())?
        };
        let Some(reply) = reply else {
            self.withdraw_permit(member.worker_id.clone()).await?;
            return Ok(None);
        };
        let grant: Grant = serde_json::from_slice(&reply).map_err(|_| busy())?;
        let expires_at_ms = grant.expires_at.checked_mul(1000).ok_or_else(busy)?;
        if grant.worker_id != member.worker_id
            || !grant.member_id.eq_ignore_ascii_case(&member.member_id)
            || grant.scope != scope
            || !valid_id(&grant.permit_id)
            || grant.generation == 0
            || expires_at_ms <= now_ms()
            || self.formal_scope(environment_id).as_deref() != Some(scope)
        {
            return Err(busy());
        }
        let permit = FormalPermit {
            permit_id: grant.permit_id,
            worker_id: grant.worker_id,
            member_id: member.member_id.clone(),
            generation: grant.generation,
            environment_id: environment_id.to_owned(),
            scope: grant.scope,
            expires_at_ms,
        };
        let store = self.store.clone();
        blocking(&self.writes, move || {
            let current = store.record_formal_permit(&permit, now_ms())?;
            Ok(current.then_some(permit))
        })
        .await
    }

    /// Authenticate the public handle before any remote permit lookup. False
    /// denotes an authorized draft, which cannot deliver a formal certificate.
    pub(super) async fn authorize_lease(
        &self,
        caller: &Caller,
        lease: &LeaseRef,
    ) -> Result<bool, EdgeError> {
        if (lease.epoch, lease.attempt) != (EDGE_EPOCH, EDGE_ATTEMPT) {
            return Err(EdgeError::STALE);
        }
        let store = self.store.clone();
        let lease_id = lease.lease_id.clone();
        let worker = caller.identity.worker_id.clone();
        let (found, job, binding, pilot) = blocking(&self.reads, move || {
            let found = store.find_lease(&lease_id)?.ok_or(EdgeError::STALE)?;
            if found.lease.worker_id != worker {
                return Err(EdgeError::STALE);
            }
            let job = store
                .job(&found.lane_id, &found.lease.request_id)?
                .ok_or(EdgeError::STALE)?;
            let binding = store.formal_lease(&lease_id)?;
            let pilot = binding.is_none()
                && job.request.capability == "lean4:l1"
                && store.public_l1_request(&found.lane_id, &found.lease.request_id)?;
            Ok((found, job, binding, pilot))
        })
        .await?;
        if !self.handles.matches(
            &lease.request_id,
            &found.lane_id,
            &found.lease.request_id,
            found.lease.epoch,
        ) {
            return Err(EdgeError::STALE);
        }
        let Some(binding) = binding else {
            return if job.request.capability == DRAFT_CAPABILITY {
                Ok(false)
            } else if caller.identity.trusted
                && (!pilot
                    || (self.is_central(&caller.identity)
                        && self.config.formal_reviewer_worker.as_ref()
                            == Some(&caller.identity.worker_id)))
            {
                Ok(true)
            } else {
                Err(EdgeError::UNAUTHORIZED)
            };
        };
        let permit = binding.permit;
        if found.lane_id != "L1"
            || job.request.capability != "lean4:l1"
            || permit.worker_id != caller.identity.worker_id
            || !permit
                .member_id
                .eq_ignore_ascii_case(&caller.identity.member_id)
            || permit.environment_id != job.request.environment_id
        {
            return Err(EdgeError::STALE);
        }
        let current = self
            .formal_permit(caller, &permit.environment_id, &permit.scope)
            .await?;
        let Some(current) = current.filter(|now| permit.same_grant(now)) else {
            return Err(EdgeError::UNAUTHORIZED);
        };
        let store = self.store.clone();
        let held = found.lease.lease_ref();
        let live = blocking(&self.reads, move || {
            Ok(store.formal_live(&held, &current, now_ms())?)
        })
        .await?;
        if !live {
            return Err(EdgeError::STALE);
        }
        Ok(true)
    }
}
