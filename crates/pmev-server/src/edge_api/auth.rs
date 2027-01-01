//! Identity of a node: its access token, confirmed by the Host.
//!
//! Tokens are hashed before they are used as a key and never reach a log line.

use axum::http::{header, HeaderMap};
use pmev_contract::edge_v2::edge_worker_id;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;
use tokio::time::timeout;

const HOST_TIMEOUT: Duration = Duration::from_secs(6);
/// How long a request may wait for a free slot towards the Host.
const SLOT_WAIT: Duration = Duration::from_secs(3);
const MAX_HOST_CALLS: usize = 64;
const MAX_CACHED: usize = 32_768;
const MAX_HOST_BODY: usize = 64 * 1024;
const MAX_TOKEN_BYTES: usize = 512;

/// A member access token. Not printable.
#[derive(Clone)]
pub struct AccessToken(String);

impl fmt::Debug for AccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl AccessToken {
    pub(super) fn worker_header(&self) -> Result<header::HeaderValue, AuthError> {
        let mut header = header::HeaderValue::from_str(&self.0).map_err(|_| AuthError::Denied)?;
        header.set_sensitive(true);
        Ok(header)
    }

    /// Requires exactly one `Authorization: Bearer pmt_...` header.
    pub fn from_headers(headers: &HeaderMap) -> Option<Self> {
        let mut values = headers.get_all(header::AUTHORIZATION).iter();
        let (Some(value), None) = (values.next(), values.next()) else {
            return None;
        };
        let token = value.to_str().ok()?.strip_prefix("Bearer ")?;
        let valid = token.len() <= MAX_TOKEN_BYTES
            && token
                .strip_prefix("pmt_")
                .is_some_and(|rest| !rest.is_empty())
            && token.bytes().all(|b| b.is_ascii_graphic());
        valid.then(|| Self(token.to_owned()))
    }

    pub fn worker_id(&self) -> String {
        edge_worker_id(&self.0)
    }

    fn key(&self) -> [u8; 32] {
        Sha256::digest(self.0.as_bytes()).into()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub worker_id: String,
    pub member_id: String,
    /// The established verifier role. A limited compute permit never sets this.
    pub trusted: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthError {
    /// The Host rejects the token, or its member may not verify.
    Denied,
    /// The Host cannot be asked right now.
    Unavailable,
}

struct Cached {
    identity: Identity,
    checked: Instant,
}

pub struct HostAuth {
    pub(super) client: reqwest::Client,
    health_url: String,
    pub(super) slots: Semaphore,
    /// Serialize Host checks for one token. Otherwise a late, older positive
    /// reply could recreate a cached identity after a fresh denial.
    checks: [tokio::sync::Mutex<()>; 256],
    ttl: Duration,
    cache: Mutex<HashMap<[u8; 32], Cached>>,
}

impl HostAuth {
    /// Use while holding the token's ordering guard after unrelated I/O.
    /// A slow heartbeat must not publish capacity over an intervening denial.
    pub(super) fn still_confirmed(&self, token: &AccessToken, identity: &Identity) -> bool {
        self.lock()
            .get(&token.key())
            .is_some_and(|cached| &cached.identity == identity)
    }

    pub(super) async fn ordered(
        &self,
        token: &AccessToken,
    ) -> Result<tokio::sync::MutexGuard<'_, ()>, AuthError> {
        timeout(SLOT_WAIT, self.checks[usize::from(token.key()[0])].lock())
            .await
            .map_err(|_| AuthError::Unavailable)
    }

    pub(super) fn http_client() -> Result<reqwest::Client, reqwest::Error> {
        reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .tcp_nodelay(true)
            // Strictly below Caddy/Host 60s idle timeout to eliminate half-closed socket 503s.
            .pool_idle_timeout(Duration::from_secs(30))
            .pool_max_idle_per_host(16)
            .timeout(HOST_TIMEOUT)
            .build()
    }

    /// `origin` is a validated origin without a trailing slash.
    pub fn new(origin: &str, ttl: Duration) -> Result<Self, reqwest::Error> {
        Ok(Self {
            client: Self::http_client()?,
            health_url: format!("{origin}/api/health"),
            slots: Semaphore::new(MAX_HOST_CALLS),
            checks: std::array::from_fn(|_| tokio::sync::Mutex::new(())),
            ttl,
            cache: Mutex::new(HashMap::new()),
        })
    }

    /// Identity from the cache if it is at most `max_age` old, else from the Host. Zero
    /// always asks the Host.
    pub async fn verify_within(
        &self,
        token: &AccessToken,
        max_age: Duration,
    ) -> Result<Identity, AuthError> {
        let key = token.key();
        let _check = self.ordered(token).await?;
        if let Some(hit) = self.lock().get(&key) {
            if hit.checked.elapsed() < max_age {
                return Ok(hit.identity.clone());
            }
        }
        // The age counts from before the call, so a slow answer is not fresher.
        let checked = Instant::now();
        let answer = self.ask(token).await;
        let mut cache = self.lock();
        match &answer {
            Ok(identity) => {
                if cache.len() >= MAX_CACHED && !cache.contains_key(&key) {
                    let ttl = self.ttl;
                    cache.retain(|_, hit| hit.checked.elapsed() < ttl);
                    if cache.len() >= MAX_CACHED {
                        cache.clear();
                    }
                }
                cache.insert(
                    key,
                    Cached {
                        identity: identity.clone(),
                        checked,
                    },
                );
            }
            Err(_) => {
                cache.remove(&key);
            }
        }
        answer
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<[u8; 32], Cached>> {
        self.cache.lock().unwrap_or_else(PoisonError::into_inner)
    }

    async fn ask(&self, token: &AccessToken) -> Result<Identity, AuthError> {
        let _slot = match timeout(SLOT_WAIT, self.slots.acquire()).await {
            Ok(Ok(slot)) => slot,
            _ => return Err(AuthError::Unavailable),
        };
        let unavailable = |_: reqwest::Error| AuthError::Unavailable;
        let mut response = self
            .client
            .get(&self.health_url)
            .bearer_auth(&token.0)
            .send()
            .await
            .map_err(unavailable)?;
        let status = response.status();
        if matches!(status.as_u16(), 401 | 403) {
            return Err(AuthError::Denied);
        }
        if !status.is_success() {
            tracing::warn!(
                status = status.as_u16(),
                "the Host did not confirm an identity"
            );
            return Err(AuthError::Unavailable);
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(unavailable)? {
            if body.len() + chunk.len() > MAX_HOST_BODY {
                return Err(AuthError::Unavailable);
            }
            body.extend_from_slice(&chunk);
        }
        let (member_id, trusted) = parse_health(&body)?;
        Ok(Identity {
            worker_id: token.worker_id(),
            member_id,
            trusted,
        })
    }
}

#[derive(Deserialize)]
struct Health {
    ok: bool,
    #[serde(default)]
    member_id: Option<String>,
    #[serde(default)]
    role: Option<String>,
    #[serde(default, deserialize_with = "present_roles")]
    roles: Option<Vec<String>>,
}

// Legacy Hosts omit roles. A malformed current array, including null, cannot
// promote a member by falling back to a stale primary role.
fn present_roles<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Vec<String>>, D::Error> {
    Vec::deserialize(d).map(Some)
}

/// Member and whether it may run formal jobs.
fn parse_health(body: &[u8]) -> Result<(String, bool), AuthError> {
    let health: Health = serde_json::from_slice(body).map_err(|_| AuthError::Unavailable)?;
    let member = health
        .member_id
        .as_deref()
        .map(str::trim)
        .unwrap_or_default();
    if !health.ok || member.is_empty() || member.len() > 64 {
        return Err(AuthError::Denied);
    }
    let roles = health.roles.as_deref().unwrap_or(health.role.as_slice());
    let has = |wanted: &str| {
        roles
            .iter()
            .any(|role| role.trim().eq_ignore_ascii_case(wanted))
    };
    let trusted = has("trusted_verifier");
    if !trusted && !has("draft_verifier") && !has("verifier") {
        return Err(AuthError::Denied);
    }
    Ok((member.to_owned(), trusted))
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
    fn only_a_single_member_token_is_accepted() {
        let token = AccessToken::from_headers(&headers(&["Bearer pmt_abc"])).unwrap();
        assert_eq!(format!("{token:?}"), "<redacted>");
        let long = format!("Bearer pmt_{}", "a".repeat(MAX_TOKEN_BYTES));
        for bad in [
            vec![],
            vec!["Bearer pmt_abc", "Bearer pmt_abc"],
            vec!["pmt_abc"],
            vec!["bearer pmt_abc"],
            vec!["Bearer pmt_"],
            vec!["Bearer abc"],
            vec!["Bearer pmt_a b"],
            vec!["Bearer  pmt_abc"],
            vec![long.as_str()],
        ] {
            assert!(
                AccessToken::from_headers(&headers(&bad)).is_none(),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn roles_decide_what_a_member_may_do() {
        let parse = |text: &str| parse_health(text.as_bytes());
        assert_eq!(
            parse(r#"{"ok":true,"member_id":" m1 ","role":"Trusted_Verifier","x":1}"#),
            Ok(("m1".into(), true))
        );
        assert_eq!(
            parse(r#"{"ok":true,"member_id":"m1","roles":["member","draft_verifier"]}"#),
            Ok(("m1".into(), false))
        );
        assert_eq!(
            parse(
                r#"{"ok":true,"member_id":"m1","role":"trusted_verifier","roles":["draft_verifier"]}"#
            ),
            Ok(("m1".into(), false))
        );
        for denied in [
            r#"{"ok":true,"member_id":"m1","role":"trusted_verifier","roles":[]}"#,
            r#"{"ok":true,"member_id":"m1","role":"verifier","roles":["prover"]}"#,
            r#"{"ok":false,"member_id":"m1","role":"verifier"}"#,
            r#"{"ok":true,"role":"verifier"}"#,
            r#"{"ok":true,"member_id":" ","role":"verifier"}"#,
            r#"{"ok":true,"member_id":"m1","role":"member"}"#,
            r#"{"ok":true,"member_id":"m1"}"#,
        ] {
            assert_eq!(parse(denied), Err(AuthError::Denied), "{denied}");
        }
        assert_eq!(parse("<html>"), Err(AuthError::Unavailable));
        assert_eq!(
            parse(r#"{"ok":true,"member_id":"m1","role":"trusted_verifier","roles":null}"#),
            Err(AuthError::Unavailable)
        );
    }
}
