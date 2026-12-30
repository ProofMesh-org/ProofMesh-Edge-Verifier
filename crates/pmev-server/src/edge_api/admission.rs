//! Authenticate and rate-limit callers before reading their messages.

use super::limits::{client_address, source_key};
use super::{AccessToken, Caller, Edge, EdgeError, Identity, BODY_WAIT, SLOT_WAIT};
use crate::http_util::read_body;
use axum::body::Body;
use axum::http::HeaderMap;
use hyper::body::Body as _;
use pmev_contract::edge_v2::EdgeMessage;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::time::timeout;

/// Two members in one such network count as one for quorum votes.
fn network_prefix(address: IpAddr) -> String {
    match address {
        IpAddr::V4(v4) => format!("{}.{}", v4.octets()[0], v4.octets()[1]),
        IpAddr::V6(v6) => format!("{:x}:{:x}", v6.segments()[0], v6.segments()[1]),
    }
}

impl Edge {
    /// Rate limits and identity. Runs before anything of the body is read.
    pub(super) async fn admit(
        &self,
        peer: SocketAddr,
        headers: &HeaderMap,
        max_age: Duration,
    ) -> Result<Caller, EdgeError> {
        let limited = |wait: Duration| EdgeError::busy(wait.as_secs() + 1);
        let now = std::time::Instant::now();
        let address = client_address(peer.ip(), headers, &self.config.trusted_proxies);
        self.sources
            .check(source_key(address), now)
            .map_err(limited)?;
        let token = AccessToken::from_headers(headers).ok_or(EdgeError::UNAUTHORIZED)?;
        let identity = self.auth.verify_within(&token, max_age).await?;
        self.workers
            .check(identity.worker_id.clone(), now)
            .map_err(limited)?;
        Ok(Caller {
            token,
            identity,
            ip_prefix_16: network_prefix(address),
        })
    }

    pub(super) async fn receive<T: EdgeMessage>(
        &self,
        caller: &Caller,
        body: Body,
        claimed_id: impl Fn(&T) -> &str,
    ) -> Result<T, EdgeError> {
        let expected = body.size_hint().upper().unwrap_or(u64::MAX);
        let kib = (expected.min(T::MAX_BYTES as u64) / 1024 + 1) as u32;
        let _budget = match timeout(SLOT_WAIT, self.bodies.acquire_many(kib)).await {
            Ok(Ok(permit)) => permit,
            _ => return Err(EdgeError::busy(2)),
        };
        let bytes = read_body(body, T::MAX_BYTES, BODY_WAIT).await?;
        let message = T::decode(&bytes)?;
        if claimed_id(&message) != caller.identity.worker_id {
            return Err(EdgeError::UNAUTHORIZED);
        }
        Ok(message)
    }

    /// Whether the node is a machine of the center. A trusted verifier is only a
    /// member allowed to try formal jobs.
    pub(super) fn is_central(&self, identity: &Identity) -> bool {
        let member = identity.member_id.to_ascii_lowercase();
        self.config.central_members.contains(&member)
    }
}
