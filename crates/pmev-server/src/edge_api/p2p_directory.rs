//! In-memory directory of opted-in P2P peers (D37).
//!
//! Strictly enforces D37 privacy and safety invariants:
//! - Kept strictly in memory — never written to SQLite or disk.
//! - IP addresses are redacted from `Debug` output and never logged.
//! - Only nodes that explicitly opted in (`iroh_node_id.is_some()`) are tracked
//!   and eligible to receive `p2p_peers`.
//! - Only opted-in nodes with a nonzero `listen_port`, nonzero `upload_limit_kbps`,
//!   and a verified public unicast source IP are advertised as seeders.
//! - At most [`MAX_PEERS_PER_PACK`] (4) peers are returned per pack, excluding the
//!   requester and any stale or non-holding seeders.
//! - Opting out (`iroh_node_id: None`), explicit removal, or heartbeat staleness
//!   immediately removes a node from eligibility.

mod membership;
mod selection;

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Mutex, MutexGuard, PoisonError};

/// Maximum P2P peers handed out for a single pack (D37 §4).
pub const MAX_PEERS_PER_PACK: usize = 4;

/// Default staleness window: 6 missed 15-second heartbeats (90 seconds).
pub const DEFAULT_STALE_TTL_MS: u64 = 90_000;

struct Seeder {
    addr: SocketAddr,
    upload_limit_kbps: u32,
}

impl fmt::Debug for Seeder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Seeder")
            .field("addr", &"<redacted>")
            .field("upload_limit_kbps", &self.upload_limit_kbps)
            .finish()
    }
}

struct PeerEntry {
    node_id: String,
    seeder: Option<Seeder>,
    known_pack_keys: HashSet<u64>,
    last_seen_ms: u64,
}

impl fmt::Debug for PeerEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerEntry")
            .field("seeder", &self.seeder.is_some())
            .field("known_pack_keys", &self.known_pack_keys.len())
            .field("last_seen_ms", &self.last_seen_ms)
            .finish()
    }
}

#[derive(Default)]
struct DirectoryState {
    peers: HashMap<String, PeerEntry>,
}

/// Ephemeral in-memory registry of active, opted-in P2P workers.
pub struct P2pDirectory {
    state: Mutex<DirectoryState>,
    stale_ttl_ms: u64,
    #[cfg(test)]
    allow_loopback: bool,
}

impl Default for P2pDirectory {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for P2pDirectory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.lock();
        let active_seeders = state.peers.values().filter(|p| p.seeder.is_some()).count();
        f.debug_struct("P2pDirectory")
            .field("opted_in_peers", &state.peers.len())
            .field("active_seeders", &active_seeders)
            .field("stale_ttl_ms", &self.stale_ttl_ms)
            .finish()
    }
}

impl P2pDirectory {
    /// Create a directory with the default 90-second staleness TTL.
    pub fn new() -> Self {
        Self::with_stale_ttl_ms(DEFAULT_STALE_TTL_MS)
    }

    /// Create a directory with a custom staleness TTL (in milliseconds).
    pub fn with_stale_ttl_ms(stale_ttl_ms: u64) -> Self {
        Self {
            state: Mutex::default(),
            stale_ttl_ms,
            #[cfg(test)]
            allow_loopback: false,
        }
    }

    /// Test-only switch allowing loopback addresses to be registered as seeders.
    #[cfg(test)]
    pub fn allow_loopback(mut self) -> Self {
        self.allow_loopback = true;
        self
    }

    fn lock(&self) -> MutexGuard<'_, DirectoryState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn is_fresh(&self, last_seen_ms: u64, now_ms: u64) -> bool {
        now_ms.saturating_sub(last_seen_ms) <= self.stale_ttl_ms
    }
}

#[cfg(test)]
mod tests;
