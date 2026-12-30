//! Opt-in, seeder eligibility and eviction of stale peers.

use super::{P2pDirectory, PeerEntry, Seeder};
use crate::edge_api::limits::is_public_unicast;
use pmev_contract::edge_v2::{NatType, P2pStatus};
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};

/// Hard memory bound on tracked opted-in peers.
const MAX_TRACKED_PEERS: usize = 16_384;

/// Hard memory bound on pack keys stored directly per peer.
const MAX_CACHED_KEYS_PER_PEER: usize = 1_024;

fn is_valid_node_id(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl P2pDirectory {
    fn is_admissible_ip(&self, ip: IpAddr) -> bool {
        let canonical = ip.to_canonical();
        #[cfg(test)]
        if self.allow_loopback && canonical.is_loopback() {
            return true;
        }
        is_public_unicast(canonical)
    }

    /// Record a worker's heartbeat P2P status.
    ///
    /// - When `status.iroh_node_id` is `None`, the worker is immediately removed
    ///   (D37 §4: opting out removes the node from all P2P lists).
    /// - When `status.iroh_node_id` is `Some(node_id)`, the worker is tracked as
    ///   opted-in (eligible to receive `p2p_peers`), and is additionally registered
    ///   as an upload seeder only if `listen_port` is `Some(port)` (`port != 0`),
    ///   `upload_limit_kbps > 0`, and `source_ip` is an admissible public unicast IP.
    pub fn record_heartbeat(
        &self,
        worker_id: &str,
        source_ip: impl Into<Option<IpAddr>>,
        status: &P2pStatus,
        cached_pack_keys: &[u64],
        now_ms: u64,
    ) {
        let Some(node_id) = status.iroh_node_id.as_deref() else {
            self.remove(worker_id);
            return;
        };
        if !is_valid_node_id(node_id) {
            self.remove(worker_id);
            return;
        }

        let seeder = match (
            status.listen_port,
            status.upload_limit_kbps,
            source_ip.into(),
        ) {
            (Some(port), limit, Some(ip))
                if port != 0 && limit > 0 && self.is_admissible_ip(ip) =>
            {
                let canonical = ip.to_canonical();
                // Audit MEDIUM #8: ensure reported NAT family matches the connection's IP family
                // so dual-stack ephemeral ports from the wrong family are never advertised.
                let family_matches = match status.nat_type {
                    NatType::PublicV4 => canonical.is_ipv4(),
                    NatType::PublicV6 => canonical.is_ipv6(),
                    NatType::Cone => true,
                    NatType::Symmetric => false,
                };
                family_matches.then_some(Seeder {
                    addr: SocketAddr::new(canonical, port),
                    upload_limit_kbps: limit,
                })
            }
            _ => None,
        };

        let known_pack_keys: HashSet<u64> = cached_pack_keys
            .iter()
            .copied()
            .take(MAX_CACHED_KEYS_PER_PEER)
            .collect();

        let mut state = self.lock();
        if !state.peers.contains_key(worker_id) && state.peers.len() >= MAX_TRACKED_PEERS {
            state
                .peers
                .retain(|_, entry| self.is_fresh(entry.last_seen_ms, now_ms));
            if state.peers.len() >= MAX_TRACKED_PEERS {
                if let Some(oldest_id) = state
                    .peers
                    .iter()
                    .min_by_key(|(_, entry)| entry.last_seen_ms)
                    .map(|(id, _)| id.clone())
                {
                    state.peers.remove(&oldest_id);
                }
            }
        }

        state.peers.insert(
            worker_id.to_owned(),
            PeerEntry {
                node_id: node_id.to_owned(),
                seeder,
                known_pack_keys,
                last_seen_ms: now_ms,
            },
        );
    }

    /// Record an additional pack `module_key64` held by an already opted-in worker.
    pub fn record_pack_holder(&self, worker_id: &str, pack_key64: u64) {
        let mut state = self.lock();
        if let Some(entry) = state.peers.get_mut(worker_id) {
            if entry.known_pack_keys.len() < MAX_CACHED_KEYS_PER_PEER {
                entry.known_pack_keys.insert(pack_key64);
            }
        }
    }

    /// Immediately remove a worker (e.g. on opt-out, quarantine, or disconnect).
    pub fn remove(&self, worker_id: &str) {
        self.lock().peers.remove(worker_id);
    }

    /// Evict all entries whose last heartbeat is older than `stale_ttl_ms`.
    /// Returns the number of evicted entries.
    pub fn evict_stale(&self, now_ms: u64) -> usize {
        let mut state = self.lock();
        let before = state.peers.len();
        state
            .peers
            .retain(|_, entry| self.is_fresh(entry.last_seen_ms, now_ms));
        before.saturating_sub(state.peers.len())
    }

    /// Whether `worker_id` is currently opted in and fresh at `now_ms`.
    pub fn is_opted_in(&self, worker_id: &str, now_ms: u64) -> bool {
        self.lock()
            .peers
            .get(worker_id)
            .is_some_and(|entry| self.is_fresh(entry.last_seen_ms, now_ms))
    }

    /// Count of fresh `(opted_in_peers, active_seeders)` at `now_ms`.
    pub fn active_peer_counts(&self, now_ms: u64) -> (usize, usize) {
        let state = self.lock();
        let mut opted_in = 0usize;
        let mut seeders = 0usize;
        for entry in state.peers.values() {
            if self.is_fresh(entry.last_seen_ms, now_ms) {
                opted_in += 1;
                if entry.seeder.is_some() {
                    seeders += 1;
                }
            }
        }
        (opted_in, seeders)
    }
}
