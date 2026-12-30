//! Per-requester peer selection and dependency plan enrichment.

use super::{P2pDirectory, MAX_PEERS_PER_PACK};
use pmev_contract::edge_v2::{module_key64, DependencyPlan, P2pPeer, PackRef};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;

/// Time-bucket duration (5 minutes) for deterministic per-requester peer selection,
/// preventing a single node from scraping the whole seeder pool via repeated calls.
const PEER_ROTATION_BUCKET_MS: u64 = 5 * 60 * 1_000;

impl P2pDirectory {
    /// Select up to [`MAX_PEERS_PER_PACK`] (4) upload seeders for `pack_bao_root`.
    ///
    /// Returns an empty list if `requester_worker_id` is not opted in or is stale
    /// (D37 §2 & §4). Never returns the requester itself, stale seeders, non-uploaders,
    /// duplicate `node_id`s, or seeders that do not hold the pack.
    ///
    /// `has_pack` is evaluated outside the directory lock so callers can safely query
    /// `Scheduler` cache digests without lock-ordering hazards.
    pub fn peers_for_pack(
        &self,
        requester_worker_id: &str,
        pack_bao_root: &str,
        now_ms: u64,
        has_pack: impl Fn(&str, u64) -> bool,
    ) -> Vec<P2pPeer> {
        let Some(pack_key) = module_key64(pack_bao_root) else {
            return Vec::new();
        };

        let candidates: Vec<(String, String, SocketAddr, bool)> = {
            let state = self.lock();
            let Some(requester) = state.peers.get(requester_worker_id) else {
                return Vec::new();
            };
            if !self.is_fresh(requester.last_seen_ms, now_ms) {
                return Vec::new();
            }
            let requester_node_id = requester.node_id.as_str();
            state
                .peers
                .iter()
                .filter_map(|(worker_id, entry)| {
                    if worker_id == requester_worker_id || entry.node_id == requester_node_id {
                        return None;
                    }
                    if !self.is_fresh(entry.last_seen_ms, now_ms) {
                        return None;
                    }
                    let seeder = entry.seeder.as_ref()?;
                    let known = entry.known_pack_keys.contains(&pack_key);
                    Some((worker_id.clone(), entry.node_id.clone(), seeder.addr, known))
                })
                .collect()
        };

        let mut eligible: Vec<(String, String, SocketAddr)> = candidates
            .into_iter()
            .filter(|(worker_id, _, _, known)| *known || has_pack(worker_id, pack_key))
            .map(|(worker_id, node_id, addr, _)| (worker_id, node_id, addr))
            .collect();

        if eligible.is_empty() {
            return Vec::new();
        }

        // Deterministic per-(requester, pack, 5-minute bucket) offset distributes load
        // across different requesters and time windows without letting one caller scrape
        // the entire seeder pool via repeated rapid requests (Audit HIGH #2).
        eligible.sort_by(|a, b| a.0.cmp(&b.0));
        let bucket = now_ms / PEER_ROTATION_BUCKET_MS;
        let mut h = Sha256::new();
        h.update(b"pmev-p2p-pick-v1\n");
        h.update(requester_worker_id.as_bytes());
        h.update(b"\n");
        h.update(pack_bao_root.as_bytes());
        h.update(b"\n");
        h.update(bucket.to_le_bytes());
        let digest = h.finalize();
        let seed = u64::from_le_bytes(digest[..8].try_into().unwrap());
        let start = (seed as usize) % eligible.len();
        eligible.rotate_left(start);

        let mut seen_nodes = HashSet::with_capacity(MAX_PEERS_PER_PACK);
        let mut selected = Vec::with_capacity(MAX_PEERS_PER_PACK);
        for (_, node_id, addr) in eligible {
            if seen_nodes.insert(node_id.clone()) {
                selected.push(P2pPeer {
                    node_id,
                    addrs: vec![addr.to_string()],
                });
                if selected.len() == MAX_PEERS_PER_PACK {
                    break;
                }
            }
        }
        selected
    }

    /// Populate `p2p_peers` on each `PackRef` for `requester_worker_id` (clearing
    /// existing peer lists if the requester is not opted in).
    pub fn enrich_packs(
        &self,
        requester_worker_id: &str,
        packs: &mut [PackRef],
        now_ms: u64,
        has_pack: impl Fn(&str, u64) -> bool,
    ) {
        if !self.is_opted_in(requester_worker_id, now_ms) {
            for pack in packs {
                pack.p2p_peers.clear();
            }
            return;
        }
        for pack in packs {
            if pmev_cas::r2_fetcher::is_presigned_pack(pack) {
                pack.p2p_peers.clear();
                continue;
            }
            pack.p2p_peers =
                self.peers_for_pack(requester_worker_id, &pack.bao_root, now_ms, &has_pack);
        }
    }

    /// Populate `p2p_peers` on every `PackRef` in a `DependencyPlan` (`base_packs` and
    /// `precompiled_modules`), memoizing lookups per `bao_root` within the call.
    pub fn enrich_dependency_plan(
        &self,
        requester_worker_id: &str,
        plan: &mut DependencyPlan,
        now_ms: u64,
        has_pack: impl Fn(&str, u64) -> bool,
    ) {
        if !self.is_opted_in(requester_worker_id, now_ms) {
            for pack in &mut plan.base_packs {
                pack.p2p_peers.clear();
            }
            for module in &mut plan.precompiled_modules {
                module.pack.p2p_peers.clear();
            }
            return;
        }
        let mut by_root: HashMap<String, Vec<P2pPeer>> = HashMap::new();
        let mut lookup = |bao_root: &str| {
            by_root
                .entry(bao_root.to_owned())
                .or_insert_with(|| {
                    self.peers_for_pack(requester_worker_id, bao_root, now_ms, &has_pack)
                })
                .clone()
        };
        for pack in plan.base_packs.iter_mut().chain(
            plan.precompiled_modules
                .iter_mut()
                .map(|module| &mut module.pack),
        ) {
            if pmev_cas::r2_fetcher::is_presigned_pack(pack) {
                pack.p2p_peers.clear();
            } else {
                pack.p2p_peers = lookup(&pack.bao_root);
            }
        }
    }
}
