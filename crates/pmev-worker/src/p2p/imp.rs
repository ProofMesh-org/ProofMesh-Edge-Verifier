use super::*;
use pmev_cas::p2p_swarm::{Peer, Swarm, SwarmConfig, UploadPolicy};
use pmev_contract::edge_v2::is_public_unicast_ip;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::Duration;

const SHUTDOWN_REFRESH_WAIT: Duration = Duration::from_secs(5);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Default)]
struct RefreshState {
    running: bool,
    pending: Option<TrustStore>,
    /// Monotonic high-water mark so stale pre-download trust snapshots can never
    /// resurrect revoked keys in `Swarm::offered` (Audit HIGH #3).
    max_seen_version: u64,
    stopped: bool,
    completed_passes: u64,
}

struct ActiveP2p {
    swarm: Mutex<Option<Arc<Swarm>>>,
    refresh: Mutex<RefreshState>,
    refresh_done: Condvar,
    allow_loopback: bool,
}

pub struct WorkerP2p {
    active: Option<Arc<ActiveP2p>>,
}

fn upload_policy(config: &P2pConfig) -> UploadPolicy {
    let default = UploadPolicy::default();
    UploadPolicy {
        nat_type: config.nat_type.unwrap_or(NatType::Symmetric),
        uplink_kbps: config.uplink_kbps,
        max_bytes_per_sec: config
            .max_upload_bytes_per_sec
            .unwrap_or(default.max_bytes_per_sec),
    }
}

impl WorkerP2p {
    pub fn disabled() -> Self {
        Self { active: None }
    }

    pub fn start(config: &P2pConfig, store: LocalStore) -> Result<Self, String> {
        if !config.enabled {
            return Ok(Self::disabled());
        }
        Self::start_inner(config, store, false)
    }

    #[cfg(test)]
    pub fn start_for_test(
        config: &P2pConfig,
        store: LocalStore,
        allow_loopback: bool,
    ) -> Result<Self, String> {
        if !config.enabled {
            return Ok(Self::disabled());
        }
        Self::start_inner(config, store, allow_loopback)
    }

    fn start_inner(
        config: &P2pConfig,
        store: LocalStore,
        allow_loopback: bool,
    ) -> Result<Self, String> {
        let bind = match &config.bind {
            Some(_) => match config.parsed_bind() {
                Some(addr) => vec![addr],
                None => return Err("invalid p2p.bind socket address".to_owned()),
            },
            None => Vec::new(),
        };
        let policy = upload_policy(config);
        let limit_kbps = (policy.limit() * 8 / 1000) as u32;
        if limit_kbps > 0 {
            log!(
                "P2P enabled by local config (D37 privacy notice: direct peer connections expose this machine's public IP to other opted-in members); upload cap {} kbps",
                limit_kbps
            );
        } else {
            log!(
                "P2P enabled by local config in download-only mode (D37 privacy notice: direct peer connections expose this machine's public IP to other opted-in members)"
            );
        }
        let swarm = Swarm::start(
            SwarmConfig {
                bind,
                upload: policy,
                allow_loopback,
            },
            store,
        )
        .map_err(|error| error.to_string())?;

        Ok(Self {
            active: Some(Arc::new(ActiveP2p {
                swarm: Mutex::new(Some(Arc::new(swarm))),
                refresh: Mutex::default(),
                refresh_done: Condvar::new(),
                allow_loopback,
            })),
        })
    }

    fn swarm(&self) -> Option<Arc<Swarm>> {
        self.active.as_ref().and_then(|a| lock(&a.swarm).clone())
    }

    pub fn is_enabled(&self) -> bool {
        self.swarm().is_some()
    }

    /// Only retain raw `.lcas` archives on disk when this node actively seeds uploads.
    pub fn keep_packs(&self) -> bool {
        self.status().upload_limit_kbps > 0
    }

    pub fn status(&self) -> P2pStatus {
        let Some(swarm) = self.swarm() else {
            return disabled_p2p_status();
        };
        let mut status = swarm.status();
        status.listen_port = status.listen_port.filter(|&port| port != 0);
        if status.upload_limit_kbps > 0 {
            status.iroh_node_id = Some(swarm.node_id());
            status
        } else {
            // Opted-in download-only: report node_id so center knows this node opted in
            // and may supply p2p_peers, while omitting listen_port and setting upload=0
            // so this node is never advertised as an uploader (D37 §2 & §4).
            P2pStatus {
                iroh_node_id: Some(swarm.node_id()),
                listen_port: None,
                nat_type: status.nat_type,
                uplink_kbps: status.uplink_kbps,
                upload_limit_kbps: 0,
            }
        }
    }

    /// 非阻塞触发后台可分享列表刷新；并发调用合并为单条后台线程，始终以最新信任根收尾。
    /// 拒绝旧版本信任根快照覆盖更高版本（防 O1 吊销竞态）。
    pub fn refresh_shared(&self, trust: TrustStore) {
        let Some(active) = &self.active else {
            return;
        };
        let version = trust.root().version();
        let should_spawn = {
            let mut state = lock(&active.refresh);
            if state.stopped || version < state.max_seen_version {
                return;
            }
            state.max_seen_version = version;
            state.pending = Some(trust);
            if state.running {
                false
            } else {
                state.running = true;
                true
            }
        };
        if !should_spawn {
            return;
        }
        let active_bg = Arc::clone(active);
        let spawned = thread::Builder::new()
            .name("pmev-p2p-refresh".to_owned())
            .spawn(move || run_refresh_loop(&active_bg));
        if let Err(error) = spawned {
            let mut state = lock(&active.refresh);
            state.pending = None;
            state.running = false;
            active.refresh_done.notify_all();
            log!("p2p refresh thread failed to start: {error}");
        }
    }

    pub fn source_for(&self, pack: &PackRef) -> Option<Arc<dyn RangeSource>> {
        if pack.p2p_peers.is_empty() || pmev_cas::r2_fetcher::is_presigned_pack(pack) {
            return None;
        }
        let active = self.active.as_ref()?;
        let swarm = lock(&active.swarm).clone()?;
        let own_id = swarm.node_id();
        let allow_loopback = active.allow_loopback;
        let peers: Vec<Peer> = pack
            .p2p_peers
            .iter()
            .filter(|peer| peer.node_id != own_id)
            .filter_map(|peer| {
                // Defense in depth (D37 §3 / Audit MEDIUM #9): only dial globally
                // routable public unicast addresses (never private LAN, CGNAT, or
                // IPv6 link-local/ULA) unless loopback is explicitly allowed in tests.
                let addrs: Vec<std::net::SocketAddr> = peer
                    .socket_addrs()
                    .into_iter()
                    .filter(|addr| {
                        let ip = addr.ip().to_canonical();
                        is_public_unicast_ip(ip) || (allow_loopback && ip.is_loopback())
                    })
                    .collect();
                if addrs.is_empty() {
                    return None;
                }
                Peer::new(&peer.node_id, &addrs)
            })
            .collect();
        if peers.is_empty() {
            return None;
        }
        Some(Arc::new(swarm.source(&peers)))
    }

    pub fn shutdown(&self) {
        let Some(active) = &self.active else {
            return;
        };
        {
            let mut state = lock(&active.refresh);
            state.stopped = true;
            state.pending = None;
        }
        if let Some(swarm) = lock(&active.swarm).take() {
            // Immediately halt in-flight uploads even if a background refresh still holds a clone.
            swarm.set_upload_policy(UploadPolicy {
                max_bytes_per_sec: 0,
                ..UploadPolicy::default()
            });
            drop(swarm);
        }
        let mut state = lock(&active.refresh);
        let deadline = std::time::Instant::now() + SHUTDOWN_REFRESH_WAIT;
        while state.running {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                break;
            }
            let (guard, wait) = active
                .refresh_done
                .wait_timeout(state, left)
                .unwrap_or_else(PoisonError::into_inner);
            state = guard;
            if wait.timed_out() {
                break;
            }
        }
    }

    #[cfg(test)]
    pub fn stats(&self) -> Option<pmev_cas::p2p_swarm::SwarmStats> {
        self.swarm().map(|s| s.stats())
    }

    #[cfg(test)]
    pub fn local_addrs(&self) -> Vec<std::net::SocketAddr> {
        self.swarm().map_or_else(Vec::new, |s| s.local_addrs())
    }

    #[cfg(test)]
    pub fn wait_refresh_idle(&self) {
        let Some(active) = &self.active else {
            return;
        };
        let mut state = lock(&active.refresh);
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        while state.running || state.pending.is_some() {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            assert!(!left.is_zero(), "timed out waiting for p2p refresh_shared");
            let (guard, _) = active
                .refresh_done
                .wait_timeout(state, left)
                .unwrap_or_else(PoisonError::into_inner);
            state = guard;
        }
    }

    #[cfg(test)]
    pub fn refresh_passes(&self) -> u64 {
        self.active
            .as_ref()
            .map_or(0, |a| lock(&a.refresh).completed_passes)
    }
}

fn run_refresh_loop(active: &ActiveP2p) {
    loop {
        let (trust, swarm) = {
            let mut state = lock(&active.refresh);
            if state.stopped {
                state.pending = None;
                state.running = false;
                active.refresh_done.notify_all();
                return;
            }
            let Some(trust) = state.pending.take() else {
                state.running = false;
                active.refresh_done.notify_all();
                return;
            };
            let swarm = lock(&active.swarm).clone();
            (trust, swarm)
        };
        let Some(swarm) = swarm else {
            let mut state = lock(&active.refresh);
            state.pending = None;
            state.running = false;
            active.refresh_done.notify_all();
            return;
        };
        if let Err(error) = swarm.refresh_shared(&trust) {
            log!("p2p refresh_shared failed: {error}");
        }
        let mut state = lock(&active.refresh);
        state.completed_passes = state.completed_passes.saturating_add(1);
        active.refresh_done.notify_all();
    }
}

impl Drop for WorkerP2p {
    fn drop(&mut self) {
        self.shutdown();
    }
}
