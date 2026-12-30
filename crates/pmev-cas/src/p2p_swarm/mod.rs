//! 可选的 P2P 分块来源：向其他志愿者要数据包，也按限额把本机的数据包分给别人。
//!
//! 只借用 iroh 的 QUIC 端点，不用中继、DNS 发现或端口映射，除了调用方给出的对端地址不联系
//! 任何第三方。对端完全不可信：收到的字节必须先通过 HTTPS 取得的 [`Outboard`] 校验，
//! 对端失败时由 [`HttpFetcher`](crate::r2_fetcher::HttpFetcher) 从断点改走 HTTPS。
//!
//! 只提供清单在当前信任根下验签通过、且本机存有整包的 `.lcas`，其余对象一律答“没有”。
//! 请求与响应中只有内容哈希、偏移和数据，不含路径、用户名或主机名。
//!
//! 协议 `pmev/cas/1`：每个双向流一次请求，内容为 32 字节根哈希加两个小端 u64（起、止偏移），
//! 响应为 1 字节状态，成功时后接原始字节。

mod download;
mod limiter;
mod upload;

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use blake3::Hash;
use iroh::endpoint::{presets, Connection, QuicTransportConfig, ServerConfig};
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMode};
use pmev_contract::edge_v2::{NatType, P2pStatus, MAX_P2P_PEERS};
use tokio::runtime::{Handle, Runtime};
use tokio::sync::Semaphore;
use tokio::time::Instant;

use crate::bao_verify::{Outboard, GROUP_LEN};
use crate::local_store::{LocalStore, StoreError};
use crate::packfile::TrustStore;
use crate::r2_fetcher::RangeSource;
use limiter::Limiter;
use upload::accept_loop;

const ALPN: &[u8] = b"pmev/cas/1";
const REQUEST_LEN: usize = 48;
/// 单次请求的上限，也是下载时的分块大小。
const BLOCK_LEN: u64 = 1024 * 1024;
const GROUP: u64 = GROUP_LEN as u64;

const STATUS_OK: u8 = 0;
const STATUS_BUSY: u8 = 1;
const STATUS_NOT_FOUND: u8 = 2;
const STATUS_REFUSED: u8 = 3;

const MAX_UPLOADS: usize = 4;
const MAX_INBOUND: usize = 32;
/// 每条连接同时进行的请求数，两端都遵守。
const STREAMS_PER_CONNECTION: usize = 2;
const MAX_ADDRS_PER_PEER: usize = 8;
/// 单个请求的时限为 5 秒加按此速率传完的时间。
const MIN_PEER_RATE: u64 = 128 * 1024;
const MAX_PENALTIES: usize = 1024;

fn patience(len: u64) -> Duration {
    Duration::from_secs(5) + Duration::from_secs_f64(len as f64 / MIN_PEER_RATE as f64)
}

#[derive(Debug, thiserror::Error)]
pub enum SwarmError {
    #[error("p2p runtime: {0}")]
    Runtime(#[from] io::Error),
    #[error("p2p endpoint: {0}")]
    Endpoint(String),
    #[error("p2p endpoint did not start in time")]
    Timeout,
}

/// 上传限额。默认上行未知，因此只下载。
#[derive(Clone, Copy, Debug)]
pub struct UploadPolicy {
    /// 不确定时填 [`NatType::Symmetric`]。
    pub nat_type: NatType,
    /// 实测物理上行带宽，0 表示未知。
    pub uplink_kbps: u32,
    /// 用户设定的上限，默认 1 MB/s，超过 2 MB/s 按 2 MB/s 计，0 表示关闭上传。
    pub max_bytes_per_sec: u64,
}

#[derive(Clone, Debug, Default)]
pub struct SwarmConfig {
    /// 监听地址，每个地址族最多一个。为空时监听全部网卡的随机端口。
    pub bind: Vec<SocketAddr>,
    pub upload: UploadPolicy,
    /// 仅供测试：允许连接回环地址。
    pub allow_loopback: bool,
}

/// 一个候选对端。没有发现服务，因此地址必须由调用方提供。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peer {
    id: EndpointId,
    addrs: Vec<SocketAddr>,
}

impl Peer {
    /// `id` 为 64 位小写十六进制端点标识，格式不符时返回 `None`。
    pub fn new(id: &str, addrs: &[SocketAddr]) -> Option<Self> {
        let bytes = Hash::from_hex(id).ok()?;
        Some(Self {
            id: EndpointId::from_bytes(bytes.as_bytes()).ok()?,
            addrs: addrs.to_vec(),
        })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SwarmStats {
    pub uploaded_bytes: u64,
    /// 通过校验的下载字节数。
    pub downloaded_bytes: u64,
    /// 因发来的内容不符而封禁对端的次数。
    pub poisoned: u64,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Default)]
struct Counters {
    uploaded: AtomicU64,
    downloaded: AtomicU64,
    poisoned: AtomicU64,
}

/// 暂不使用的对端及解除时间。
#[derive(Default)]
struct Penalties(HashMap<EndpointId, Instant>);

impl Penalties {
    fn is_active(&self, id: &EndpointId) -> bool {
        self.0.get(id).is_some_and(|until| *until > Instant::now())
    }

    /// 返回此前是否未受处罚。只会延长，不会缩短已有处罚。
    fn add(&mut self, id: EndpointId, time: Duration) -> bool {
        let now = Instant::now();
        let fresh = !self.is_active(&id);
        if fresh && self.0.len() >= MAX_PENALTIES {
            self.0.retain(|_, until| *until > now);
            if self.0.len() >= MAX_PENALTIES {
                let soonest = self.0.iter().min_by_key(|(_, until)| **until);
                if let Some(id) = soonest.map(|(id, _)| *id) {
                    self.0.remove(&id);
                }
            }
        }
        let until = self.0.entry(id).or_insert(now);
        *until = (*until).max(now + time);
        fresh
    }
}

struct Shared {
    endpoint: Endpoint,
    /// 入站连接的传输参数，接收窗口很小，因为请求只有 48 字节。
    inbound: Arc<ServerConfig>,
    store: LocalStore,
    allow_loopback: bool,
    policy: Mutex<UploadPolicy>,
    limiter: Limiter,
    /// 允许提供的 `.lcas` 根哈希。
    offered: Mutex<HashSet<Hash>>,
    uploads: Arc<Semaphore>,
    connections: Arc<Semaphore>,
    inbound_ips: Mutex<HashMap<IpAddr, usize>>,
    penalties: Mutex<Penalties>,
    counters: Counters,
}

/// 后台释放运行时。直接丢弃 `Runtime` 会阻塞，在异步上下文中还会 panic。
struct Background(Option<Runtime>);

impl Drop for Background {
    fn drop(&mut self) {
        if let Some(runtime) = self.0.take() {
            runtime.shutdown_background();
        }
    }
}

/// 本机的 P2P 节点。丢弃后停止上传，由它产生的 [`PeerSource`] 不再提供数据。
pub struct Swarm {
    shared: Arc<Shared>,
    handle: Handle,
    _runtime: Background,
}

fn outbound_transport() -> QuicTransportConfig {
    QuicTransportConfig::builder()
        .max_concurrent_bidi_streams(0u32.into())
        .max_concurrent_uni_streams(0u32.into())
        .datagram_receive_buffer_size(None)
        .stream_receive_window((512u32 * 1024).into())
        .receive_window((1024u32 * 1024).into())
        .send_window(16 * 1024)
        .build()
}

fn inbound_transport() -> QuicTransportConfig {
    QuicTransportConfig::builder()
        .max_concurrent_bidi_streams((STREAMS_PER_CONNECTION as u32).into())
        .max_concurrent_uni_streams(0u32.into())
        .datagram_receive_buffer_size(None)
        .stream_receive_window(1024u32.into())
        .receive_window(4096u32.into())
        .send_window(256 * 1024)
        .build()
}

async fn bind(bind: Vec<SocketAddr>) -> Result<Endpoint, SwarmError> {
    // Minimal 只设置加密后端，没有中继和地址发现。
    let mut builder = Endpoint::builder(presets::Minimal)
        .alpns(vec![ALPN.to_vec()])
        .relay_mode(RelayMode::Disabled)
        .transport_config(outbound_transport());
    if !bind.is_empty() {
        builder = builder.clear_ip_transports();
    }
    for addr in bind {
        builder = builder
            .bind_addr(addr)
            .map_err(|error| SwarmError::Endpoint(error.to_string()))?;
    }
    builder
        .bind()
        .await
        .map_err(|error| SwarmError::Endpoint(error.to_string()))
}

impl Swarm {
    /// 启动节点。身份密钥每次随机生成，不落盘。
    ///
    /// 会短暂阻塞，但可以在异步上下文中调用。开始分享前还需调用 [`Self::refresh_shared`]。
    pub fn start(config: SwarmConfig, store: LocalStore) -> Result<Self, SwarmError> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(8)
            .thread_name("pmev-p2p")
            .enable_all()
            .build()?;
        let runtime = Background(Some(runtime));
        let handle = match &runtime.0 {
            Some(runtime) => runtime.handle().clone(),
            None => return Err(SwarmError::Timeout),
        };
        let (sender, receiver) = mpsc::channel();
        handle.spawn(async move {
            let _ = sender.send(bind(config.bind).await);
        });
        let endpoint = receiver
            .recv_timeout(Duration::from_secs(10))
            .map_err(|_| SwarmError::Timeout)??;
        let inbound = endpoint
            .create_server_config_builder(vec![ALPN.to_vec()])
            .set_transport_config(inbound_transport())
            .build();
        let shared = Arc::new(Shared {
            endpoint,
            inbound: Arc::new(inbound),
            store,
            allow_loopback: config.allow_loopback,
            policy: Mutex::new(config.upload),
            limiter: Limiter::new(config.upload.limit()),
            offered: Mutex::default(),
            uploads: Arc::new(Semaphore::new(MAX_UPLOADS)),
            connections: Arc::new(Semaphore::new(MAX_INBOUND)),
            inbound_ips: Mutex::default(),
            penalties: Mutex::default(),
            counters: Counters::default(),
        });
        handle.spawn(accept_loop(shared.clone()));
        Ok(Self {
            shared,
            handle,
            _runtime: runtime,
        })
    }

    /// 本节点标识，64 位小写十六进制。
    pub fn node_id(&self) -> String {
        self.shared.endpoint.id().to_string()
    }

    /// 实际监听的地址。监听全部网卡时 IP 部分为未指定地址，只有端口有意义。
    pub fn local_addrs(&self) -> Vec<SocketAddr> {
        self.shared.endpoint.bound_sockets()
    }

    /// 运行中调整限额，设为 0 时正在进行的上传立即中止。
    pub fn set_upload_policy(&self, policy: UploadPolicy) {
        *lock(&self.shared.policy) = policy;
        self.shared.limiter.set_ceiling(policy.limit());
    }

    /// 供心跳上报的状态。只下载时不公开节点标识与监听端口。
    pub fn status(&self) -> P2pStatus {
        let policy = *lock(&self.shared.policy);
        let limit = policy.limit();
        let listen_port = (limit > 0)
            .then(|| {
                let addrs = self.local_addrs();
                let preferred = match policy.nat_type {
                    NatType::PublicV6 => addrs.iter().find(|a| a.is_ipv6()),
                    NatType::PublicV4 | NatType::Cone => addrs.iter().find(|a| a.is_ipv4()),
                    NatType::Symmetric => None,
                };
                preferred.or_else(|| addrs.first()).map(|a| a.port())
            })
            .flatten();
        P2pStatus {
            iroh_node_id: (limit > 0).then(|| self.node_id()),
            listen_port,
            nat_type: policy.nat_type,
            uplink_kbps: policy.uplink_kbps,
            // 上限 2 MB/s，窄化不会截断。
            upload_limit_kbps: (limit * 8 / 1000) as u32,
        }
    }

    pub fn stats(&self) -> SwarmStats {
        let counters = &self.shared.counters;
        SwarmStats {
            uploaded_bytes: counters.uploaded.load(Ordering::Relaxed),
            downloaded_bytes: counters.downloaded.load(Ordering::Relaxed),
            poisoned: counters.poisoned.load(Ordering::Relaxed),
        }
    }

    /// 重建可分享列表，返回包数。启动后、装完包后和信任根轮转后都要调用。
    ///
    /// 只收录清单在 `trust` 下验签通过且本机存有整包的对象，首次收录时重算整包哈希，
    /// 因此可能阻塞较久。
    pub fn refresh_shared(&self, trust: &TrustStore) -> Result<usize, StoreError> {
        let store = &self.shared.store;
        let known = lock(&self.shared.offered).clone();
        let mut offered = HashSet::new();
        for root in store.cached_pack_roots() {
            if store.is_private_pack(&root) {
                continue;
            }
            let Some(signed) = store.cached_manifest(&root) else {
                continue;
            };
            let Ok(manifest) = trust.open_manifest(&signed) else {
                continue;
            };
            if manifest.lcas_root != root {
                continue;
            }
            let complete = store
                .peek(&root)
                .is_some_and(|pack| pack.len() == manifest.lcas_len);
            if complete && (known.contains(&root) || store.scrub(&root)?) {
                offered.insert(root);
            }
        }
        let count = offered.len();
        *lock(&self.shared.offered) = offered;
        Ok(count)
    }

    /// 为一次下载建立来源。没有可拨地址的对端、重复项和本机会被略过，最多取 16 个。
    pub fn source(&self, peers: &[Peer]) -> PeerSource {
        let mut seen = HashSet::from([self.shared.endpoint.id()]);
        let peers = peers
            .iter()
            .filter(|peer| seen.insert(peer.id))
            .filter_map(|peer| {
                let addrs = peer.addrs.iter().copied();
                let addrs: Vec<_> = addrs
                    .filter(|addr| is_dialable(addr, self.shared.allow_loopback))
                    .take(MAX_ADDRS_PER_PEER)
                    .collect();
                (!addrs.is_empty()).then(|| Link {
                    addr: addrs
                        .into_iter()
                        .fold(EndpointAddr::new(peer.id), EndpointAddr::with_ip_addr),
                    gate: Semaphore::new(STREAMS_PER_CONNECTION),
                    connection: tokio::sync::Mutex::default(),
                })
            })
            .take(MAX_P2P_PEERS)
            .collect();
        PeerSource {
            inner: Arc::new(Links {
                shared: self.shared.clone(),
                peers,
                failures: AtomicU32::new(0),
                missing: Mutex::default(),
            }),
            handle: self.handle.clone(),
        }
    }
}

fn is_dialable(addr: &SocketAddr, allow_loopback: bool) -> bool {
    let ip = addr.ip().to_canonical();
    let special = match ip {
        IpAddr::V4(ip) => ip.is_broadcast() || ip.is_link_local(),
        IpAddr::V6(_) => false,
    };
    addr.port() != 0
        && !special
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && (allow_loopback || !ip.is_loopback())
}

struct Link {
    addr: EndpointAddr,
    gate: Semaphore,
    connection: tokio::sync::Mutex<Option<Connection>>,
}

struct Links {
    shared: Arc<Shared>,
    peers: Vec<Link>,
    failures: AtomicU32,
    /// 已答复没有该对象或拒绝连接的对端。
    missing: Mutex<HashSet<(usize, Hash)>>,
}

/// 一组对端组成的 [`RangeSource`]，交给
/// [`HttpFetcher::with_source`](crate::r2_fetcher::HttpFetcher::with_source) 使用。
pub struct PeerSource {
    inner: Arc<Links>,
    handle: Handle,
}

#[cfg(test)]
#[allow(clippy::single_range_in_vec_init)]
mod tests;
