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
mod endpoint;
mod limiter;
mod sharing;
mod upload;

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, SocketAddr};
#[cfg(test)]
use std::sync::atomic::Ordering;
use std::sync::atomic::{AtomicU32, AtomicU64};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use blake3::Hash;
use iroh::endpoint::{Connection, ServerConfig};
#[cfg(test)]
use iroh::{endpoint::presets, RelayMode};
use iroh::{Endpoint, EndpointAddr, EndpointId};
use pmev_contract::edge_v2::{NatType, MAX_P2P_PEERS};
use tokio::runtime::{Handle, Runtime};
use tokio::sync::Semaphore;
use tokio::time::Instant;

use crate::bao_verify::{Outboard, GROUP_LEN};
use crate::local_store::LocalStore;
#[cfg(test)]
use crate::packfile::TrustStore;
use crate::r2_fetcher::RangeSource;
use limiter::Limiter;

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

impl Swarm {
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
