use super::download::{BUSY_PATIENCE, BUSY_RETRY, COOLDOWN, POISON_BAN};
use super::limiter::{
    RttBaseline, DEFAULT_UPLOAD_CAP, MAX_UPLOAD_CAP, MIN_UPLOAD_RATE, RTT_BUCKET,
};
use super::upload::{parse_request, MAX_INBOUND_PER_IP, MAX_REJECTED};
use super::*;
use crate::packfile::testing::{build, key, object, trust_root, Fixture, Module};
use crate::packfile::{sign_manifest, BuiltPack, FileKind, ModuleLayout, BASE_WINDOW};
use crate::r2_fetcher::tests::{config, pack_server, sample, serve, Server};
use crate::r2_fetcher::{FetchConfig, FetchError, HttpFetcher};
use std::net::Ipv6Addr;
use std::ops::Range;
use std::sync::atomic::{AtomicBool, AtomicUsize};
use tempfile::TempDir;
use tokio::task::JoinSet;
use tokio::time::timeout;

const G: u64 = GROUP;
const MIB: usize = 1024 * 1024;

/// 上传按上限 2 MB/s 放开。
fn open_policy() -> UploadPolicy {
    UploadPolicy {
        nat_type: NatType::PublicV4,
        uplink_kbps: 100_000,
        max_bytes_per_sec: MAX_UPLOAD_CAP,
    }
}

fn loopback() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 0))
}

struct Node {
    swarm: Swarm,
    store: LocalStore,
    _dir: TempDir,
}

impl Node {
    fn new(upload: UploadPolicy) -> Self {
        Self::bound(loopback(), upload)
    }

    fn bound(addr: SocketAddr, upload: UploadPolicy) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = LocalStore::open(dir.path().join("cas"), 1 << 30).unwrap();
        let config = SwarmConfig {
            bind: vec![addr],
            upload,
            allow_loopback: true,
        };
        let swarm = Swarm::start(config, store.clone()).unwrap();
        Self {
            swarm,
            store,
            _dir: dir,
        }
    }

    /// 存有整包并已开始分享的节点。
    fn seeding(pack: &BuiltPack) -> Self {
        let node = Self::new(open_policy());
        node.add(pack);
        assert_eq!(node.swarm.refresh_shared(&trust()).unwrap(), 1);
        node
    }

    fn add(&self, pack: &BuiltPack) {
        let root = pack.manifest.lcas_root;
        self.store.put_bytes(root, &pack.lcas).unwrap();
        self.store.cache_manifest(&root, &signed(pack)).unwrap();
    }

    fn peer(&self) -> Peer {
        Peer::new(&self.swarm.node_id(), &self.swarm.local_addrs()).unwrap()
    }

    fn fetcher(&self, peers: &[Peer]) -> HttpFetcher {
        let config = FetchConfig {
            keep_packs: true,
            ..config()
        };
        HttpFetcher::new(config).with_source(Arc::new(self.swarm.source(peers)))
    }
}

fn trust() -> TrustStore {
    TrustStore::new(trust_root(1, 1, &[key(1)]))
}

fn signed(pack: &BuiltPack) -> Vec<u8> {
    sign_manifest(&pack.manifest, &[key(1)]).unwrap()
}

/// 约 `len` 字节、不可压缩的数据包。
fn big_pack(len: usize) -> BuiltPack {
    let mut data = object(1, BASE_WINDOW.start, 88);
    data.extend(sample(len).0);
    let module = Module {
        name: "Mathlib.Big".to_owned(),
        layout: ModuleLayout::Plain,
        files: vec![(FileKind::Olean, data)],
    };
    build(&[module], None).unwrap()
}

fn http_server(data: &[u8]) -> Server {
    let data = data.to_vec();
    Server::start(move |request| serve(&data, request))
}

fn wait_until(done: impl Fn() -> bool) {
    let started = std::time::Instant::now();
    while !done() {
        assert!(started.elapsed() < Duration::from_secs(20), "timed out");
        std::thread::sleep(Duration::from_millis(5));
    }
}

enum Then {
    Finish,
    Close,
    Hang,
}

/// 不守规矩的对端：对每个请求写出 `answer` 给的字节，再按 `Then` 收场。
struct Rogue {
    peer: Peer,
    hits: Arc<AtomicUsize>,
    _runtime: Background,
}

impl Rogue {
    fn start(answer: impl Fn(Range<u64>) -> (Vec<u8>, Then) + Send + Sync + 'static) -> Self {
        let runtime = Runtime::new().unwrap();
        let endpoint = runtime.block_on(bind_open());
        let addrs = endpoint.bound_sockets();
        let peer = Peer::new(&endpoint.id().to_string(), &addrs).unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let answer = Arc::new(answer);
        let counter = hits.clone();
        runtime.spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                let (answer, hits) = (answer.clone(), counter.clone());
                tokio::spawn(async move {
                    let Ok(connection) = incoming.await else {
                        return;
                    };
                    while let Ok((mut send, mut recv)) = connection.accept_bi().await {
                        hits.fetch_add(1, Ordering::Relaxed);
                        let mut request = [0; REQUEST_LEN];
                        recv.read_exact(&mut request).await.unwrap();
                        let (_, range) = parse_request(&request).unwrap();
                        let (bytes, then) = answer(range);
                        let _ = send.write_all(&bytes).await;
                        match then {
                            Then::Finish => drop(send.finish()),
                            Then::Close => {
                                let _ = send.finish();
                                let _ = send.stopped().await;
                                connection.close(1u32.into(), b"");
                            }
                            Then::Hang => std::mem::forget(send),
                        }
                    }
                });
            }
        });
        Self {
            peer,
            hits,
            _runtime: Background(Some(runtime)),
        }
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::Relaxed)
    }
}

/// 用默认传输参数（允许对端开流）监听回环的端点。
async fn bind_open() -> Endpoint {
    let builder = Endpoint::builder(presets::Minimal)
        .alpns(vec![ALPN.to_vec()])
        .relay_mode(RelayMode::Disabled)
        .clear_ip_transports();
    builder.bind_addr(loopback()).unwrap().bind().await.unwrap()
}

fn ok(bytes: &[u8]) -> Vec<u8> {
    [&[STATUS_OK], bytes].concat()
}

fn slice(data: &[u8], range: &Range<u64>) -> Vec<u8> {
    data[range.start as usize..range.end as usize].to_vec()
}

async fn dial(endpoint: &Endpoint, node: &Node) -> Option<Connection> {
    let addr = node.peer();
    let addr = EndpointAddr::new(addr.id).with_ip_addr(addr.addrs[0]);
    endpoint.connect(addr, ALPN).await.ok()
}

/// 发出原始请求，返回完整应答。
async fn ask(connection: &Connection, request: &[u8]) -> Option<Vec<u8>> {
    let (mut send, mut recv) = connection.open_bi().await.ok()?;
    send.write_all(request).await.ok()?;
    send.finish().ok()?;
    recv.read_to_end(4 * MIB).await.ok()
}

fn request(root: &Hash, start: u64, end: u64) -> Vec<u8> {
    [
        &root.as_bytes()[..],
        &start.to_le_bytes(),
        &end.to_le_bytes(),
    ]
    .concat()
}

// 保持原有的 p2p_swarm::tests::<测试名> 路径。
include!("policy.rs");
include!("download.rs");
include!("upload.rs");
