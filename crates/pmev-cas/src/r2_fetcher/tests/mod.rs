mod presigned;

use super::admission::{SlotBudget, MAX_SLOTS, MIN_PARALLEL_FILES, SMALL_FILE_BYTES};
use super::install::write_batches;
use super::*;
use crate::bao_verify::GROUP_LEN;
use crate::packfile::testing::{key, Fixture, MANIFEST_CHECKS};
use crate::packfile::TrustRootLedger;
use pmev_contract::edge_v2::PackRef;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{mpsc, Mutex};
use tempfile::TempDir;

const G: u64 = GROUP_LEN as u64;

pub(crate) struct Request {
    path: String,
    range: Option<Range<u64>>,
    /// 从 0 开始的请求序号。
    index: usize,
}

/// 原样写给客户端的响应字节，写完即断开。
pub(crate) struct Reply(Vec<u8>);

fn reply(status: u16, headers: &[(&str, String)], body: &[u8]) -> Reply {
    let mut out = format!("HTTP/1.1 {status} X\r\nConnection: close\r\n");
    for (name, value) in headers {
        out += &format!("{name}: {value}\r\n");
    }
    let mut out = (out + "\r\n").into_bytes();
    out.extend_from_slice(body);
    Reply(out)
}

fn sized(status: u16, body: &[u8]) -> Reply {
    reply(status, &[("Content-Length", body.len().to_string())], body)
}

/// 行为正确的对象存储。
pub(crate) fn serve(data: &[u8], request: &Request) -> Reply {
    serve_cut(data, request, usize::MAX)
}

/// 声明完整长度，但只发前 `cut` 字节就断开。
fn serve_cut(data: &[u8], request: &Request, cut: usize) -> Reply {
    let (status, range) = match &request.range {
        Some(range) => (206, range.clone()),
        None => (200, 0..data.len() as u64),
    };
    let body = &data[range.start as usize..range.end as usize];
    let mut headers = vec![("Content-Length", body.len().to_string())];
    if status == 206 {
        let value = format!("bytes {}-{}/{}", range.start, range.end - 1, data.len());
        headers.push(("Content-Range", value));
    }
    reply(status, &headers, &body[..body.len().min(cut)])
}

type Log = Mutex<Vec<(String, Option<Range<u64>>)>>;

pub(crate) struct Server {
    base: String,
    log: Arc<Log>,
}

impl Server {
    pub(crate) fn start(handler: impl Fn(&Request) -> Reply + Send + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let log = Arc::new(Mutex::new(Vec::new()));
        let shared = log.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                // 客户端可能提前断开，写失败不算测试失败。
                let _ = answer(stream, &shared, &handler);
            }
        });
        Self { base, log }
    }

    pub(crate) fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    pub(crate) fn ranges(&self) -> Vec<Range<u64>> {
        let log = self.log.lock().unwrap();
        log.iter().filter_map(|(_, range)| range.clone()).collect()
    }

    fn count(&self) -> usize {
        self.log.lock().unwrap().len()
    }
}

fn answer(mut stream: TcpStream, log: &Log, handler: &dyn Fn(&Request) -> Reply) -> io::Result<()> {
    let mut lines = BufReader::new(stream.try_clone()?).lines();
    let first = lines.next().ok_or(io::ErrorKind::UnexpectedEof)??;
    let path = first.split(' ').nth(1).unwrap_or_default().to_owned();
    let mut range = None;
    for line in lines {
        let line = line?.to_ascii_lowercase();
        if line.is_empty() {
            break;
        }
        if let Some(value) = line.strip_prefix("range: bytes=") {
            let (start, end) = value.split_once('-').unwrap();
            range = Some(start.parse().unwrap()..end.parse::<u64>().unwrap() + 1);
        }
    }
    let index = {
        let mut log = log.lock().unwrap();
        log.push((path.clone(), range.clone()));
        log.len() - 1
    };
    let Reply(bytes) = handler(&Request { path, range, index });
    stream.write_all(&bytes)
}

pub(crate) fn config() -> FetchConfig {
    FetchConfig {
        allow_loopback_http: true,
        max_attempts: 3,
        backoff_base: Duration::from_millis(1),
        ..FetchConfig::default()
    }
}

fn fetcher() -> HttpFetcher {
    HttpFetcher::new(config())
}

pub(crate) fn sample(len: usize) -> (Vec<u8>, Outboard) {
    let mut data = vec![0; len];
    blake3::Hasher::new().finalize_xof().fill(&mut data);
    let outboard = Outboard::create(&data).unwrap();
    (data, outboard)
}

fn store() -> (TempDir, LocalStore) {
    let dir = tempfile::tempdir().unwrap();
    let store = LocalStore::open(dir.path().join("cas"), 1 << 30).unwrap();
    (dir, store)
}

pub(crate) fn pack_server(fixture: &Fixture) -> (Server, PackRef) {
    let (lcas, toc) = (fixture.pack.lcas.clone(), fixture.signed_toc());
    let obao = fixture.pack.outboard.encode();
    let dictionary = fixture.dictionary.bytes().to_vec();
    let mut forged = toc.clone();
    *forged.last_mut().unwrap() ^= 1;
    let manifest_size = toc.len() as u32;
    let server = Server::start(move |request| match request.path.as_str() {
        "/p.lcas" => serve(&lcas, request),
        "/p.ltoc" => sized(200, &toc),
        "/forged.ltoc" => sized(200, &forged),
        "/p.obao" => sized(200, &obao),
        "/bad.obao" => sized(200, &vec![0; obao.len()]),
        "/dict" => sized(200, &dictionary),
        _ => sized(404, b""),
    });
    let pack = PackRef {
        pack_id: fixture.pack.manifest.pack_id.clone(),
        bao_root: fixture.pack.manifest.lcas_root.to_hex().to_string(),
        size: fixture.pack.manifest.lcas_len,
        r2_url: server.url("/p.lcas"),
        manifest_url: server.url("/p.ltoc"),
        manifest_size,
        outboard_url: server.url("/p.obao"),
        dictionary_url: Some(server.url("/dict")),
        p2p_peers: Vec::new(),
    };
    (server, pack)
}

fn grouped_fixture() -> Fixture {
    structured_fixture(crate::packfile::PackCompression::OleanzS4, 2400)
}
fn structured_fixture(compression: crate::packfile::PackCompression, n: usize) -> Fixture {
    use crate::packfile::{
        build_pack_with_compression, FileInput, FileKind, ModuleInput, PackSpec, BASE_WINDOW,
    };
    let mut fixture = Fixture::new();
    let mut module = fixture.modules.remove(0);
    module.files = FileKind::ALL
        .into_iter()
        .enumerate()
        .map(|(i, kind)| {
            let base = BASE_WINDOW.start + ((i as u64) << 20);
            (
                kind,
                crate::packfile::testing::valid_olean_region(base, n, None),
            )
        })
        .collect();
    fixture.pack = build_pack_with_compression(
        &PackSpec {
            pack_id: "grouped",
            toolchain: "leanprover/lean4:v4.36.0",
            epoch: 3,
            zstd_level: 3,
        },
        &[ModuleInput {
            name: &module.name,
            layout: module.layout,
            files: module
                .files
                .iter()
                .map(|(kind, data)| FileInput { kind: *kind, data })
                .collect(),
        }],
        Some(&fixture.dictionary),
        compression,
    )
    .unwrap();
    fixture.modules = vec![module];
    assert_eq!(fixture.pack.manifest.modules[0].storage_groups().len(), 2);
    fixture
}

// 保留原有 tests:: 测试路径，便于按完整名称筛选和对比测试清单。
include!("http.rs");
include!("delta.rs");
include!("cache.rs");
include!("writers.rs");
include!("sources.rs");
include!("rotation.rs");
