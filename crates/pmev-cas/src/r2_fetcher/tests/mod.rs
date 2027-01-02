#[path = "../../../tests/support/loopback.rs"]
mod loopback;
use loopback::{reply, serve_cut, sized};
pub(crate) use loopback::{serve, Server};

mod presigned;

use super::admission::{SlotBudget, MAX_SLOTS, MIN_PARALLEL_FILES, SMALL_FILE_BYTES};
use super::install::write_batches;
use super::*;
use crate::bao_verify::GROUP_LEN;
use crate::packfile::testing::{key, Fixture, MANIFEST_CHECKS};
use crate::packfile::TrustRootLedger;
use pmev_contract::edge_v2::PackRef;
use std::sync::mpsc;
use tempfile::TempDir;

const G: u64 = GROUP_LEN as u64;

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
