use super::*;
use crate::edge_api::assign::{assemble_with_dependencies, Refusal};
use crate::scheduling::Scheduler;
use ed25519_dalek::SigningKey;
use pmev_cas::packfile::{
    build_pack, sign_manifest, BuiltPack, FileInput, FileKind, ModuleInput, ModuleLayout, PackSpec,
    TrustRoot, TrustRootSpec, TrustStore, BASE_NAMESPACES, BASE_WINDOW,
};
use pmev_cas::r2_fetcher::{FetchConfig, HttpFetcher};
use pmev_contract::cache_digest::BaselineFilter;
use pmev_contract::edge_v2::{
    BaselineDigest, CacheReport, ClaimAssignment, EdgeMessage, HeartbeatRequest, NatType,
    NodeProfile, P2pStatus, EDGE_PROTOCOL_VERSION,
};
use pmev_contract::pm_v1::{LeanPayload, Request, SCHEMA_VERSION};
use pmev_contract::tier::MemoryTier;
use pmev_store::{ClaimFilter, JobSchedule, NewJob, StoreOptions, WorkerProfile};
use sha2::{Digest, Sha256};
use std::io::Write as _;
use std::net::TcpListener;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;

const TOOLCHAIN: &str = "leanprover/lean4:v4.36.0";
const ENV_ID: &str = "lean436-community";
const WORKER_ID: &str = "draft-0123456789ab";

fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn fake_olean(base_offset: u64, raw_len: usize, seed: u8) -> Vec<u8> {
    let mut data = b"olean\x02\x01".to_vec();
    data.resize(80, seed);
    let addr = BASE_WINDOW.start + base_offset;
    data.extend_from_slice(&addr.to_le_bytes());
    // Mix deterministic non-repeating pattern so zstd compressed stored_len stays substantial
    // (and strictly < raw_len) for ArtifactFetchPolicy threshold testing.
    let mut state = u64::from(seed).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ base_offset;
    while data.len() < raw_len {
        // Compressible runs interspersed with pseudo-random bytes -> ~50% compression ratio.
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let bytes = state.to_le_bytes();
        let remain = raw_len - data.len();
        let take = remain.min(bytes.len());
        data.extend_from_slice(&bytes[..take]);
        let zeros = (raw_len - data.len()).min(8);
        data.resize(data.len() + zeros, seed);
    }
    data
}

fn serve_bytes(document: Vec<u8>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/pack.ltoc", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut stream = stream;
            let mut req_buf = Vec::new();
            let mut chunk = [0u8; 1024];
            while !req_buf.ends_with(b"\r\n\r\n") {
                match stream.read(&mut chunk) {
                    Ok(n @ 1..) => req_buf.extend_from_slice(&chunk[..n]),
                    _ => break,
                }
            }
            let head = format!(
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                document.len()
            );
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(&document);
        }
    });
    url
}

fn pack_ref(pack: &BuiltPack, manifest_url: String, manifest_size: u32) -> PackRef {
    PackRef {
        pack_id: pack.manifest.pack_id.clone(),
        bao_root: pack.manifest.lcas_root.to_hex().to_string(),
        size: pack.manifest.lcas_len,
        r2_url: format!("https://packs.example.org/{}.lcas", pack.manifest.pack_id),
        manifest_url,
        manifest_size,
        outboard_url: format!("https://packs.example.org/{}.obao", pack.manifest.pack_id),
        dictionary_url: None,
        p2p_peers: Vec::new(),
    }
}

fn trust_store(base: &SigningKey, ext: &SigningKey) -> TrustStore {
    let root = TrustRoot::new(TrustRootSpec {
        version: 1,
        base_keys: vec![base.verifying_key().to_bytes()],
        base_threshold: 1,
        extension_keys: vec![ext.verifying_key().to_bytes()],
        extension_threshold: 1,
        reserved_namespaces: BASE_NAMESPACES.map(str::to_owned).to_vec(),
    })
    .unwrap();
    TrustStore::new(root)
}

fn make_pack_index(trust: TrustStore) -> PackIndex {
    let cfg = FetchConfig {
        allow_loopback_http: true,
        max_attempts: 1,
        backoff_base: Duration::from_millis(1),
        ..FetchConfig::default()
    };
    PackIndex::new(trust, HttpFetcher::new(cfg))
}

fn make_index_doc(
    pack: &BuiltPack,
    env_id: &str,
    profiles: &BTreeMap<&str, (u64, u32)>,
    sources: &BTreeMap<&str, (&str, Vec<&str>)>,
) -> StrategyBIndexDoc {
    let bao_root = pack.manifest.lcas_root.to_hex().to_string();
    let mut modules = Vec::new();
    for m in &pack.manifest.modules {
        let olean = m.files.iter().find(|f| f.kind == FileKind::Olean).unwrap();
        let digests: BTreeMap<String, String> = m
            .files
            .iter()
            .map(|f| (f.kind.extension().to_owned(), f.hash.to_hex().to_string()))
            .collect();
        let (compile_ms, peak_rss_mb) = profiles.get(m.name.as_str()).copied().unwrap_or((0, 0));
        let (source_text, source_sha256, source_bytes, depends_on) =
            match sources.get(m.name.as_str()) {
                Some((src, deps)) => (
                    Some((*src).to_owned()),
                    Some(hex::encode(Sha256::digest(src.as_bytes()))),
                    src.len() as u64,
                    deps.iter().map(|d| (*d).to_owned()).collect(),
                ),
                None => (None, None, 0, Vec::new()),
            };
        let key_input = format!("{env_id}:{}:{}:{}", pack.manifest.pack_id, m.name, bao_root);
        modules.push(IndexedModuleDoc {
            module_key: hex::encode(Sha256::digest(key_input.as_bytes())),
            module_name: m.name.clone(),
            layout: match m.layout {
                ModuleLayout::Plain => IndexedModuleLayout::Plain,
                ModuleLayout::WithSidecars => IndexedModuleLayout::WithSidecars,
            },
            packfile_offset: olean.offset,
            public_olean_bytes: olean.raw_len,
            source_bytes,
            median_compile_ms: compile_ms,
            median_peak_rss_mb: peak_rss_mb,
            expected_file_digests: digests,
            depends_on,
            source_sha256,
            source_text,
        });
    }
    StrategyBIndexDoc {
        schema: STRATEGY_B_INDEX_SCHEMA.to_owned(),
        environment_id: env_id.to_owned(),
        pack_id: pack.manifest.pack_id.clone(),
        toolchain: pack.manifest.toolchain.clone(),
        epoch: pack.manifest.epoch,
        bao_root_hash: bao_root,
        lcas_len: pack.manifest.lcas_len,
        r2_object_url: Some(format!(
            "https://packs.example.org/{}.lcas",
            pack.manifest.pack_id
        )),
        modules,
    }
}

fn sample_payload(
    required_modules: BTreeSet<String>,
    allowed_imports: BTreeSet<String>,
) -> LeanPayload {
    let mut imports = String::new();
    for m in &required_modules {
        imports.push_str(&format!("import {m}\n"));
    }
    let source = format!("{imports}theorem goal : True := trivial\n");
    let content_sha256 = hex::encode(Sha256::digest(source.as_bytes()));
    LeanPayload {
        request: Request {
            schema_version: SCHEMA_VERSION,
            request_id: "req-strategy-b-01".into(),
            project_id: "goldbach".into(),
            bench_id: "lean4".into(),
            manifest_version: "0.1.0".into(),
            work_id: "node-1".into(),
            work_version: 1,
            delivery_id: "del-1".into(),
            capability: "lean4:l1".into(),
            environment_id: ENV_ID.into(),
            content_sha256,
        },
        source,
        signatures: vec!["theorem goal : True".into()],
        allowed_imports: Some(allowed_imports),
        required_modules,
        target_module: None,
        allow_sorry: false,
        submitter_member_id: Some("submitter-a".into()),
    }
}

fn worker_profile() -> WorkerProfile {
    WorkerProfile {
        worker_id: WORKER_ID.into(),
        member_id: "worker-member-b".into(),
        display_name: Some("home-node".into()),
        memory_tier: MemoryTier::T2_32G,
        total_ram_mb: 32_768,
        sandbox_cap_ram_mb: 16_384,
        zram_cap_mb: 8_192,
        cpu_logical_cores: 8,
        nat_type: NatType::Cone,
        uplink_kbps: 30_000,
        isp_region_tag: "CN-East".into(),
        iroh_node_id: None,
    }
}

// Keep the existing strategy_b::tests::<name> paths for test filters and CI.
include!("assignment.rs");
include!("dependencies.rs");
include!("manifests.rs");
