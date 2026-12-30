use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use ed25519_dalek::SigningKey;
use pmev_cas::packfile::{
    build_pack, sign_manifest, ExpectedPack, FileInput, FileKind, ModuleInput, ModuleLayout,
    PackSpec, TrustRoot, TrustRootSpec, TrustStore, VerifiedManifest, BASE_ALIGN, BASE_NAMESPACES,
    BASE_WINDOW,
};
use pmev_cas::r2_fetcher::{FetchConfig, HttpFetcher};
use pmev_contract::cache_digest::custody_digest;
use pmev_contract::edge_v2::*;
use pmev_server::scheduling::Scheduler;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::net::TcpListener;

pub const TOOLCHAIN: &str = "leanprover/lean4:v4.36.0";

/// Two modules, signed, and served over HTTP with byte ranges.
pub struct Pack {
    /// As configured. Its URLs lead nowhere.
    pub public: PackRef,
    /// The same pack on the local server.
    local: PackRef,
    pub trust: TrustStore,
    manifest: VerifiedManifest,
    /// Contents by BLAKE3.
    files: HashMap<String, Vec<u8>>,
}

type Objects = Arc<HashMap<String, Vec<u8>>>;

async fn object(State(objects): State<Objects>, uri: Uri, headers: HeaderMap) -> Response {
    let Some(bytes) = objects.get(uri.path()) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let range = headers.get("range").map(|value| {
        let value = value.to_str().unwrap().strip_prefix("bytes=").unwrap();
        let (from, to) = value.split_once('-').unwrap();
        (from.parse::<usize>().unwrap(), to.parse::<usize>().unwrap())
    });
    match range {
        Some((from, to)) => (
            StatusCode::PARTIAL_CONTENT,
            [(
                "content-range",
                format!("bytes {from}-{to}/{}", bytes.len()),
            )],
            bytes[from..=to].to_vec(),
        )
            .into_response(),
        None => bytes.clone().into_response(),
    }
}

pub async fn pack() -> Pack {
    let mut base = BASE_WINDOW.start;
    let mut contents = Vec::new();
    for seed in 0..2u32 {
        let mut data = b"olean\x02\x01".to_vec();
        data.resize(80, 0);
        data.extend_from_slice(&base.to_le_bytes());
        for n in 0u32.. {
            if data.len() >= 60_000 {
                break;
            }
            data.extend_from_slice(&Sha256::digest((seed, n).0.to_le_bytes())[..8]);
            data.extend_from_slice(format!("Lean.Expr.app {n} ").as_bytes());
        }
        base += (data.len() as u64).next_multiple_of(BASE_ALIGN);
        contents.push((format!("Mathlib.Algebra.M{seed}"), data));
    }
    let modules: Vec<ModuleInput<'_>> = contents
        .iter()
        .map(|(name, data)| ModuleInput {
            name,
            layout: ModuleLayout::Plain,
            files: vec![FileInput {
                kind: FileKind::Olean,
                data,
            }],
        })
        .collect();
    let spec = PackSpec {
        pack_id: "mathlib-base",
        toolchain: TOOLCHAIN,
        epoch: 1,
        zstd_level: 3,
    };
    let built = build_pack(&spec, &modules, None).unwrap();
    let key = SigningKey::from_bytes(&[7; 32]);
    let root = TrustRoot::new(TrustRootSpec {
        version: 1,
        base_keys: vec![key.verifying_key().to_bytes()],
        base_threshold: 1,
        extension_keys: Vec::new(),
        extension_threshold: 1,
        reserved_namespaces: BASE_NAMESPACES.map(str::to_owned).to_vec(),
    })
    .unwrap();
    let trust = TrustStore::new(root);
    let signed = sign_manifest(&built.manifest, &[key]).unwrap();
    let expected = ExpectedPack {
        pack_id: "mathlib-base",
        bao_root: built.manifest.lcas_root,
        lcas_len: built.manifest.lcas_len,
        toolchain: TOOLCHAIN,
        modules: &[],
    };
    let manifest = trust.verify_manifest(&signed, &expected).unwrap();
    let public = PackRef {
        pack_id: "mathlib-base".into(),
        bao_root: manifest.lcas_root.to_hex().to_string(),
        size: manifest.lcas_len,
        r2_url: "https://127.0.0.1:9/base.pack".into(),
        manifest_url: "https://127.0.0.1:9/base.json".into(),
        manifest_size: signed.len() as u32,
        outboard_url: "https://127.0.0.1:9/base.obao".into(),
        dictionary_url: None,
        p2p_peers: vec![],
    };
    let objects: Objects = Arc::new(HashMap::from([
        ("/base.pack".to_owned(), built.lcas),
        ("/base.obao".to_owned(), built.outboard.encode()),
    ]));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let app = axum::Router::new().fallback(object).with_state(objects);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let local = PackRef {
        r2_url: format!("{origin}/base.pack"),
        outboard_url: format!("{origin}/base.obao"),
        ..public.clone()
    };
    let files = contents
        .into_iter()
        .map(|(_, data)| (blake3::hash(&data).to_hex().to_string(), data))
        .collect();
    Pack {
        public,
        local,
        trust,
        manifest,
        files,
    }
}

impl Pack {
    pub fn key(&self) -> u64 {
        module_key64(&self.public.bao_root).unwrap()
    }

    /// Give the scheduler something to ask about.
    pub async fn load_into(self: &Arc<Self>, scheduler: &Arc<Scheduler>) {
        let (pack, scheduler) = (self.clone(), scheduler.clone());
        let load = move || {
            let fetcher = HttpFetcher::new(FetchConfig {
                allow_loopback_http: true,
                ..FetchConfig::default()
            });
            for _ in 0..2 {
                scheduler
                    .load_reference(&fetcher, &pack.local, &pack.manifest)
                    .unwrap();
            }
        };
        tokio::task::spawn_blocking(load).await.unwrap();
    }

    /// What a node that has the file answers.
    pub fn answer(&self, challenge: &CustodyChallenge) -> CustodyResponse {
        let from = challenge.byte_offset as usize;
        let slice = &self.files[&challenge.file_blake3][from..];
        let slice = &slice[..slice.len().min(CUSTODY_SLICE_BYTES as usize)];
        let mut nonce = [0; 32];
        hex::decode_to_slice(&challenge.nonce, &mut nonce).unwrap();
        CustodyResponse {
            nonce: challenge.nonce.clone(),
            digest: Some(custody_digest(&nonce, slice).to_hex().to_string()),
        }
    }
}
