use super::*;
use crate::config::PackTrustRoot;
use crate::host::SandboxRunner;
use crate::lean_engine::{trust_root, EngineConfig, LeanEngine, Toolchain};
use crate::loop_runner::tests::{drive, quick, Center, FakeHost, TOOLCHAIN};
use ed25519_dalek::SigningKey;
use pmev_cas::packfile::{TrustRoot, TrustRootLedger};
use pmev_cas::r2_fetcher::{FetchConfig, HttpFetcher};
use pmev_contract::edge_v2::P2pPeer;
use pmev_sandbox::limits::{ExecSpec, Limits, GIB};
use pmev_sandbox::outcome::{ExecReport, SandboxError};
use std::collections::BTreeMap;
use std::fs;
use std::sync::atomic::AtomicBool;

fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn make_trust_root(version: u64, base_seed: u8) -> TrustRoot {
    let key = |seed| hex::encode(signing_key(seed).verifying_key().to_bytes());
    trust_root(&PackTrustRoot {
        version,
        base_keys: vec![key(base_seed)],
        base_threshold: 1,
        extension_keys: vec![key(99)],
        extension_threshold: 1,
        reserved_namespaces: Vec::new(),
    })
    .unwrap()
}

fn sample_pack_ref(peers: Vec<P2pPeer>) -> PackRef {
    PackRef {
        pack_id: "base-test".into(),
        bao_root: "aa".repeat(32),
        size: 1024,
        r2_url: "https://cdn.example.org/p.lcas".into(),
        manifest_url: "https://cdn.example.org/p.ltoc".into(),
        manifest_size: 256,
        outboard_url: "https://cdn.example.org/p.obao".into(),
        dictionary_url: None,
        p2p_peers: peers,
    }
}

struct UnusedSandbox;

impl SandboxRunner for UnusedSandbox {
    fn run(&self, _: &ExecSpec, _: &Limits, _: &AtomicBool) -> Result<ExecReport, SandboxError> {
        unreachable!("sandbox should not run during prepare/heartbeat tests")
    }
}

struct MiniEnv {
    dir: tempfile::TempDir,
    store: LocalStore,
}

impl MiniEnv {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("toolchain/bin");
        fs::create_dir_all(&bin).unwrap();
        fs::write(
            bin.join(if cfg!(windows) { "lean.exe" } else { "lean" }),
            "",
        )
        .unwrap();
        let store = LocalStore::open(dir.path().join("cas"), GIB).unwrap();
        Self { dir, store }
    }

    fn engine(&self, trust: Option<TrustRoot>, keep_packs: bool, p2p: WorkerP2p) -> LeanEngine {
        self.engine_with_trust_url(trust, None, keep_packs, p2p)
    }

    fn engine_with_trust_url(
        &self,
        trust: Option<TrustRoot>,
        trust_root_base_url: Option<String>,
        keep_packs: bool,
        p2p: WorkerP2p,
    ) -> LeanEngine {
        let toolchain = Toolchain::locate(TOOLCHAIN, &self.dir.path().join("toolchain")).unwrap();
        let ledger = trust.map(|root| {
            TrustRootLedger::open(root, self.dir.path().join("state/trust-roots")).unwrap()
        });
        let mut engine = LeanEngine::new(
            EngineConfig {
                toolchains: BTreeMap::from([(TOOLCHAIN.to_owned(), toolchain)]),
                store: self.store.clone(),
                jobs_root: self.dir.path().join("jobs"),
                fetcher: HttpFetcher::new(FetchConfig {
                    allow_loopback_http: true,
                    keep_packs,
                    ..FetchConfig::default()
                }),
                trust: ledger,
                trust_root_base_url,
                threads: 1,
                home: None,
            },
            Box::new(UnusedSandbox),
        )
        .unwrap();
        engine.enable_p2p(p2p);
        engine
    }
}

#[test]
fn disabled_config_never_starts_p2p() {
    let dir = tempfile::tempdir().unwrap();
    let store = LocalStore::open(dir.path().join("cas"), GIB).unwrap();
    let p2p = WorkerP2p::start(&P2pConfig::default(), store).unwrap();
    assert!(!p2p.is_enabled());
    assert!(!p2p.keep_packs());
    assert_eq!(p2p.status(), disabled_p2p_status());
    let pack = sample_pack_ref(vec![P2pPeer {
        node_id: "11".repeat(32),
        addrs: vec!["93.184.216.34:41234".into()],
    }]);
    assert!(p2p.source_for(&pack).is_none());
    p2p.refresh_shared(TrustStore::new(make_trust_root(1, 1)));
    p2p.shutdown();
    let dbg = format!("{p2p:?}");
    assert!(dbg.contains("enabled: false"), "{dbg}");
}

#[cfg(not(feature = "p2p"))]
#[test]
fn enabled_config_without_p2p_feature_stays_disabled() {
    let dir = tempfile::tempdir().unwrap();
    let store = LocalStore::open(dir.path().join("cas"), GIB).unwrap();
    let cfg = P2pConfig {
        enabled: true,
        bind: Some("0.0.0.0:41234".into()),
        nat_type: Some(NatType::PublicV4),
        uplink_kbps: 100_000,
        max_upload_bytes_per_sec: Some(1_000_000),
    };
    let p2p = WorkerP2p::start(&cfg, store).unwrap();
    assert!(!p2p.is_enabled());
    assert!(!p2p.keep_packs());
    assert_eq!(p2p.status(), disabled_p2p_status());
    let pack = sample_pack_ref(vec![P2pPeer {
        node_id: "11".repeat(32),
        addrs: vec!["93.184.216.34:41234".into()],
    }]);
    assert!(p2p.source_for(&pack).is_none());
}

#[test]
fn runner_heartbeat_reports_engine_p2p_status() {
    let env = MiniEnv::new();
    let engine = env.engine(None, false, WorkerP2p::disabled());
    let center = Center::new();
    let host = FakeHost::default();
    drive(&center, &engine, &host, quick(), |_| {
        center.wait("heartbeat", |s| !s.heartbeats.is_empty());
    });
    let reported = center.with(|s| s.heartbeats[0].p2p.clone());
    assert_eq!(reported, disabled_p2p_status());
}

#[cfg(feature = "p2p")]
mod p2p_live_tests;
