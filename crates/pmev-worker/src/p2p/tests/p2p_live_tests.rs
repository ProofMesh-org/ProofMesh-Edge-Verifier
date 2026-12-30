use super::*;
use crate::loop_runner::tests::job;
use crate::loop_runner::{JobControl, JobEngine};
use base64::Engine as _;
use pmev_cas::packfile::{
    build_pack, sign_manifest, sign_trust_root, FileInput, ModuleInput, ModuleLayout, PackSpec,
};
use pmev_contract::edge_v2::{CacheReport, EdgeMessage, HeartbeatRequest, EDGE_PROTOCOL_VERSION};
use std::time::{Duration, Instant};

mod counting_server;
use counting_server::CountingServer;

fn loopback_cfg(upload: bool) -> P2pConfig {
    if upload {
        P2pConfig {
            enabled: true,
            bind: Some("127.0.0.1:0".into()),
            nat_type: Some(NatType::PublicV4),
            uplink_kbps: 100_000,
            max_upload_bytes_per_sec: Some(2_000_000),
        }
    } else {
        P2pConfig {
            enabled: true,
            bind: Some("127.0.0.1:0".into()),
            nat_type: Some(NatType::Symmetric),
            uplink_kbps: 0,
            max_upload_bytes_per_sec: Some(0),
        }
    }
}

fn make_olean(seed: u8, payload_len: usize) -> Vec<u8> {
    let mut data = vec![0u8; payload_len.max(200)];
    data[..5].copy_from_slice(b"olean");
    let base = pmev_cas::packfile::BASE_WINDOW.start + u64::from(seed) * (1 << 24);
    data[80..88].copy_from_slice(&base.to_le_bytes());
    // Fill with pseudo-random incompressible bytes so the .lcas spans multiple bao groups.
    let mut state = u64::from(seed).wrapping_add(0x9e37_79b9_7f4a_7c15);
    for byte in &mut data[88..] {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        *byte = (state >> 56) as u8;
    }
    data
}

struct BuiltTestPack {
    reference: PackRef,
    lcas: Vec<u8>,
    manifest: Vec<u8>,
    outboard: Vec<u8>,
    root: pmev_cas::Hash,
}

fn build_signed_pack(modules: &[(&str, &[u8])], signer: u8) -> BuiltTestPack {
    let inputs: Vec<ModuleInput<'_>> = modules
        .iter()
        .map(|(name, data)| ModuleInput {
            name,
            layout: ModuleLayout::Plain,
            files: vec![FileInput {
                kind: pmev_cas::packfile::FileKind::Olean,
                data,
            }],
        })
        .collect();
    let spec = PackSpec {
        pack_id: "p2p-test-pack",
        toolchain: TOOLCHAIN,
        epoch: 1,
        zstd_level: 3,
    };
    let built = build_pack(&spec, &inputs, None).unwrap();
    let manifest = sign_manifest(&built.manifest, &[signing_key(signer)]).unwrap();
    let reference = PackRef {
        pack_id: built.manifest.pack_id.clone(),
        bao_root: built.manifest.lcas_root.to_hex().to_string(),
        size: built.manifest.lcas_len,
        r2_url: String::new(),
        manifest_url: String::new(),
        manifest_size: manifest.len() as u32,
        outboard_url: String::new(),
        dictionary_url: None,
        p2p_peers: Vec::new(),
    };
    BuiltTestPack {
        reference,
        lcas: built.lcas,
        manifest,
        outboard: built.outboard.encode(),
        root: built.manifest.lcas_root,
    }
}

fn draft_with_pack(pack: PackRef) -> pmev_contract::edge_v2::ClaimAssignment {
    let mut assignment = job(1);
    let compressed = zstd::bulk::compress(b"theorem t : True := trivial", 3).unwrap();
    assignment.target_payload.assembled_lean_source_zst_b64 =
        base64::engine::general_purpose::STANDARD.encode(compressed);
    assignment.dependency_plan.base_packs = vec![pack];
    assignment
}

fn peer_of(p2p: &WorkerP2p) -> P2pPeer {
    let status = p2p.status();
    let node_id = status.iroh_node_id.expect("peer node_id");
    let addrs = p2p
        .local_addrs()
        .into_iter()
        .map(|a| a.to_string())
        .collect();
    P2pPeer { node_id, addrs }
}

#[test]
fn download_only_and_uploader_statuses_match_d37() {
    let env1 = MiniEnv::new();
    let dl = WorkerP2p::start_for_test(&loopback_cfg(false), env1.store.clone(), true).unwrap();
    assert!(dl.is_enabled());
    assert!(!dl.keep_packs());
    let dl_status = dl.status();
    assert!(dl_status.iroh_node_id.is_some());
    assert!(dl_status.listen_port.is_none());
    assert_eq!(dl_status.upload_limit_kbps, 0);

    // Verify HeartbeatRequest validates & round-trips cleanly.
    let hb = HeartbeatRequest {
        protocol_version: EDGE_PROTOCOL_VERSION,
        worker_id: "draft-000000000001".into(),
        free_ram_mb: 4096,
        sandbox_slots_free: 1,
        p2p: dl_status,
        cache: CacheReport::default(),
        profile: None,
        custody_response: None,
        trust_root_version: None,
    };
    assert!(hb.encode().is_ok());

    let env2 = MiniEnv::new();
    let up = WorkerP2p::start_for_test(&loopback_cfg(true), env2.store.clone(), true).unwrap();
    let up_status = up.status();
    assert!(up_status.iroh_node_id.is_some());
    assert!(up_status.listen_port.is_some_and(|p| p != 0));
    assert_eq!(up_status.upload_limit_kbps, 16_000);
    let dbg = format!("{up:?}");
    assert!(!dbg.contains("127.0.0.1"), "{dbg}");

    let hb_up = HeartbeatRequest {
        p2p: up_status,
        ..hb
    };
    assert!(hb_up.encode().is_ok());

    // Verify Runner reports the active P2pStatus on heartbeat.
    let engine = env2.engine(None, up.keep_packs(), up);
    let expected = engine.p2p_status();
    let center = Center::new();
    let host = FakeHost::default();
    drive(&center, &engine, &host, quick(), |_| {
        center.wait("heartbeat", |s| !s.heartbeats.is_empty());
    });
    assert_eq!(center.with(|s| s.heartbeats[0].p2p.clone()), expected);

    // Shutdown disables status immediately.
    engine.shutdown_p2p();
    assert_eq!(engine.p2p_status(), disabled_p2p_status());
}

#[test]
fn coalesced_refresh_shared_handles_concurrent_calls_cleanly() {
    let env = MiniEnv::new();
    let p2p = WorkerP2p::start_for_test(&loopback_cfg(true), env.store.clone(), true).unwrap();
    let trust = TrustStore::new(make_trust_root(1, 1));
    for _ in 0..20 {
        p2p.refresh_shared(trust.clone());
    }
    p2p.wait_refresh_idle();
    let passes = p2p.refresh_passes();
    assert!((1..=20).contains(&passes), "passes={passes}");
    p2p.shutdown();
    assert!(!p2p.is_enabled());
}

#[test]
fn a_private_manifest_disables_peer_fetch_and_seeding_for_the_whole_pack() {
    // One uncompressed file can itself be the whole .lcas object. Use two
    // so a seed copy is distinguishable from the verified module files.
    let first = make_olean(7, 64 * 1024);
    let second = make_olean(8, 32 * 1024);
    let built = build_signed_pack(
        &[("Mathlib.PrivateA", &first), ("Mathlib.PrivateB", &second)],
        1,
    );
    let server = CountingServer::start(BTreeMap::from([
        ("/p.lcas".into(), built.lcas),
        ("/p.ltoc?X-Amz-Signature=grant".into(), built.manifest),
        ("/p.obao".into(), built.outboard),
    ]));
    let peer_env = MiniEnv::new();
    let peer =
        WorkerP2p::start_for_test(&loopback_cfg(true), peer_env.store.clone(), true).unwrap();
    let env = MiniEnv::new();
    let local = WorkerP2p::start_for_test(&loopback_cfg(true), env.store.clone(), true).unwrap();
    let mut pack = PackRef {
        r2_url: format!("{}/p.lcas", server.base_url),
        manifest_url: format!("{}/p.ltoc", server.base_url),
        outboard_url: format!("{}/p.obao", server.base_url),
        p2p_peers: vec![peer_of(&peer)],
        ..built.reference
    };
    assert!(local.source_for(&pack).is_some());
    pack.manifest_url.push_str("?X-Amz-Signature=grant");
    assert!(local.source_for(&pack).is_none());
    assert!(local.keep_packs());
    let engine = env.engine(Some(make_trust_root(1, 1)), true, local);
    let control = JobControl::new(Instant::now() + Duration::from_secs(60));
    let prepared = engine.prepare(&draft_with_pack(pack), &control).unwrap();
    drop(prepared);
    engine.wait_p2p_refresh_idle();
    assert!(server.lcas_hits() > 0);
    assert!(env.store.contains(&blake3::hash(&first)));
    assert!(env.store.contains(&blake3::hash(&second)));
    assert!(env.store.get(&built.root).is_none());
    engine.shutdown_p2p();
    peer.shutdown();
}

#[test]
fn lean_engine_fetches_pack_over_loopback_p2p_and_seeds_to_third_node() {
    let olean_bytes = make_olean(7, 96 * 1024);
    let built = build_signed_pack(&[("Mathlib.P2pTest", &olean_bytes)], 1);
    let server = CountingServer::start(BTreeMap::from([
        ("/p.lcas".into(), built.lcas.clone()),
        ("/p.ltoc".into(), built.manifest.clone()),
        ("/p.obao".into(), built.outboard.clone()),
    ]));
    let base_pack_ref = |peers: Vec<P2pPeer>| PackRef {
        r2_url: format!("{}/p.lcas", server.base_url),
        manifest_url: format!("{}/p.ltoc", server.base_url),
        outboard_url: format!("{}/p.obao", server.base_url),
        p2p_peers: peers,
        ..built.reference.clone()
    };

    let trust = make_trust_root(1, 1);

    // Node 1 (seeder): holds full verified pack and shares it.
    let seed_env = MiniEnv::new();
    seed_env.store.put_bytes(built.root, &built.lcas).unwrap();
    seed_env
        .store
        .cache_manifest(&built.root, &built.manifest)
        .unwrap();
    let seed_p2p =
        WorkerP2p::start_for_test(&loopback_cfg(true), seed_env.store.clone(), true).unwrap();
    seed_p2p.refresh_shared(TrustStore::new(trust.clone()));
    seed_p2p.wait_refresh_idle();
    let seed_peer = peer_of(&seed_p2p);

    // Node 2 (uploader): fetches pack via LeanEngine::prepare from Node 1 with 0 HTTP lcas hits.
    let node2_env = MiniEnv::new();
    let node2_p2p =
        WorkerP2p::start_for_test(&loopback_cfg(true), node2_env.store.clone(), true).unwrap();
    let node2_peer = peer_of(&node2_p2p);
    let node2_engine = node2_env.engine(Some(trust.clone()), true, node2_p2p);

    let control = JobControl::new(Instant::now() + Duration::from_secs(60));
    let prepared2 = node2_engine
        .prepare(&draft_with_pack(base_pack_ref(vec![seed_peer])), &control)
        .unwrap();
    drop(prepared2);

    assert_eq!(server.lcas_hits(), 0, "expected 0 HTTP hits for .lcas");
    assert_eq!(
        seed_p2p.stats().unwrap().uploaded_bytes,
        built.lcas.len() as u64
    );

    // Drop Node 1; wait for Node 2's post-install background refresh_shared.
    seed_p2p.shutdown();
    drop(seed_p2p);
    node2_engine.wait_p2p_refresh_idle();

    // Node 3 (download-only opted-in): fetches entire pack from Node 2 with 0 HTTP lcas hits!
    let node3_env = MiniEnv::new();
    let node3_p2p =
        WorkerP2p::start_for_test(&loopback_cfg(false), node3_env.store.clone(), true).unwrap();
    let node3_engine = node3_env.engine(Some(trust), true, node3_p2p);

    let prepared3 = node3_engine
        .prepare(&draft_with_pack(base_pack_ref(vec![node2_peer])), &control)
        .unwrap();
    drop(prepared3);

    assert_eq!(
        server.lcas_hits(),
        0,
        "Node 3 should fetch entire pack from Node 2 without hitting HTTP origin"
    );
    node2_engine.shutdown_p2p();
    node3_engine.shutdown_p2p();
}

#[test]
fn lean_engine_falls_back_to_https_when_p2p_peer_fails() {
    let olean_bytes = make_olean(8, 48 * 1024);
    let built = build_signed_pack(&[("Mathlib.Fallback", &olean_bytes)], 1);
    let server = CountingServer::start(BTreeMap::from([
        ("/p.lcas".into(), built.lcas.clone()),
        ("/p.ltoc".into(), built.manifest.clone()),
        ("/p.obao".into(), built.outboard.clone()),
    ]));

    // Create a peer, capture its valid node_id + loopback addr, then shut it down so dialing fails.
    let dead_env = MiniEnv::new();
    let dead_p2p =
        WorkerP2p::start_for_test(&loopback_cfg(true), dead_env.store.clone(), true).unwrap();
    let dead_peer = peer_of(&dead_p2p);
    dead_p2p.shutdown();
    drop(dead_p2p);

    let pack = PackRef {
        r2_url: format!("{}/p.lcas", server.base_url),
        manifest_url: format!("{}/p.ltoc", server.base_url),
        outboard_url: format!("{}/p.obao", server.base_url),
        p2p_peers: vec![dead_peer],
        ..built.reference.clone()
    };

    let worker_env = MiniEnv::new();
    let worker_p2p =
        WorkerP2p::start_for_test(&loopback_cfg(false), worker_env.store.clone(), true).unwrap();
    let engine = worker_env.engine(Some(make_trust_root(1, 1)), true, worker_p2p);
    let control = JobControl::new(Instant::now() + Duration::from_secs(60));
    let prepared = engine.prepare(&draft_with_pack(pack), &control).unwrap();
    drop(prepared);

    assert!(
        server.lcas_hits() >= 1,
        "expected fallback to HTTP origin when peer is unreachable"
    );
    engine.shutdown_p2p();
}

#[test]
fn trust_root_rotation_revokes_seeding_of_packs_signed_by_old_key() {
    let olean_bytes = make_olean(9, 48 * 1024);
    let built = build_signed_pack(&[("Mathlib.Revoked", &olean_bytes)], 1);
    let root_v1 = make_trust_root(1, 1);
    let root_v2 = make_trust_root(2, 2);
    let signed_v2 = sign_trust_root(&root_v2, &[signing_key(1), signing_key(2)]).unwrap();

    let server = CountingServer::start(BTreeMap::from([
        ("/p.lcas".into(), built.lcas.clone()),
        ("/p.ltoc".into(), built.manifest.clone()),
        ("/p.obao".into(), built.outboard.clone()),
        ("/roots/v2.pmroot".into(), signed_v2),
    ]));

    // Seeder starts with trust root v1 and serves pack signed by key 1.
    let seed_env = MiniEnv::new();
    seed_env.store.put_bytes(built.root, &built.lcas).unwrap();
    seed_env
        .store
        .cache_manifest(&built.root, &built.manifest)
        .unwrap();
    let seed_p2p =
        WorkerP2p::start_for_test(&loopback_cfg(true), seed_env.store.clone(), true).unwrap();
    let seed_peer = peer_of(&seed_p2p);
    let seed_engine = seed_env.engine_with_trust_url(
        Some(root_v1.clone()),
        Some(format!("{}/roots", server.base_url)),
        true,
        seed_p2p,
    );
    seed_engine.wait_p2p_refresh_idle();

    // Rotate seeder to trust root v2 (key 1 revoked -> only key 2 trusted).
    let cancel = Arc::new(AtomicBool::new(false));
    let new_ver = seed_engine.sync_trust_root(2, None, &cancel).unwrap();
    assert_eq!(new_ver, 2);
    seed_engine.wait_p2p_refresh_idle();

    // A downloader trusting v1 asks seeder for the v1-signed pack; seeder must refuse
    // (STATUS_NOT_FOUND), forcing fallback to HTTP origin.
    let dl_env = MiniEnv::new();
    let dl_p2p =
        WorkerP2p::start_for_test(&loopback_cfg(false), dl_env.store.clone(), true).unwrap();
    let dl_engine = dl_env.engine(Some(root_v1), true, dl_p2p);
    let pack = PackRef {
        r2_url: format!("{}/p.lcas", server.base_url),
        manifest_url: format!("{}/p.ltoc", server.base_url),
        outboard_url: format!("{}/p.obao", server.base_url),
        p2p_peers: vec![seed_peer],
        ..built.reference.clone()
    };
    let control = JobControl::new(Instant::now() + Duration::from_secs(60));
    let prepared = dl_engine.prepare(&draft_with_pack(pack), &control).unwrap();
    drop(prepared);

    assert!(
        server.lcas_hits() >= 1,
        "seeder must stop serving pack after O1 trust-root rotation revokes its key"
    );
    seed_engine.shutdown_p2p();
    dl_engine.shutdown_p2p();
}
