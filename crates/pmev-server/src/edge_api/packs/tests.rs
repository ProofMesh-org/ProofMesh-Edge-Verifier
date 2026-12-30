use super::trust::MAX_TRUST_FILE_BYTES;
use super::*;
use ed25519_dalek::SigningKey;
use pmev_cas::packfile::{
    build_pack, sign_manifest, BuiltPack, FileInput, FileKind, ModuleInput, ModuleLayout, PackSpec,
    TrustRoot, TrustRootSpec, BASE_NAMESPACES, BASE_WINDOW,
};
use pmev_cas::r2_fetcher::FetchConfig;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

const TOOLCHAIN: &str = "leanprover/lean4:v4.36.0";
const MODULE: &str = "Mathlib.Algebra.Test";

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

/// A trust root file as an operator writes it.
fn trust_file(key: &str) -> String {
    serde_json::json!({
        "version": 1,
        "base_keys": [key],
        "base_threshold": 1,
        "extension_threshold": 1,
    })
    .to_string()
}

fn read_text(text: &str) -> Result<TrustStore, &'static str> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("trust.json");
    std::fs::write(&path, text).unwrap();
    read_trust_root(&path)
}

fn public(seed: u8) -> String {
    let bytes = key(seed).verifying_key().to_bytes();
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn pack() -> BuiltPack {
    let mut data = b"olean\x02\x01".to_vec();
    data.resize(80, 0);
    data.extend_from_slice(&BASE_WINDOW.start.to_le_bytes());
    data.resize(50_000, 9);
    let modules = [ModuleInput {
        name: MODULE,
        layout: ModuleLayout::Plain,
        files: vec![FileInput {
            kind: FileKind::Olean,
            data: &data,
        }],
    }];
    let spec = PackSpec {
        pack_id: "pack-0001",
        toolchain: TOOLCHAIN,
        epoch: 1,
        zstd_level: 3,
    };
    build_pack(&spec, &modules, None).unwrap()
}

/// Serves one document to everyone and counts the requests.
fn serve(document: Vec<u8>) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/pack.ltoc", listener.local_addr().unwrap());
    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            seen.fetch_add(1, Ordering::SeqCst);
            let mut request = Vec::new();
            let mut chunk = [0; 1024];
            while !request.ends_with(b"\r\n\r\n") {
                match stream.read(&mut chunk) {
                    Ok(n @ 1..) => request.extend_from_slice(&chunk[..n]),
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
    (url, count)
}

fn index() -> PackIndex {
    let config = FetchConfig {
        allow_loopback_http: true,
        max_attempts: 1,
        backoff_base: Duration::from_millis(1),
        ..FetchConfig::default()
    };
    PackIndex::new(
        read_text(&trust_file(&public(1))).unwrap(),
        HttpFetcher::new(config),
    )
}

fn environments(pack: &BuiltPack, url: &str) -> BTreeMap<String, EdgeEnvironment> {
    let announced = PackRef {
        pack_id: pack.manifest.pack_id.clone(),
        bao_root: pack.manifest.lcas_root.to_hex().to_string(),
        size: pack.manifest.lcas_len,
        r2_url: "https://packs.example.org/p.lcas".into(),
        manifest_url: url.into(),
        manifest_size: 1,
        outboard_url: "https://packs.example.org/p.obao".into(),
        dictionary_url: None,
        p2p_peers: vec![],
    };
    let environment = EdgeEnvironment {
        toolchain: TOOLCHAIN.into(),
        base_packs: vec![announced],
        extension_packs: vec![],
    };
    BTreeMap::from([("env-v1".to_owned(), environment)])
}

#[test]
fn sizes_come_from_the_signed_manifest_and_are_kept() {
    let pack = pack();
    let (url, requests) = serve(sign_manifest(&pack.manifest, &[key(1)]).unwrap());
    let environments = environments(&pack, &url);
    let root = &environments["env-v1"].base_packs[0].bao_root;
    let index = index();
    assert!(index.manifest(root).is_none());
    assert_eq!(index.refresh(&environments), 0);
    let manifest = index.manifest(root).unwrap();
    assert_eq!(**manifest, pack.manifest);
    let file = &manifest.module(MODULE).unwrap().files[0];
    assert!(file.stored_len < file.raw_len);
    assert_eq!(index.refresh(&environments), 0);
    assert_eq!(requests.load(Ordering::SeqCst), 1);
}

#[test]
fn manifests_of_other_signers_or_packs_are_not_used() {
    let pack = pack();
    let (url, _) = serve(sign_manifest(&pack.manifest, &[key(2)]).unwrap());
    let forged = environments(&pack, &url);
    let root = forged["env-v1"].base_packs[0].bao_root.clone();
    let index = index();
    assert_eq!(index.refresh(&forged), 1);
    assert!(index.manifest(&root).is_none());

    // Correctly signed, but not the pack that nodes are told to use.
    let (url, _) = serve(sign_manifest(&pack.manifest, &[key(1)]).unwrap());
    let mut other = environments(&pack, &url);
    let announced = &mut other.get_mut("env-v1").unwrap().base_packs[0];
    announced.bao_root = "ab".repeat(32);
    assert_eq!(index.refresh(&other), 1);
    assert!(index.manifest(&"ab".repeat(32)).is_none());
}

#[test]
fn a_doubtful_trust_root_is_refused() {
    assert!(read_text(&trust_file(&public(1))).is_ok());
    for text in [
        String::new(),
        trust_file("00"),
        trust_file(&"zz".repeat(32)),
        trust_file(&public(1)).replace("\"base_threshold\":1", "\"base_threshold\":2"),
        trust_file(&public(1)).replace("\"version\"", "\"secret_key\":1,\"version\""),
        " ".repeat(MAX_TRUST_FILE_BYTES as usize + 1),
    ] {
        assert!(read_text(&text).is_err());
    }
}

fn root_spec(version: u64, signing_key: &SigningKey) -> TrustRoot {
    TrustRoot::new(TrustRootSpec {
        version,
        base_keys: vec![signing_key.verifying_key().to_bytes()],
        base_threshold: 1,
        extension_keys: Vec::new(),
        extension_threshold: 1,
        reserved_namespaces: BASE_NAMESPACES.map(str::to_owned).to_vec(),
    })
    .unwrap()
}

/// Serves a dynamic map of path -> document over local HTTP (404 when absent).
fn serve_map(files: Arc<Mutex<HashMap<String, Vec<u8>>>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut stream = stream;
            let mut request = Vec::new();
            let mut chunk = [0; 1024];
            while !request.ends_with(b"\r\n\r\n") {
                match stream.read(&mut chunk) {
                    Ok(n @ 1..) => request.extend_from_slice(&chunk[..n]),
                    _ => break,
                }
            }
            let line = String::from_utf8_lossy(&request);
            let path = line
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("/");
            let body = files.lock().unwrap().get(path).cloned();
            match body {
                Some(doc) => {
                    let head = format!(
                        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                        doc.len()
                    );
                    let _ = stream.write_all(head.as_bytes());
                    let _ = stream.write_all(&doc);
                }
                None => {
                    let _ = stream.write_all(
                        b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                    );
                }
            }
        }
    });
    base
}

#[test]
fn trust_root_rotates_persists_and_replays_across_restart() {
    use pmev_cas::packfile::sign_trust_root;

    let dir = tempfile::tempdir().unwrap();
    let roots_dir = dir.path().join("trust-roots");
    let files: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::default();
    let base_url = serve_map(files.clone());

    let k1 = key(1);
    let k2 = key(2);
    let k3 = key(3);
    let v1 = TrustStore::new(root_spec(1, &k1));
    let v2_doc = sign_trust_root(&root_spec(2, &k2), &[k1.clone(), k2.clone()]).unwrap();
    let v3_doc = sign_trust_root(&root_spec(3, &k3), &[k2.clone(), k3.clone()]).unwrap();

    let pack = pack();
    let v2_manifest = sign_manifest(&pack.manifest, std::slice::from_ref(&k2)).unwrap();
    let (manifest_url, _) = serve(v2_manifest);
    let envs = environments(&pack, &manifest_url);
    let root_hex = envs["env-v1"].base_packs[0].bao_root.clone();

    let fetch_cfg = FetchConfig {
        allow_loopback_http: true,
        max_attempts: 1,
        backoff_base: Duration::from_millis(1),
        ..FetchConfig::default()
    };
    let metrics = Arc::new(Metrics::default());
    let index = PackIndex::with_rotation(
        v1.clone(),
        HttpFetcher::new(fetch_cfg.clone()),
        Some(roots_dir.clone()),
        Some(base_url.clone()),
        Some(metrics.clone()),
    )
    .unwrap();
    assert_eq!(index.trust_root_version(), 1);
    // Before v2 is published, manifest signed by k2 is untrusted and 404 is benign.
    assert_eq!(index.refresh(&envs), 1);
    assert_eq!(index.trust_root_version(), 1);
    assert!(index.manifest(&root_hex).is_none());

    // Publish v2.pmroot: refresh rotates v1 -> v2, persists v2.pmroot, and now accepts k2's manifest.
    files
        .lock()
        .unwrap()
        .insert("/v2.pmroot".into(), v2_doc.clone());
    assert_eq!(index.refresh(&envs), 0);
    assert_eq!(index.trust_root_version(), 2);
    assert!(index.manifest(&root_hex).is_some());
    assert_eq!(std::fs::read(roots_dir.join("v2.pmroot")).unwrap(), v2_doc);

    // Publish v3.pmroot as well and verify consecutive advance + metric update.
    files
        .lock()
        .unwrap()
        .insert("/v3.pmroot".into(), v3_doc.clone());
    assert_eq!(index.poll_trust_root(), 1);
    assert_eq!(index.trust_root_version(), 3);
    let mut rendered = String::new();
    metrics.render(&mut rendered);
    assert!(
        rendered.contains("pmev_trust_root_version 3\n"),
        "{rendered}"
    );

    // Restart from genesis v1 with NO network base URL: persisted v2 and v3 replay cleanly.
    let restarted =
        PackIndex::with_rotation(v1, HttpFetcher::new(fetch_cfg), Some(roots_dir), None, None)
            .unwrap();
    assert_eq!(restarted.trust_root_version(), 3);
}

#[test]
fn invalid_rotation_document_is_rejected_and_not_persisted() {
    use pmev_cas::packfile::sign_trust_root;

    let dir = tempfile::tempdir().unwrap();
    let roots_dir = dir.path().join("trust-roots");
    let files: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::default();
    let base_url = serve_map(files.clone());

    let k1 = key(1);
    let k2 = key(2);
    // Signed ONLY by k2 (missing old root k1's signature) -> must fail rotation.
    let forged = sign_trust_root(&root_spec(2, &k2), &[k2]).unwrap();
    files.lock().unwrap().insert("/v2.pmroot".into(), forged);

    let fetch_cfg = FetchConfig {
        allow_loopback_http: true,
        max_attempts: 1,
        backoff_base: Duration::from_millis(1),
        ..FetchConfig::default()
    };
    let index = PackIndex::with_rotation(
        TrustStore::new(root_spec(1, &k1)),
        HttpFetcher::new(fetch_cfg),
        Some(roots_dir.clone()),
        Some(base_url),
        None,
    )
    .unwrap();
    assert_eq!(index.poll_trust_root(), 0);
    assert_eq!(index.trust_root_version(), 1);
    assert!(!roots_dir.join("v2.pmroot").exists());
}

#[cfg(unix)]
#[test]
fn symlinked_persisted_trust_root_is_refused() {
    use pmev_cas::packfile::sign_trust_root;

    let dir = tempfile::tempdir().unwrap();
    let roots_dir = dir.path().join("trust-roots");
    std::fs::create_dir_all(&roots_dir).unwrap();
    let k1 = key(1);
    let k2 = key(2);
    let real = dir.path().join("real.pmroot");
    let v2_doc = sign_trust_root(&root_spec(2, &k2), &[k1.clone(), k2]).unwrap();
    std::fs::write(&real, &v2_doc).unwrap();
    std::os::unix::fs::symlink(&real, roots_dir.join("v2.pmroot")).unwrap();

    // Fail-closed: a symlinked persisted rotation causes startup refusal rather than silent rollback.
    let result = PackIndex::with_rotation(
        TrustStore::new(root_spec(1, &k1)),
        HttpFetcher::new(FetchConfig::default()),
        Some(roots_dir),
        None,
        None,
    );
    assert!(result.is_err());
}
