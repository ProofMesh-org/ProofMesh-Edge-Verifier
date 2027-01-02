//! Exercise the public S11 publisher's on-disk output through the worker's fetcher.
//! No network outside loopback, production signing material or Lean installation.
#![cfg(feature = "publisher")]
#![forbid(unsafe_code)]

#[path = "support/loopback.rs"]
mod loopback;
#[path = "support/region.rs"]
mod region;

use ed25519_dalek::SigningKey;
use loopback::{serve, sized, Server};
use pmev_cas::{
    local_store::LocalStore,
    packfile::{
        build_pack_with_compression, sign_manifest, sign_trust_root, Codec, FileInput, FileKind,
        ModuleInput, ModuleLayout, PackCompression, PackSpec, TrustRoot, TrustRootSpec, TrustStore,
        BASE_NAMESPACES, BASE_WINDOW,
    },
    r2_fetcher::{FetchConfig, HttpFetcher},
};
use pmev_contract::edge_v2::PackRef;
use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::Ordering::Relaxed,
};
use tempfile::TempDir;

const TOOLCHAIN: &str = "leanprover/lean4:v4.36.0";
const PACK: &str = "exercise-0000";

struct Publication {
    dir: TempDir,
    keys: [SigningKey; 2],
    trust: TrustStore,
}

impl Publication {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        // Local test identities only. Require both, including for each update.
        let keys = ["first", "second"].map(|name| {
            let seed = blake3::hash(format!("pmev-publication-test-{name}").as_bytes());
            fs::write(dir.path().join(name), seed.to_hex().as_bytes()).unwrap();
            SigningKey::from_bytes(seed.as_bytes())
        });
        let root = TrustRoot::new(TrustRootSpec {
            version: 1,
            base_keys: keys.iter().map(|k| k.verifying_key().to_bytes()).collect(),
            base_threshold: 2,
            extension_threshold: 2,
            extension_keys: vec![],
            reserved_namespaces: BASE_NAMESPACES.map(str::to_owned).to_vec(),
        })
        .unwrap();
        fs::write(
            dir.path().join("trust"),
            sign_trust_root(&root, &keys).unwrap(),
        )
        .unwrap();
        Self {
            dir,
            keys,
            trust: TrustStore::new(root),
        }
    }

    fn generation(&self, epoch: u64) -> Generation {
        let raw = FileKind::ALL.map(|kind| {
            let address = BASE_WINDOW.start + ((kind as u64) << 20);
            region::valid_olean_region(address, 2400 + 3 * epoch as usize, None)
        });
        let module = ModuleInput {
            name: "Exercise.Chain",
            layout: ModuleLayout::WithSidecars,
            files: FileKind::ALL
                .into_iter()
                .zip(&raw)
                .map(|(kind, data)| FileInput { kind, data })
                .collect(),
        };
        let pack = build_pack_with_compression(
            &PackSpec {
                pack_id: PACK,
                toolchain: TOOLCHAIN,
                epoch,
                zstd_level: 3,
            },
            &[module],
            None,
            PackCompression::OleanzS11,
        )
        .unwrap();
        let groups = pack.manifest.modules[0].storage_groups();
        assert_eq!(groups.len(), 2);
        assert!(groups.iter().all(|g| g[0].codec == Codec::OleanzS11));
        let toc = sign_manifest(&pack.manifest, &self.keys).unwrap();
        let tree = pack.outboard.encode();
        let dir = self.dir.path().join(epoch.to_string());
        fs::create_dir(&dir).unwrap();
        let path = dir.join(format!("{PACK}.ltoc"));
        fs::write(&path, &toc).unwrap();
        fs::write(path.with_extension("obao"), &tree).unwrap();
        fs::write(path.with_extension("lcas"), &pack.lcas).unwrap();
        let manifest_size = toc.len() as u32;
        let origin = Server::start(move |request| match request.path.as_str() {
            "/manifest" => sized(200, &toc),
            "/tree" => sized(200, &tree),
            "/data" => serve(&pack.lcas, request),
            _ => sized(404, &[]),
        });
        let reference = PackRef {
            pack_id: PACK.into(),
            bao_root: pack.manifest.lcas_root.to_string(),
            size: pack.manifest.lcas_len,
            r2_url: origin.url("/data"),
            manifest_url: origin.url("/manifest"),
            manifest_size,
            outboard_url: origin.url("/tree"),
            dictionary_url: None,
            p2p_peers: vec![],
        };
        Generation {
            path,
            raw,
            origin,
            reference,
        }
    }

    fn delta(&self, from: &Generation, to: &Generation, dest: &Path) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_pmev-pack"));
        command
            .current_dir(self.dir.path())
            .arg("delta")
            .arg(dest)
            .arg("trust")
            .arg(&from.path)
            .arg(&to.path)
            .args(["3", "second"]);
        command
    }

    fn publish(&self, from: &Generation, to: &Generation) {
        let out = self.dir.path().join("updates");
        let result = self.delta(from, to, &out).arg("first").output().unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }

    fn updates(&self, damage_first: bool) -> Server {
        // Serve exactly the CLI's names and bytes. Do not reconstruct any sidecar.
        let mut objects = HashMap::new();
        for file in fs::read_dir(self.dir.path().join("updates")).unwrap() {
            let file = file.unwrap();
            let name = format!("/{}", file.file_name().to_str().unwrap());
            objects.insert(name, fs::read(file.path()).unwrap());
        }
        Server::start(move |req| {
            let Some(data) = objects.get(&req.path) else {
                return sized(404, &[]);
            };
            if damage_first && req.index == 0 && req.path.ends_with(".pmds") {
                return sized(200, &data[..data.len() - 1]);
            }
            serve(data, req)
        })
    }
}

struct Generation {
    path: PathBuf,
    raw: [Vec<u8>; 5],
    origin: Server,
    reference: PackRef,
}

impl Generation {
    fn install(&self, http: &HttpFetcher, trust: &TrustStore, store: &LocalStore) {
        let modules = http
            .install_whole_pack(&self.reference, TOOLCHAIN, trust, store)
            .unwrap();
        assert_eq!(modules.len(), 1);
        let files = &modules[0].files;
        assert_eq!(files.len(), self.raw.len());
        for ((file, kind), expected) in files.iter().zip(FileKind::ALL).zip(&self.raw) {
            assert_eq!(file.kind, kind);
            assert_eq!(fs::read(file.file.path()).unwrap(), *expected);
        }
    }
}

fn fetcher(updates: Option<&Server>) -> HttpFetcher {
    HttpFetcher::new(FetchConfig {
        allow_loopback_http: true,
        max_attempts: 1,
        ..Default::default()
    })
    .with_delta_origin(updates.map(|s| s.base.as_str()))
    .unwrap()
}

#[test]
fn only_locally_materialized_generations_can_serve_as_one_hop_bases() {
    let p = Publication::new();
    let [a, b, c] = [1, 2, 3].map(|epoch| p.generation(epoch));
    p.publish(&a, &b);
    p.publish(&b, &c);
    let cache =
        |name| LocalStore::open_two_tier(p.dir.path().join(name), 2 << 20, 1 << 20).unwrap();
    let warm = cache("warm");
    let skipped = cache("skipped");
    for store in [&warm, &skipped] {
        a.install(&fetcher(None), &p.trust, store);
    }
    let calls = a.origin.count();
    let updates = p.updates(false);
    let http = fetcher(Some(&updates));
    b.install(&http, &p.trust, &warm);
    assert_eq!(http.delta_stats().installed.load(Relaxed), 2);
    assert_eq!(warm.cold_usage().unwrap().frames, 4);
    assert_eq!(warm.shrink_to(0), 0);
    let b_calls = b.origin.count();
    c.install(&http, &p.trust, &warm);
    assert_eq!(http.delta_stats().installed.load(Relaxed), 4);
    assert!(b.origin.ranges().is_empty() && c.origin.ranges().is_empty());

    // A worker that missed B must download standalone C. Even with both sets
    // of updates online, it may not fetch B or traverse A -> B -> C.
    let before = updates.count();
    c.install(&http, &p.trust, &skipped);
    assert_eq!(a.origin.count(), calls);
    assert_eq!(b.origin.count(), b_calls);
    let fallback = c.origin.ranges();
    assert_eq!(fallback.len(), 1);
    assert_eq!(fallback[0], 0..c.reference.size);
    assert_eq!(http.delta_stats().installed.load(Relaxed), 4);
    assert_eq!(http.delta_stats().invalid.load(Relaxed), 0);
    assert_eq!(http.delta_stats().unavailable.load(Relaxed), 2);
    let requests = updates.log.lock().unwrap();
    assert_eq!(requests.len() - before, 2);
    let prefix = format!("/{}-", c.reference.bao_root);
    assert!(requests[before..]
        .iter()
        .all(|(name, _)| { name.starts_with(&prefix) && name.ends_with(".pmds") }));
}

#[test]
fn one_bad_sidecar_falls_back_without_losing_the_independent_group() {
    let p = Publication::new();
    let [a, b] = [1, 2].map(|epoch| p.generation(epoch));
    p.publish(&a, &b);
    let cache = LocalStore::open(p.dir.path().join("cache"), 2 << 20).unwrap();
    a.install(&fetcher(None), &p.trust, &cache);
    let updates = p.updates(true);
    let http = fetcher(Some(&updates));
    b.install(&http, &p.trust, &cache);
    assert_eq!(http.delta_stats().invalid.load(Relaxed), 1);
    assert_eq!(http.delta_stats().installed.load(Relaxed), 1);
    assert_eq!(b.origin.ranges().len(), 1);
    assert_eq!(updates.ranges().len(), 1);
    assert_eq!(http.delta_stats().unavailable.load(Relaxed), 0);
}

#[test]
fn publication_requires_quorum_and_two_intact_standalone_packs() {
    let p = Publication::new();
    let [a, b] = [1, 2].map(|epoch| p.generation(epoch));
    let dest = p.dir.path().join("rejected");
    fs::create_dir(&dest).unwrap();
    let reject = |cmd: &mut Command| {
        assert!(!cmd.output().unwrap().status.success());
        assert_eq!(fs::read_dir(&dest).unwrap().count(), 0);
    };
    reject(&mut p.delta(&a, &b, &dest));
    p.publish(&a, &b);
    for pack in [&a, &b] {
        let path = pack.path.with_extension("lcas");
        let bytes = fs::read(&path).unwrap();
        fs::write(&path, &bytes[..bytes.len() - 1]).unwrap();
        reject(p.delta(&a, &b, &dest).arg("first"));
        fs::write(&path, bytes).unwrap();
    }
}
