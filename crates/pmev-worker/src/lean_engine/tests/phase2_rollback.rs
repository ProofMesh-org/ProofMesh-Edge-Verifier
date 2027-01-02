//! Exercise the worker's signed base view across a publisher switch and rollback.
use super::*;
use crate::loop_runner::CacheReporter;
use pmev_cas::packfile::{
    build_pack_with_compression, Codec, FileInput, ModuleInput, ModuleLayout, PackCompression,
    PackSpec, BASE_WINDOW,
};

// Synthetic Lean compacted region with 16-byte scalar constructors. Keep the
// public object identical across releases, but change followers in both groups.
fn region(slot: u64, revision: u8) -> Vec<u8> {
    const COUNT: u64 = 2048;
    let base = BASE_WINDOW.start + (slot << 20);
    let mut bytes = b"olean\x02\x01".to_vec();
    bytes.resize(80, 0);
    bytes.extend(base.to_le_bytes());
    bytes.extend((base + 96 + (COUNT - 1) * 16).to_le_bytes());
    for i in 0..COUNT {
        bytes.extend([0, 0, 0, 0, 16, 0, 0, 9]);
        bytes.extend((i * 0x9e37_79b9 + u64::from(revision)).to_le_bytes());
    }
    bytes
}

struct Release {
    pack: PackRef,
    digest: Hash,
    files: Vec<(FileKind, Vec<u8>)>,
    small: Vec<u8>,
}

impl Release {
    fn new(compression: PackCompression) -> Self {
        let leader = match compression {
            PackCompression::Zstd => Codec::Zstd,
            PackCompression::OleanzS4 => Codec::OleanzS4,
            PackCompression::OleanzS11 => Codec::OleanzS11,
        };
        let v2 = leader.is_oleanz_leader();
        let files: Vec<_> = FileKind::ALL
            .into_iter()
            .enumerate()
            .map(|(i, kind)| {
                let changed = v2 && matches!(kind, FileKind::OleanPrivate | FileKind::IrSig);
                (kind, region(i as u64, u8::from(changed)))
            })
            .collect();
        let small = olean(if v2 { 7 } else { 6 });
        let modules = [
            ModuleInput {
                name: "Dep.A",
                layout: ModuleLayout::WithSidecars,
                files: files
                    .iter()
                    .map(|(kind, data)| FileInput { kind: *kind, data })
                    .collect(),
            },
            ModuleInput {
                name: "Dep.B",
                layout: ModuleLayout::Plain,
                files: vec![FileInput {
                    kind: FileKind::Olean,
                    data: &small,
                }],
            },
        ];
        let spec = PackSpec {
            pack_id: "pack-1",
            toolchain: TOOLCHAIN,
            epoch: if v2 { 1 } else { 0 },
            zstd_level: 3,
        };
        let built = build_pack_with_compression(&spec, &modules, None, compression).unwrap();
        let entries = &built.manifest.modules;
        assert_eq!(entries[1].files[0].codec, Codec::Zstd);
        if v2 {
            let groups = entries[0].storage_groups();
            assert_eq!(groups.len(), 2);
            assert!(groups.iter().all(|g| g[0].codec == leader));
        }
        let signed = dependencies::signed_pack(built, 1);
        assert_eq!(
            &signed.manifest[..8],
            if v2 { b"PMLTOC\0\x02" } else { b"PMLTOC\0\x01" }
        );
        // Exercise the cached Bao tree even on the smaller v2 pack.
        assert!(!signed.outboard.is_empty());
        let digest = blake3::hash(&signed.manifest);
        Self {
            pack: publish(signed),
            digest,
            files,
            small,
        }
    }

    #[track_caller]
    fn check(&self, view: &CachedBaseView) {
        let root = Hash::from_hex(&self.pack.bao_root).unwrap();
        assert_eq!(view.manifests, [(root, self.digest)]);
        let lib = view.workspace.lib_dir();
        assert_eq!(view.file_hashes.len(), self.files.len() + 1);
        for (kind, data) in &self.files {
            let path = lib.join(format!("Dep/A{}", kind.extension()));
            assert_eq!(&fs::read(path).unwrap(), data, "{kind:?}");
        }
        assert_eq!(fs::read(lib.join("Dep/B.olean")).unwrap(), self.small);
    }
}

fn base_job(pack: &PackRef) -> ClaimAssignment {
    let mut job = draft("import Dep.A\nimport Dep.B");
    job.dependency_plan.base_packs = vec![pack.clone()];
    job
}

#[test]
fn signed_v1_mixed_v2_and_back() {
    let old = Release::new(PackCompression::Zstd);
    for mode in [PackCompression::OleanzS4, PackCompression::OleanzS11] {
        let new = Release::new(mode);
        let bench = Bench::new();
        let budget = Arc::new(AtomicU64::new(GIB));
        let live = budget.clone();
        let limits = UnpackerLimits::constrained_edge();
        let gate = Arc::new(InflightRawGate::with_workspace_limit(
            limits.max_inflight_raw_bytes,
            move || live.load(Ordering::Relaxed),
        ));
        let open = || {
            let mut engine = bench.engine(|_, _| unreachable!(), None, Some(test_trust()));
            engine.store =
                LocalStore::open_two_tier(bench.dir.path().join("two-tier"), GIB, MIB).unwrap();
            engine.fetcher = HttpFetcher::with_unpack_gate(
                FetchConfig {
                    allow_loopback_http: true,
                    ..FetchConfig::default()
                },
                limits,
                gate.clone(),
            );
            engine
        };
        let idle = || {
            assert_eq!(gate.inflight_bytes(), 0);
            assert_eq!(gate.active_workers(), 0);
        };
        let prepare = |engine: &LeanEngine, pack: &PackRef| {
            let view = engine
                .prepare(&base_job(pack), &control())
                .unwrap()
                .base_view
                .unwrap();
            idle();
            view
        };
        let v1 = module_key64(&old.pack.bao_root).unwrap();
        let v2 = module_key64(&new.pack.bao_root).unwrap();
        let mut cache = CacheReporter::new(1);
        let engine = open();
        let first = prepare(&engine, &old.pack);
        old.check(&first);
        assert_eq!(cache.held(&engine.store), HashSet::from([v1]));
        assert_eq!(engine.store.cold_usage().unwrap().frames, 0);

        // A stale v1 index at the new URL must not authorize the new Bao root
        // or invalidate the running job's view.
        let mut mismatched = new.pack.clone();
        mismatched.manifest_url.clone_from(&old.pack.manifest_url);
        assert_eq!(
            engine.prepare(&base_job(&mismatched), &control()).err(),
            Some(DeclineReason::DependencyUnavailable)
        );
        idle();
        assert!(Arc::ptr_eq(&first, &prepare(&engine, &old.pack)));
        let second = prepare(&engine, &new.pack);
        new.check(&second);
        old.check(&first);
        assert_eq!(cache.held(&engine.store), HashSet::from([v1, v2]));
        // Switch back without draining either view, then force eviction.
        old.check(&prepare(&engine, &old.pack));
        new.check(&second);
        let cold = engine.store.cold_usage().unwrap();
        assert_eq!(cold.frames, 2);
        assert!(cold.used > 0);

        // Only PMOZ groups are cold-cacheable. Retain exactly the fallback
        // object and require the restarted worker to hydrate both groups offline.
        drop((first, second));
        assert!(engine.evict_idle_base_views());
        let small = engine.store.get(&blake3::hash(&new.small)).unwrap();
        assert_eq!(engine.store.shrink_to(0), small.len());
        assert_eq!(
            cache.held(&engine.store),
            HashSet::from([pmev_contract::cache_digest::digest_key(
                small.hash().as_bytes()
            )])
        );
        drop(small);
        drop(engine);

        let engine = open();
        let mut cache = CacheReporter::new(2);
        let mut offline = new.pack.clone();
        offline.manifest_url.push_str("-gone");
        offline.outboard_url.push_str("-gone");
        offline.r2_url.push_str("-gone");
        // Admission failure must preserve both frames for the next attempt.
        budget.store(0, Ordering::Relaxed);
        assert_eq!(
            engine.prewarm_pack(&offline, &Arc::default()),
            PrewarmOutcome::TransientError
        );
        idle();
        assert_eq!(engine.store.cold_usage().unwrap(), cold);
        assert_eq!(engine.store.usage().objects, 1);
        budget.store(GIB, Ordering::Relaxed);
        let active = prepare(&engine, &offline);
        new.check(&active);
        assert_eq!(cache.held(&engine.store), HashSet::from([v2]));
        let restored = prepare(&engine, &old.pack);
        old.check(&restored);
        new.check(&active);
        assert_eq!(engine.store.cold_usage().unwrap(), cold);
        drop(active);
        // The current v1 view remains pinned. Cold v2 frames alone cannot
        // authorize a hot-cache claim for the superseded release.
        engine.store.shrink_to(0);
        old.check(&restored);
        assert_eq!(cache.held(&engine.store), HashSet::from([v1]));
        drop(restored);
        assert!(engine.evict_idle_base_views());
        assert_eq!(engine.store.shrink_to(0), 0);
        assert_eq!(engine.store.shrink_cold_to(0), 0);
        assert_eq!(
            fs::read_dir(engine.store.root().join(".cold"))
                .unwrap()
                .count(),
            0
        );
    }
}
