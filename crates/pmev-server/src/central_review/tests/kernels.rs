use super::*;
use pmev_arbiter::final_review::ReviewerConfig;
use pmev_arbiter::kernel_pool::{BaseInventory, BaseRoot, KernelConfig, PoolLimits, Staging};
use pmev_arbiter::official_replay::ReplayConfig;
use pmev_cas::packfile::{
    sign_manifest, Codec, ExpectedPack, FileEntry, FileKind, Manifest, ModuleEntry, ModuleLayout,
    TrustRoot, TrustRootSpec, TrustStore, VerifiedManifest, BASE_NAMESPACES,
};

const TOOLCHAIN: &str = "leanprover/lean4:v4.36.0";

/// A base of one module, signed with a throwaway key.
fn base(library: &Path) -> VerifiedManifest {
    let data = b"Init";
    fs::create_dir_all(library).unwrap();
    fs::write(library.join("Init.olean"), data).unwrap();
    let len = data.len() as u64;
    let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
    let manifest = Manifest {
        pack_id: "test".into(),
        toolchain: TOOLCHAIN.into(),
        epoch: 1,
        lcas_len: 4_096,
        lcas_root: blake3::hash(b"not transferred here"),
        dictionary: None,
        modules: vec![ModuleEntry {
            name: "Init".into(),
            layout: ModuleLayout::Plain,
            files: vec![FileEntry {
                kind: FileKind::Olean,
                codec: Codec::Raw,
                offset: 0,
                stored_len: len,
                raw_len: len,
                hash: blake3::hash(data),
                target_base_addr: 0x10_0000_0000,
            }],
        }],
    };
    let root = TrustRoot::new(TrustRootSpec {
        version: 1,
        base_keys: vec![key.verifying_key().to_bytes()],
        base_threshold: 1,
        extension_keys: Vec::new(),
        extension_threshold: 1,
        reserved_namespaces: BASE_NAMESPACES.map(str::to_owned).to_vec(),
    })
    .unwrap();
    let signed = sign_manifest(&manifest, &[key]).unwrap();
    let expected = ExpectedPack {
        pack_id: &manifest.pack_id,
        bao_root: manifest.lcas_root,
        lcas_len: manifest.lcas_len,
        toolchain: TOOLCHAIN,
        modules: &[],
    };
    TrustStore::new(root)
        .verify_manifest(&signed, &expected)
        .unwrap()
}

impl Center {
    pub(super) fn attach(&mut self) {
        self.attach_with_threads(1);
    }

    pub(super) fn attach_with_threads(&mut self, threads: usize) {
        self.round += 1;
        let dir = self.dir.path().join(format!("central-{}", self.round));
        let toolchain = dir.join("toolchain");
        let library = toolchain.join("lib").join("lean");
        for name in ["staging", "samples"] {
            fs::create_dir_all(dir.join(name)).unwrap();
        }
        let packs = vec![base(&library)];
        let root = BaseRoot {
            dir: library,
            packs,
        };
        let base = Arc::new(BaseInventory::new(TOOLCHAIN, vec![root]).unwrap());
        let staging = Staging::open(&dir.join("staging")).unwrap();
        let limits = PoolLimits {
            workers: threads,
            max_waiting: 8,
            queue_timeout: Duration::from_secs(60),
            startup_timeout: Duration::from_secs(60),
            check_timeout: Duration::from_secs(30),
            ping_interval: Duration::from_secs(60),
            ping_timeout: Duration::from_secs(30),
            memory_limit_bytes: 200 << 20,
            recycle_memory_bytes: None,
            recycle_growth_bytes: None,
            backoff_min: Duration::from_millis(20),
            backoff_max: Duration::from_millis(200),
        };
        let sieve = KernelConfig {
            program: self.sieve.program.clone(),
            program_sha256: self.sieve.sha256(),
            preload: vec!["Init".into()],
            threads: 1,
            limits: limits.clone(),
        };
        let official = ReplayConfig {
            program: self.official.program.clone(),
            program_sha256: self.official.sha256(),
            toolchain,
            preload: vec!["Init".into()],
            proofs_per_process: std::num::NonZeroU32::new(100).unwrap(),
            limits,
        };
        let sieve = Arc::new(KernelPool::start(sieve, base.clone(), staging.clone()).unwrap());
        let official = Arc::new(ReplayPool::start(official, base, &staging).unwrap());
        let reviewer = FinalReviewer::new(
            ReviewerConfig {
                environment_id: "env-v1".into(),
                samples: dir.join("samples"),
            },
            self.compiler.clone(),
            sieve.clone(),
            official.clone(),
            staging,
            alert(self.metrics.clone()),
        );
        let kernels = CentralKernels {
            reviewer: Arc::new(reviewer),
            sieve: Some(sieve),
            official,
            threads,
        };
        self.review.attach("env-v1", kernels).unwrap();
    }

    pub(super) fn attach_official_only(&mut self, threads: usize) {
        self.round += 1;
        let dir = self.dir.path().join(format!("central-{}", self.round));
        let toolchain = dir.join("toolchain");
        let library = toolchain.join("lib").join("lean");
        for name in ["staging", "samples"] {
            fs::create_dir_all(dir.join(name)).unwrap();
        }
        let packs = vec![base(&library)];
        let root = BaseRoot {
            dir: library,
            packs,
        };
        let base = Arc::new(BaseInventory::new(TOOLCHAIN, vec![root]).unwrap());
        let staging = Staging::open(&dir.join("staging")).unwrap();
        let limits = PoolLimits {
            workers: threads,
            max_waiting: 8,
            queue_timeout: Duration::from_secs(60),
            startup_timeout: Duration::from_secs(60),
            check_timeout: Duration::from_secs(30),
            ping_interval: Duration::from_secs(60),
            ping_timeout: Duration::from_secs(30),
            memory_limit_bytes: 200 << 20,
            recycle_memory_bytes: None,
            recycle_growth_bytes: None,
            backoff_min: Duration::from_millis(20),
            backoff_max: Duration::from_millis(200),
        };
        let official = ReplayConfig {
            program: self.official.program.clone(),
            program_sha256: self.official.sha256(),
            toolchain,
            preload: vec!["Init".into()],
            proofs_per_process: std::num::NonZeroU32::new(100).unwrap(),
            limits,
        };
        let official = Arc::new(ReplayPool::start(official, base, &staging).unwrap());
        let reviewer = FinalReviewer::new_official_only(
            ReviewerConfig {
                environment_id: "env-v1".into(),
                samples: dir.join("samples"),
            },
            self.compiler.clone(),
            official.clone(),
            staging,
            alert(self.metrics.clone()),
        );
        let kernels = CentralKernels {
            reviewer: Arc::new(reviewer),
            sieve: None,
            official,
            threads,
        };
        self.review.attach("env-v1", kernels).unwrap();
    }

    pub(super) fn wait_ready(&self) {
        // pass() only reports certificates waiting on a starting pool. These
        // tests wait before enqueueing, when even a cold pool has no work.
        let start = Instant::now();
        loop {
            let ready = lock(&self.review.attached)
                .as_ref()
                .and_then(|attached| attached.get("env-v1"))
                .expect("attach the test environment before waiting")
                .ready();
            if ready {
                return;
            }
            assert!(
                start.elapsed() < Duration::from_secs(30),
                "kernels never ready"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}
