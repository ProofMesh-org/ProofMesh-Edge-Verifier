use super::*;
use crate::statement_compiler::{LeanInstallConfig, LibraryRoot};
use ed25519_dalek::SigningKey;
use pmev_cas::packfile::{
    sign_manifest, Codec, ExpectedPack, FileEntry, FileKind, Manifest, ModuleEntry, ModuleLayout,
    TrustRoot, TrustRootSpec, TrustStore, VerifiedManifest, BASE_NAMESPACES,
};
use pmev_contract::pm_v1::Request;
use pmev_sandbox::outcome::{Captured, ExecReport, KillReason, SandboxError, Termination};
use pmev_scheduler::stealth_canary::{forge, RandomSource, TaskSnapshot};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::fs;
use std::sync::Mutex;

const TOOLCHAIN: &str = "leanprover/lean4:v4.36.0";
const GOOD_SOURCE: &str =
    "theorem Demo.ok : 1 + 1 = 2 := by\n  have h : 1 + 1 = 2 := rfl\n  exact h\n";
const GOOD_SIG: &str = "theorem Demo.ok : 1 + 1 = 2";

fn sha256_bytes(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn sign_single_module(dir: &Path, name: &str, data: &[u8]) -> VerifiedManifest {
    let key = SigningKey::from_bytes(&[7; 32]);
    let manifest = Manifest {
        pack_id: "test-init".into(),
        toolchain: TOOLCHAIN.into(),
        epoch: 1,
        lcas_len: 4_096,
        lcas_root: blake3::hash(b"test"),
        dictionary: None,
        modules: vec![ModuleEntry {
            name: name.into(),
            layout: ModuleLayout::Plain,
            files: vec![FileEntry {
                kind: FileKind::Olean,
                codec: Codec::Raw,
                offset: 0,
                stored_len: data.len() as u64,
                raw_len: data.len() as u64,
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
    let path = dir.join(format!("{name}.olean"));
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, data).unwrap();
    TrustStore::new(root)
        .verify_manifest(&signed, &expected)
        .unwrap()
}

struct ToyInstall {
    dir: tempfile::TempDir,
    lean_rel: String,
}

impl ToyInstall {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let lean_rel = format!("bin/lean{}", std::env::consts::EXE_SUFFIX);
        let lean_path = dir.path().join("lean").join(&lean_rel);
        fs::create_dir_all(lean_path.parent().unwrap()).unwrap();
        fs::write(&lean_path, b"lean-binary-v1").unwrap();
        let exporter = dir.path().join("export").join("kproof-export");
        fs::create_dir_all(exporter.parent().unwrap()).unwrap();
        fs::write(&exporter, b"exporter-v1").unwrap();
        Self { dir, lean_rel }
    }

    fn verify_with(&self, init_bytes: &[u8]) -> Arc<LeanInstall> {
        let root = self.dir.path().join("lean");
        let lib = root.join("lib").join("lean");
        let manifest = sign_single_module(&lib, "Init", init_bytes);
        let lean_bytes = fs::read(root.join(&self.lean_rel)).unwrap();
        let exporter = self.dir.path().join("export").join("kproof-export");
        let exporter_bytes = fs::read(&exporter).unwrap();
        let config = LeanInstallConfig {
            toolchain: TOOLCHAIN.into(),
            root,
            native: BTreeMap::from([(self.lean_rel.clone(), sha256_bytes(&lean_bytes))]),
            exporter,
            exporter_sha256: sha256_bytes(&exporter_bytes),
            library: vec![LibraryRoot {
                dir: lib,
                packs: vec![manifest],
            }],
        };
        Arc::new(LeanInstall::verify(config, &AtomicBool::new(false)).unwrap())
    }
}

type Step = Box<dyn FnOnce(&ExecSpec, &Limits) -> Result<ExecReport, SandboxError> + Send>;

#[derive(Clone, Default)]
struct FakeRunner {
    steps: Arc<Mutex<VecDeque<Step>>>,
    specs: Arc<Mutex<Vec<ExecSpec>>>,
}

impl FakeRunner {
    fn push(
        &self,
        step: impl FnOnce(&ExecSpec, &Limits) -> Result<ExecReport, SandboxError> + Send + 'static,
    ) {
        self.steps.lock().unwrap().push_back(Box::new(step));
    }

    fn calls(&self) -> usize {
        self.specs.lock().unwrap().len()
    }
}

impl Runner for FakeRunner {
    fn run(
        &self,
        spec: &ExecSpec,
        limits: &Limits,
        _cancel: &AtomicBool,
    ) -> Result<ExecReport, SandboxError> {
        self.specs.lock().unwrap().push(spec.clone());
        self.steps
            .lock()
            .unwrap()
            .pop_front()
            .expect("unexpected runner call")(spec, limits)
    }
}

fn exec_report(termination: Termination, stdout: &[u8], stderr: &[u8]) -> ExecReport {
    ExecReport {
        termination,
        stdout: Captured {
            bytes: stdout.to_vec(),
            truncated: false,
        },
        stderr: Captured {
            bytes: stderr.to_vec(),
            truncated: false,
        },
        outputs: Vec::new(),
        wall_time: Duration::from_millis(5),
        memory_limit_bytes: 4096 * MIB,
        peak_memory_bytes: 32 * MIB,
        process_limit_hits: 0,
        scratch_exhausted: false,
    }
}

fn task(source: &str, signatures: &[&str]) -> EdgeTask {
    EdgeTask {
        request: Request {
            schema_version: 1,
            request_id: "pmjob-0123456789abcdef".into(),
            project_id: "project-1".into(),
            bench_id: "lean4".into(),
            manifest_version: "m1".into(),
            work_id: "work-1".into(),
            work_version: 1,
            delivery_id: "vj_0123456789abcdef".into(),
            capability: "lean4:l1".into(),
            environment_id: "env-v1".into(),
            content_sha256: sha256_bytes(source.as_bytes()),
        },
        source: source.into(),
        signatures: signatures.iter().map(|s| (*s).to_owned()).collect(),
        allowed_imports: None,
        required_modules: Default::default(),
        target_module: None,
        allow_sorry: false,
    }
}

// Keep all checker cases under canary_checker::tests.
include!("verdicts.rs");
include!("infrastructure.rs");
