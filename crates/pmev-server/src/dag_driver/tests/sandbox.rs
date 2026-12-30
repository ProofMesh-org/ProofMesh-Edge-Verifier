//! Signed toy Lean installation and deterministic sandbox runner.

use crate::dag_driver::files::sha256_hex;

use crate::statement_compiler::{LeanInstall, LeanInstallConfig, LibraryRoot, Runner};
use ed25519_dalek::SigningKey;
use pmev_arbiter::guard_v2::LEAN_OPTIONS;
use pmev_cas::packfile::{
    sign_manifest, Codec, ExpectedPack, FileEntry, FileKind, Manifest as PackManifest, ModuleEntry,
    ModuleLayout, TrustRoot, TrustRootSpec, TrustStore, VerifiedManifest, BASE_NAMESPACES,
};
use pmev_sandbox::limits::{ExecSpec, Limits, MIB};
use pmev_sandbox::outcome::{Captured, ExecReport, SandboxError, Termination};
use std::collections::{BTreeMap, VecDeque};
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const TOOLCHAIN: &str = "leanprover/lean4:v4.36.0";

fn sign_single_module(dir: &Path, name: &str, data: &[u8]) -> VerifiedManifest {
    let key = SigningKey::from_bytes(&[9; 32]);
    let manifest = PackManifest {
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

pub(super) fn toy_install() -> (tempfile::TempDir, Arc<LeanInstall>) {
    let dir = tempfile::tempdir().unwrap();
    let lean_rel = format!("bin/lean{}", std::env::consts::EXE_SUFFIX);
    let lean_path = dir.path().join("lean").join(&lean_rel);
    fs::create_dir_all(lean_path.parent().unwrap()).unwrap();
    fs::write(&lean_path, b"lean-bin").unwrap();
    let lib_dir = dir.path().join("lean").join("lib").join("lean");
    let pack = sign_single_module(&lib_dir, "Init", b"init-olean");
    let exp_dir = dir.path().join("exporter");
    fs::create_dir_all(&exp_dir).unwrap();
    let exp_path = exp_dir.join(format!("kproof-export{}", std::env::consts::EXE_SUFFIX));
    fs::write(&exp_path, b"exporter-bin").unwrap();

    let install = LeanInstall::verify(
        LeanInstallConfig {
            toolchain: TOOLCHAIN.into(),
            root: dir.path().join("lean"),
            native: BTreeMap::from([(lean_rel, sha256_hex(b"lean-bin"))]),
            exporter: exp_path,
            exporter_sha256: sha256_hex(b"exporter-bin"),
            library: vec![LibraryRoot {
                dir: lib_dir,
                packs: vec![pack],
            }],
        },
        &AtomicBool::new(false),
    )
    .unwrap();
    (dir, Arc::new(install))
}

type StepFn = Box<dyn FnMut(&ExecSpec, &Limits) -> Result<ExecReport, SandboxError> + Send>;

pub(super) struct ScriptedRunner {
    steps: Mutex<VecDeque<StepFn>>,
}

impl ScriptedRunner {
    pub(super) fn new(steps: Vec<StepFn>) -> Self {
        Self {
            steps: Mutex::new(steps.into()),
        }
    }
}

impl Runner for ScriptedRunner {
    fn run(
        &self,
        spec: &ExecSpec,
        limits: &Limits,
        _: &AtomicBool,
    ) -> Result<ExecReport, SandboxError> {
        let mut step = self
            .steps
            .lock()
            .unwrap()
            .pop_front()
            .expect("unexpected sandbox invocation");
        step(spec, limits)
    }
}

pub(super) fn report_ok(outputs: Vec<PathBuf>) -> ExecReport {
    ExecReport {
        termination: Termination::Exited(0),
        stdout: Captured::default(),
        stderr: Captured::default(),
        wall_time: Duration::from_millis(5),
        peak_memory_bytes: 1024,
        memory_limit_bytes: 64 * MIB,
        process_limit_hits: 0,
        scratch_exhausted: false,
        outputs,
    }
}

pub(super) fn assert_dag_lean_limits(
    spec: &ExecSpec,
    limits: &Limits,
    hard_mb: u64,
    linux_rss_mb: u64,
) {
    let rss = if cfg!(target_os = "linux") {
        linux_rss_mb
    } else {
        hard_mb
    };
    let flags = ["-M", &rss.to_string(), "-j", "1"].map(OsString::from);
    assert!(spec.args[LEAN_OPTIONS.len()..].starts_with(&flags));
    assert_eq!(spec.args.iter().filter(|arg| *arg == "-M").count(), 1);
    assert_eq!(limits.memory_bytes, hard_mb * MIB);
    assert_eq!(limits.swap_bytes, 0);
}
