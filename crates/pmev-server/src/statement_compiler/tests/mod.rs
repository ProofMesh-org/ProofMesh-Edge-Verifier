use std::collections::VecDeque;

use ed25519_dalek::SigningKey;
use pmev_arbiter::guard_v2::FrozenTarget;
use pmev_cas::packfile::{
    sign_manifest, Codec, ExpectedPack, FileEntry, Manifest, ModuleEntry, ModuleLayout, TrustRoot,
    TrustRootSpec, TrustStore, BASE_NAMESPACES,
};
use pmev_sandbox::outcome::Captured;

use super::*;

mod compilation;
mod headers;
mod installations;
mod lean;
mod mathlib;

const TOOLCHAIN: &str = "leanprover/lean4:v4.36.0";
/// `theorem t : 1 = 2`, which only looks like a finished export.
const EXPORT: &[u8] = include_bytes!("export.kproof.bin");

// ------------------------------------------------------------------ installations

/// Describes every module below `dir` in manifests signed with a throwaway key.
fn sign_tree(dir: &Path) -> Vec<VerifiedManifest> {
    let mut names = Vec::new();
    walk(dir, "", 0, &mut |relative, _| {
        if let Some(name) = relative.strip_suffix(".olean") {
            names.push(name.to_owned());
        }
        Ok(())
    })
    .unwrap();
    names.sort();
    let mut packs = Vec::new();
    let mut modules = Vec::new();
    let mut offset = 0u64;
    for name in names {
        // A pack holds at most 512 MiB.
        if offset > 350 * MIB {
            packs.push(sign(std::mem::take(&mut modules), offset, packs.len()));
            offset = 0;
        }
        let mut files = Vec::new();
        for kind in FileKind::ALL {
            let Ok(data) = fs::read(dir.join(format!("{name}{}", kind.extension()))) else {
                continue;
            };
            files.push(FileEntry {
                kind,
                codec: Codec::Raw,
                offset,
                stored_len: data.len() as u64,
                raw_len: data.len() as u64,
                hash: blake3::hash(&data),
                target_base_addr: 0x10_0000_0000 + offset * 16,
            });
            offset += (data.len() as u64).next_multiple_of(4096);
        }
        let sidecars = files.iter().any(|file| file.kind == FileKind::OleanServer);
        modules.push(ModuleEntry {
            name: name.replace('/', "."),
            layout: if sidecars {
                ModuleLayout::WithSidecars
            } else {
                ModuleLayout::Plain
            },
            files,
        });
    }
    packs.push(sign(modules, offset, packs.len()));
    packs
}

fn sign(modules: Vec<ModuleEntry>, len: u64, index: usize) -> VerifiedManifest {
    let key = SigningKey::from_bytes(&[7; 32]);
    let manifest = Manifest {
        pack_id: format!("test-{index}"),
        toolchain: TOOLCHAIN.into(),
        epoch: 1,
        lcas_len: len,
        lcas_root: blake3::hash(b"not transferred here"),
        dictionary: None,
        modules,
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
        lcas_len: len,
        toolchain: TOOLCHAIN,
        modules: &[],
    };
    TrustStore::new(root)
        .verify_manifest(&signed, &expected)
        .unwrap()
}

fn sha256(path: &Path) -> String {
    hex::encode(Sha256::digest(fs::read(path).unwrap()))
}

/// Lists what is there now, as a release would.
fn describe(root: &Path, exporter: &Path, extra: &[PathBuf]) -> LeanInstallConfig {
    let mut native = BTreeMap::new();
    walk(root, "", 0, &mut |relative, path| {
        if is_native(relative) {
            native.insert(relative.to_owned(), sha256(path));
        }
        Ok(())
    })
    .unwrap();
    let library = [root.join("lib").join("lean")]
        .iter()
        .chain(extra)
        .map(|dir| LibraryRoot {
            dir: dir.clone(),
            packs: sign_tree(dir),
        })
        .collect();
    LeanInstallConfig {
        toolchain: TOOLCHAIN.into(),
        root: root.to_owned(),
        native,
        exporter: exporter.to_owned(),
        exporter_sha256: sha256(exporter),
        library,
    }
}

/// Files that look like an installation. Nothing here can run.
struct Toy {
    dir: tempfile::TempDir,
    lean: String,
}

impl Toy {
    fn new() -> Self {
        let toy = Self {
            dir: tempfile::tempdir().unwrap(),
            lean: format!("bin/lean{}", std::env::consts::EXE_SUFFIX),
        };
        toy.write(&format!("lean/{}", toy.lean), "lean");
        toy.write("lean/lib/helper.dll", "native");
        toy.write("lean/lib/lean/Init.olean", "init");
        toy.write("lean/lib/lean/Init/Core.olean", "core");
        toy.write("lean/lib/lean/Init/Core.ir", "core code");
        toy.write("extra/Lib/A.olean", "a");
        toy.write("export/kproof-export", "exporter");
        toy
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.dir.path().join(relative)
    }

    fn write(&self, relative: &str, text: &str) {
        let path = self.path(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    fn config(&self) -> LeanInstallConfig {
        describe(
            &self.path("lean"),
            &self.path("export/kproof-export"),
            &[self.path("extra")],
        )
    }

    fn install(&self) -> Arc<LeanInstall> {
        Arc::new(verify(self.config()).unwrap())
    }
}

fn verify(config: LeanInstallConfig) -> Result<LeanInstall, InstallError> {
    LeanInstall::verify(config, &AtomicBool::new(false))
}

// ------------------------------------------------------------------ compiler

type Step = Box<dyn Fn(&ExecSpec, &AtomicBool) -> Result<ExecReport, SandboxError> + Send>;

/// Answers with the queued steps, then like a working toolchain.
#[derive(Clone, Default)]
struct Fake {
    steps: Arc<Mutex<VecDeque<Step>>>,
    runs: Arc<Mutex<Vec<(ExecSpec, Limits)>>>,
}

impl Fake {
    fn then(
        &self,
        step: impl Fn(&ExecSpec, &AtomicBool) -> Result<ExecReport, SandboxError> + Send + 'static,
    ) {
        self.steps.lock().unwrap().push_back(Box::new(step));
    }

    fn count(&self) -> usize {
        self.runs.lock().unwrap().len()
    }
}

impl Runner for Fake {
    fn run(
        &self,
        spec: &ExecSpec,
        limits: &Limits,
        cancel: &AtomicBool,
    ) -> Result<ExecReport, SandboxError> {
        self.runs
            .lock()
            .unwrap()
            .push((spec.clone(), limits.clone()));
        let step = self.steps.lock().unwrap().pop_front();
        match step {
            Some(step) => step(spec, cancel),
            None => wrote(
                spec,
                if spec.stdin.is_empty() {
                    EXPORT
                } else {
                    b"olean"
                },
            ),
        }
    }
}

fn report(termination: Termination, outputs: Vec<PathBuf>) -> ExecReport {
    let secret = Captured {
        bytes: b"C:/secret/path pmt_secret".to_vec(),
        truncated: false,
    };
    ExecReport {
        termination,
        stdout: secret.clone(),
        stderr: secret,
        outputs,
        wall_time: Duration::ZERO,
        memory_limit_bytes: 0,
        peak_memory_bytes: 0,
        process_limit_hits: 0,
        scratch_exhausted: false,
    }
}

fn wrote(spec: &ExecSpec, bytes: &[u8]) -> Result<ExecReport, SandboxError> {
    fs::write(spec.scratch.join(&spec.outputs[0]), bytes).unwrap();
    Ok(report(Termination::Exited(0), spec.outputs.clone()))
}

struct Bench {
    fake: Fake,
    compiler: CenterCompiler,
    toy: Toy,
}

fn bench(change: impl FnOnce(&mut CompilerLimits)) -> Bench {
    let toy = Toy::new();
    let install = toy.install();
    let mut limits = CompilerLimits::default();
    change(&mut limits);
    let fake = Fake::default();
    let compiler = CenterCompiler::with_runner(
        BTreeMap::from([("env-a".into(), install.clone()), ("env-b".into(), install)]),
        &toy.path("work"),
        limits,
        Arc::default(),
        Box::new(fake.clone()),
    )
    .unwrap();
    Bench {
        fake,
        compiler,
        toy,
    }
}

fn frozen(source: &str) -> FrozenStatement {
    FrozenStatement {
        source: source.into(),
        targets: vec![FrozenTarget {
            constant: "goal".into(),
            expected_type: "proofMeshExecutorExpectedType_0".into(),
        }],
    }
}

impl Bench {
    fn compile(&self, environment: &str, source: &str) -> Result<KProof, String> {
        self.compiler
            .compile(environment, SUBMISSION_MODULE, &frozen(source))
    }

    fn leftovers(&self) -> usize {
        fs::read_dir(self.toy.path("work")).unwrap().count()
    }
}
