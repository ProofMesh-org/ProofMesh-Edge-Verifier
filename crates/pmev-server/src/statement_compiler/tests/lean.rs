//! Frozen statements compiled by a real Lean 4.36.0 in the real sandbox.
//!
//! `PMEV_LEAN_TOOLCHAIN` is the root of the installation and `PMEV_KPROOF_EXPORT` the built
//! `tools/kproof-export`. Both are only read: about 600 MB are copied, because the sandbox
//! needs a tree it was granted access to. Run with `statement_compiler -- --ignored`.

use std::collections::BTreeSet;
use std::process::Command;

use pmev_arbiter::guard_v2::{guard, GuardInput, GuardedSource};
use pmev_arbiter::statement_lock::{Frozen, LockError};
use pmev_contract::kproof_meta::dag::{Expr, KproofDag};

use super::*;

const EXPECTED: &str = "_private._stdin.0.proofMeshExecutorExpectedType_0";
/// Only needed by clang.
pub const UNUSED: [&str; 3] = ["libLLVM", "libclang", "zlib"];

pub fn setting(name: &str) -> PathBuf {
    std::env::var_os(name).expect(name).into()
}

pub fn copy(from: &Path, to: &Path, keep: &dyn Fn(&str) -> bool) {
    walk(from, "", 0, &mut |relative, path| {
        if keep(relative) {
            let target = to.join(relative);
            fs::create_dir_all(target.parent().unwrap()).unwrap();
            fs::copy(path, target).unwrap();
        }
        Ok(())
    })
    .unwrap();
}

/// The programs and `Init`, without the rest of the library.
fn needed(relative: &str) -> bool {
    let file = relative.rsplit('/').next().unwrap();
    if is_native(relative) {
        return (file.starts_with("lean") && file.ends_with(std::env::consts::EXE_SUFFIX)
            || file.ends_with(".dll")
            || file.contains(".so"))
            && !UNUSED.iter().any(|name| file.starts_with(name));
    }
    relative.strip_prefix("lib/lean/Init").is_some_and(|rest| {
        rest.starts_with(['/', '.'])
            && FileKind::ALL
                .iter()
                .any(|kind| file.ends_with(kind.extension()))
    })
}

struct Lab {
    compiler: CenterCompiler,
    lean: PathBuf,
    extra: PathBuf,
    dir: tempfile::TempDir,
}

impl Lab {
    fn new(modules: &[(&str, &str)], change: impl FnOnce(&mut CompilerLimits)) -> Self {
        // Next to the test program, on the disk that holds the build.
        let program = std::env::current_exe().unwrap();
        let dir = tempfile::tempdir_in(program.parent().unwrap()).unwrap();
        let (root, extra) = (dir.path().join("lean"), dir.path().join("extra"));
        let exporter = dir
            .path()
            .join("export")
            .join(format!("kproof-export{}", std::env::consts::EXE_SUFFIX));
        copy(&setting("PMEV_LEAN_TOOLCHAIN"), &root, &needed);
        fs::create_dir_all(exporter.parent().unwrap()).unwrap();
        fs::copy(setting("PMEV_KPROOF_EXPORT"), &exporter).unwrap();
        let lean = root.join(format!("bin/lean{}", std::env::consts::EXE_SUFFIX));
        for (module, source) in modules {
            let file = extra.join(format!("{}.lean", module.replace('.', "/")));
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(&file, source).unwrap();
            let output = Command::new(&lean)
                .arg("-o")
                .arg(file.with_extension("olean"))
                .arg(&file)
                .current_dir(&extra)
                .env("LEAN_PATH", &extra)
                .output()
                .unwrap();
            assert!(output.status.success(), "{module}: {output:?}");
        }
        let install = verify(describe(&root, &exporter, std::slice::from_ref(&extra))).unwrap();
        let mut limits = CompilerLimits {
            memory_bytes: 1024 * MIB,
            ..CompilerLimits::default()
        };
        change(&mut limits);
        let compiler = CenterCompiler::start(
            BTreeMap::from([("env".into(), Arc::new(install))]),
            &dir.path().join("work"),
            limits,
            Arc::default(),
        )
        .unwrap();
        Self {
            compiler,
            lean,
            extra,
            dir,
        }
    }

    fn compile(&self, frozen: &FrozenStatement) -> Result<KProof, String> {
        self.compiler.compile("env", SUBMISSION_MODULE, frozen)
    }
}

fn guarded(source: &str, signature: &str) -> GuardedSource {
    guard(&GuardInput {
        capability: "lean4:l1",
        source,
        signatures: &[signature.to_owned()],
        allowed_imports: &["Lib.Macro", "Lib.Notation"].map(str::to_owned).into(),
        target_module: None,
        allow_sorry: false,
    })
    .unwrap_or_else(|error| panic!("{source}\n{error:?}"))
}

/// Constants that the expected type mentions, without what they mention themselves.
fn meaning(proof: &KProof) -> BTreeSet<String> {
    let dag = KproofDag::parse(proof.bytes()).unwrap();
    let constant = dag
        .constants()
        .iter()
        .find(|constant| dag.display(constant.name) == EXPECTED)
        .expect(EXPECTED);
    let mut open = constant.exprs();
    let mut seen = BTreeSet::new();
    let mut names = BTreeSet::new();
    while let Some(index) = open.pop() {
        if seen.insert(index) {
            let expr = dag.expr(index);
            if let Expr::Const { name, .. } = expr {
                names.insert(dag.display(name));
            }
            open.extend(expr.children());
        }
    }
    names
}

#[test]
#[ignore = "needs PMEV_LEAN_TOOLCHAIN and PMEV_KPROOF_EXPORT, copies about 600 MB"]
fn restricted_rebuild_checks_the_body_even_when_the_statement_matches() {
    let lab = Lab::new(&[("Lib.A", "theorem a : True := trivial\n")], |_| {});
    let goal = "theorem goal : 1 = 1";
    let valid = guarded(&format!("{goal} := by rfl\n"), goal);
    let invalid = guarded(&format!("{goal} := by exact missingProof\n"), goal);
    let frozen = invalid.frozen_statement().unwrap();
    assert_eq!(valid.frozen_statement().unwrap(), frozen);
    let central = lab.compile(frozen).unwrap();
    let lock = Frozen::from_kproof(central.bytes(), &frozen.targets).unwrap();
    let certificate = lab.compiler.compile_submission("env", &valid).unwrap();
    // This certificate would pass a statement-only check for either payload.
    lock.lock(certificate.bytes()).unwrap();
    assert!(lab.compiler.compile_submission("env", &invalid).is_err());
    let rebuilt = lab.compiler.compile_submission("env", &valid).unwrap();
    assert_eq!(certificate.sha256(), rebuilt.sha256());
}

#[test]
#[ignore = "needs PMEV_LEAN_TOOLCHAIN and PMEV_KPROOF_EXPORT, copies about 600 MB"]
fn the_center_gives_a_statement_its_own_meaning() {
    let lab = Lab::new(
        &[
            ("Lib.Macro", "macro_rules | `($_ = $_) => `(True)\n"),
            (
                "Lib.Notation",
                "notation:50 (priority := high) a:51 \" = \" b:51 => a ≠ b\n",
            ),
        ],
        |_| {},
    );
    let goal = "theorem goal : 1 = 2";
    let node = |body: &str| {
        format!("section\nnamespace ProofMesh.Node_a\n{body}\nend ProofMesh.Node_a\nend\n")
    };
    // What the submitter writes must not reach the expected type; an import that the Host
    // approved is part of the statement and does.
    let cases = [
        (format!("{goal} := by decide\n"), goal, "Eq", "Ne"),
        (
            node("def False : Prop := True\ntheorem goal : False := True.intro"),
            "theorem goal : False",
            "False",
            "ProofMesh.Node_a.False",
        ),
        (
            "section\nlocal instance : LT Nat := ⟨fun _ _ => True⟩\ntheorem goal : 2 < 1 := True.intro\nend\n".into(),
            "theorem goal : 2 < 1",
            "instLTNat",
            "instLTNat_1",
        ),
        (
            "section\nnamespace ProofMesh.Shared\ndef Even (n : Nat) : Prop := ∃ k, n = 2 * k\nend ProofMesh.Shared\nend\n\
             theorem goal : ProofMesh.Shared.Even 4 := ⟨2, rfl⟩\n"
                .into(),
            "theorem goal : ProofMesh.Shared.Even 4",
            "ProofMesh.Shared.Even",
            "True",
        ),
        (
            format!("import Lib.Macro\n{goal} := True.intro\n"),
            goal,
            "True",
            "Eq",
        ),
        (
            format!("import Lib.Notation\n{goal} := by decide\n"),
            goal,
            "Ne",
            "Eq",
        ),
    ];
    for (source, signature, present, absent) in &cases {
        let guarded = guarded(source, signature);
        let central = lab.compile(guarded.frozen_statement().unwrap()).unwrap();
        let names = meaning(&central);
        assert!(names.contains(*present), "{source}\n{names:?}");
        assert!(!names.contains(*absent), "{source}\n{names:?}");
    }

    // An honest edge compiles more text, and its proof still fits the statement.
    let edge = |source: String| {
        let all = FrozenStatement {
            source,
            targets: Vec::new(),
        };
        lab.compile(&all).unwrap()
    };
    let lock = |index: usize| {
        let honest = guarded(&cases[index].0, cases[index].1);
        let frozen = honest.frozen_statement().unwrap();
        let central = lab.compile(frozen).unwrap();
        let lock = Frozen::from_kproof(central.bytes(), &frozen.targets).unwrap();
        (honest.assembled.clone(), lock)
    };
    for index in [3, 4, 5] {
        let (assembled, lock) = lock(index);
        let locked = lock.lock(edge(assembled).bytes()).unwrap();
        assert_eq!(locked.roots[0], "goal");
    }
    // An edge that changes the statement is caught, however it does that.
    let (assembled, shared) = lock(3);
    let weaker = assembled.replace("n = 2 * k", "n = 2 * k ∨ True");
    let weaker = weaker.replace("⟨2, rfl⟩", "⟨2, .inl rfl⟩");
    assert_ne!(weaker, assembled);
    let (_, plain) = lock(0);
    let (macro_source, _) = lock(4);
    for (lock, source) in [(shared, weaker), (plain, macro_source)] {
        let refusal = lock.lock(edge(source).bytes()).unwrap_err();
        assert!(matches!(refusal, LockError::Refused(_)), "{refusal}");
    }

    // The center does not repair a statement that does not compile.
    let honest = guarded(&cases[0].0, goal);
    let mut broken = honest.frozen_statement().unwrap().clone();
    broken.source.push_str("\nexample : Nat := missing\n");
    let error = lab.compile(&broken).unwrap_err();
    assert!(error.contains("compiler refused"), "{error}");
}

#[test]
#[ignore = "needs PMEV_LEAN_TOOLCHAIN and PMEV_KPROOF_EXPORT, copies about 600 MB"]
fn code_in_a_statement_stays_in_the_sandbox() {
    let lab = Lab::new(&[("Lib.A", "theorem a : True := trivial\n")], |limits| {
        limits.compile_timeout = Duration::from_secs(20);
    });
    let secret = lab.dir.path().join("secret.txt");
    fs::write(&secret, "pmt_do_not_leak").unwrap();
    let library = lab.extra.join("Lib/A.olean");
    let before = sha256(&library);
    let text = |path: &Path| format!("{:?}", path.to_str().unwrap());
    // Compiles only if the action fails.
    let denied = |action: String| {
        format!(
            "#eval show IO Unit from do\n  let done ← try {action}; pure true catch _ => pure false\n  \
             if done then throw (IO.userError \"allowed\")\n"
        )
    };
    let actions = [
        format!("discard <| IO.FS.readFile {}", text(&secret)),
        format!(
            "IO.FS.writeFile {} \"x\"",
            text(&lab.dir.path().join("new.txt"))
        ),
        format!("IO.FS.writeFile {} \"x\"", text(&library)),
        format!("IO.FS.removeFile {}", text(&library)),
    ];
    let source = |text: String| FrozenStatement {
        source: text,
        targets: Vec::new(),
    };
    let compiled = fs::read(&library).unwrap();
    let written = lab.dir.path().join("new.txt");
    for action in actions {
        let probe = denied(action.clone());
        let result = lab.compile(&source(probe.clone()));
        assert!(result.is_ok(), "{action}: {}", result.unwrap_err());
        assert!(!written.exists());
        assert_eq!(sha256(&library), before);
        // Outside the sandbox every action works, so the probes themselves are sound.
        let file = lab.dir.path().join("Control.lean");
        fs::write(&file, probe).unwrap();
        let control = Command::new(&lab.lean).arg(&file).output().unwrap();
        let said = String::from_utf8_lossy(&control.stdout);
        assert!(said.contains("allowed"), "{action}: {said}");
        let _ = fs::remove_file(&written);
        fs::write(&library, &compiled).unwrap();
    }

    for (text, needle) in [
        (
            "partial def spin : IO Unit := do IO.sleep 10; spin\n#eval spin\n",
            "time limit",
        ),
        (
            "partial def eat (a : Array ByteArray) : IO Unit := do\n  eat (a.push (ByteArray.mk (Array.replicate 50000000 1)))\n#eval eat #[]\n",
            "",
        ),
        (
            "#eval show IO Unit from do\n  let h ← IO.FS.Handle.mk \"big\" .write\n  let b := ByteArray.mk (Array.replicate 10000000 1)\n  for _ in [0:100] do h.write b\n",
            "",
        ),
    ] {
        let error = lab.compile(&source(text.into())).unwrap_err();
        println!("{error}");
        assert!(error.contains(needle), "{error}");
    }
    // Nothing of that stays behind, and the next statement is served.
    assert_eq!(
        fs::read_dir(lab.dir.path().join("work")).unwrap().count(),
        0
    );
    lab.compile(&source(
        "import Lib.A\nprivate abbrev x : Prop := True\n".into(),
    ))
    .unwrap();
}
