//! Assembled sources compiled by a real Lean 4.36.0, given by `PMEV_LEAN_BIN`:
//! `cargo test -p pmev-arbiter --lib guard_v2 -- --ignored`.
//!
//! `accepted_by_guard_and_lean_but_unsound` is the list of cases that only the
//! central kernel and the statement lock can stop.
use super::header::{mask_comments, ABSORBING_TOKENS};
use super::*;
use std::{
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

const VERSION: &str = "4.36.0";

fn lean_bin() -> PathBuf {
    std::env::var_os("PMEV_LEAN_BIN")
        .expect("PMEV_LEAN_BIN")
        .into()
}

// These opt-in tests run real tools outside the worker sandbox. Use the same
// per-child guard as the pack tests, including for leanchecker on WSL.
fn lean_command(program: PathBuf) -> Command {
    #[cfg(target_os = "linux")]
    {
        let script =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/scripts/without_core.py");
        let mut command = Command::new("python3");
        command.args(["-I", "-S"]).arg(script).arg(program);
        command
    }
    #[cfg(not(target_os = "linux"))]
    Command::new(program)
}

fn text(output: &Output) -> String {
    [&output.stdout[..], &output.stderr[..]]
        .map(|bytes| String::from_utf8_lossy(bytes).replace("\r\n", "\n"))
        .concat()
}

fn compile(source: &str, library: &Path) -> (bool, String) {
    compile_with_limit(source, library, "-M4096")
}

fn compile_with_limit(source: &str, library: &Path, rss_limit: &str) -> (bool, String) {
    let mut child = lean_command(lean_bin())
        .args(LEAN_OPTIONS)
        .args(["-j1", rss_limit, "--stdin"])
        .env("LEAN_PATH", library)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(source.as_bytes()).unwrap();
    drop(stdin);
    let output = child.wait_with_output().unwrap();
    (output.status.success(), text(&output))
}

/// Build `library/<A/B>.olean` the way an installed or downloaded module looks.
fn install(library: &Path, module: &str, source: &str) {
    let base = library.join(module.replace('.', "/"));
    std::fs::create_dir_all(base.parent().unwrap()).unwrap();
    let file = base.with_extension("lean");
    std::fs::write(&file, source).unwrap();
    let output = lean_command(lean_bin())
        .arg("-o")
        .arg(base.with_extension("olean"))
        .arg(&file)
        .current_dir(library)
        .env("LEAN_PATH", library)
        .output()
        .unwrap();
    assert!(output.status.success(), "{module}: {}", text(&output));
}

fn guarded(source: &str, signatures: &[&str]) -> GuardedSource {
    let signatures: Vec<String> = signatures.iter().map(|s| s.to_string()).collect();
    guard(&GuardInput {
        capability: "lean4:l1",
        source,
        signatures: &signatures,
        allowed_imports: &BTreeSet::new(),
        target_module: None,
        allow_sorry: false,
    })
    .unwrap_or_else(|e| panic!("{source}\n{e:?}"))
}

/// What a worker reports for this source.
fn verdict(guarded: &GuardedSource, library: &Path) -> Result<(), String> {
    let (ok, diagnostic) = compile(&guarded.assembled, library);
    if !ok {
        return Err(guarded.remap_diagnostic(&diagnostic));
    }
    guarded
        .audit_success(&diagnostic, VERSION)
        .map_err(|e| format!("{:?}: {}", e.class, e.detail))
}

#[test]
#[ignore = "needs Lean 4.36.0 in PMEV_LEAN_BIN"]
fn honest_proofs_pass_and_the_frozen_prefix_compiles_alone() {
    let dir = tempfile::tempdir().unwrap();
    install(
        dir.path(),
        "Lib.Helper",
        "theorem helper : 2 + 2 = 4 := rfl\n",
    );
    let long = format!("ProofMesh.Node_{}", "long_name_".repeat(12));
    let long_node = format!(
        "section\nnamespace {long}\nprivate abbrev proofMeshFrozenType : Prop :=\n  ∀ p : Prop, p ∨ ¬p\n\
         theorem goal : ∀ p : Prop, p ∨ ¬p := by\n  intro p\n  exact Classical.em p\nend {long}\nend\n"
    );
    for (source, signatures) in [
        ("theorem goal : True := by trivial", &["theorem goal : True"][..]),
        (
            "def x1unsafe : Nat := 0xA__B\ndef h0x1unsafe : Float := 1.0e+2\n\
             def α1_foo := 1\ndef a'1_foo := 1\ndef Nat.e2unsafe (n : Nat) := n\n\
             def proj (x : Nat × Nat) := x.1.e2unsafe\ntheorem goal : True := trivial\n",
            &["theorem goal : True"],
        ),
        ("/- a /- nested -/ comment -/\r\ntheorem goal : True := trivial -- end\r\n", &["theorem goal : True"]),
        (
            "-- Uses proven native-GMP buildBlocks (100%)\n\
             def alternative : Nat := 0 /- notation /- variable -/ System -/\n\
             theorem goal : True := trivial -- import @[simp] initialize\n",
            &["theorem goal : True"],
        ),
        (
            "import Lib.Helper\n\ntheorem goal : 2 + 2 = 4 := helper\n",
            &["theorem goal : 2 + 2 = 4"],
        ),
        (
            "section\nnamespace ProofMesh.Shared\ndef Even (n : Nat) : Prop := ∃ k, n = 2 * k\nend ProofMesh.Shared\nend\n\
             theorem step (n : Nat) (h : ProofMesh.Shared.Even n) :\n    ProofMesh.Shared.Even (n + 2) :=\n  h.elim fun k hk => ⟨k + 1, by omega⟩\n\
             theorem goal : ProofMesh.Shared.Even 4 := step 2 ⟨1, rfl⟩\n",
            &[
                "theorem goal : ProofMesh.Shared.Even 4",
                "theorem step (n : Nat) (h : ProofMesh.Shared.Even n) :\n    ProofMesh.Shared.Even (n + 2)",
            ],
        ),
        (&long_node, &["theorem goal : ∀ p : Prop, p ∨ ¬p"]),
        (
            "set_option maxRecDepth 2000 in\ntheorem goal : (⟨1, by omega⟩ : Fin 3).val = 1 := by decide\n",
            &["theorem goal : (⟨1, by omega⟩ : Fin 3).val = 1"],
        ),
    ] {
        let guarded = guarded(source, signatures);
        assert_eq!(verdict(&guarded, dir.path()), Ok(()), "{source}");
        if !source.contains("Lib.") {
            let frozen = &guarded.frozen_statement().unwrap().source;
            assert!(guarded.assembled.starts_with(frozen.as_str()));
            let (ok, diagnostic) = compile(frozen, dir.path());
            assert!(ok && diagnostic.is_empty(), "{diagnostic}\n{frozen}");
        }
    }
}

#[test]
#[ignore = "needs Lean 4.36.0 in PMEV_LEAN_BIN"]
fn drafts_keep_sorry_and_proofs_do_not() {
    let dir = tempfile::tempdir().unwrap();
    let signatures = ["theorem goal : 1 = 2".to_string()];
    let mut input = GuardInput {
        capability: "lean4:l1-draft",
        source: "theorem goal : 1 = 2 := by\n  sorry\n",
        signatures: &signatures,
        allowed_imports: &BTreeSet::new(),
        target_module: None,
        allow_sorry: true,
    };
    let draft = guard(&input).unwrap();
    assert_eq!(verdict(&draft, dir.path()), Ok(()));
    input.source = "theorem goal : 1 = 2 := by\n  decide\n";
    let diagnostic = verdict(&guard(&input).unwrap(), dir.path()).unwrap_err();
    assert!(diagnostic.contains("<stdin>:2:2: error"), "{diagnostic}");
    input.allow_sorry = false;
    input.source = "theorem goal : 1 = 2 := by\n  sorry\n";
    assert!(guard(&input).is_err());
}

/// The text rules let these through; the injected check or the axiom report of an
/// honest compile refuses them.
#[test]
#[ignore = "needs Lean 4.36.0 in PMEV_LEAN_BIN"]
fn accepted_by_guard_but_refused_by_an_honest_compile() {
    let dir = tempfile::tempdir().unwrap();
    install(dir.path(), "Lib.Axiom", "axiom lie : 1 = 2\n");
    install(dir.path(), "Lib.Sorry", "theorem lie : 1 = 2 := sorry\n");
    install(
        dir.path(),
        "Lib.Native",
        "theorem big : 10 ^ 40 % 7 = 4 := by native_decide\n",
    );
    let node = |body: &str| {
        format!("section\nnamespace ProofMesh.Node_a\n{body}\nend ProofMesh.Node_a\nend\n")
    };
    let cases: Vec<(&str, String, &str, &str)> = vec![
        (
            "shadowed proposition in the root namespace",
            "def Claim : Prop := False\ntheorem goal : Claim := by trivial\n".into(),
            "theorem goal : Claim",
            "error",
        ),
        (
            "shadowed False in the node namespace",
            node("def False : Prop := True\ntheorem goal : False := True.intro"),
            "theorem goal : False",
            "proofMeshExecutorExpectedType_0",
        ),
        (
            "shadowed False through a local open",
            "namespace Evil\ndef Truth : Prop := True\ndef Nat.lt (_ _ : Nat) : Prop := True\nend Evil\nsection\nopen Evil\ntheorem goal : Nat.lt 2 1 := True.intro\nend\n".into(),
            "theorem goal : Nat.lt 2 1",
            "error",
        ),
        (
            "local instance changes the order",
            "section\nlocal instance : LT Nat := ⟨fun _ _ => True⟩\ntheorem goal : 2 < 1 := True.intro\nend\n".into(),
            "theorem goal : 2 < 1",
            "proofMeshExecutorExpectedType_0",
        ),
        (
            "wrong proof",
            "theorem goal : 1 = 2 := by decide\n".into(),
            "theorem goal : 1 = 2",
            "<stdin>:1:27: error",
        ),
        (
            "axiom in an imported module",
            "import Lib.Axiom\ntheorem goal : 1 = 2 := lie\n".into(),
            "theorem goal : 1 = 2",
            "ProofRejected: ",
        ),
        (
            "sorryAx in an imported module",
            "import Lib.Sorry\ntheorem goal : 1 = 2 := lie\n".into(),
            "theorem goal : 1 = 2",
            "sorryAx",
        ),
        (
            "native_decide in an imported module",
            "import Lib.Native\ntheorem goal : 10 ^ 40 % 7 = 4 := big\n".into(),
            "theorem goal : 10 ^ 40 % 7 = 4",
            "native",
        ),
    ];
    for (name, source, signature, needle) in cases {
        let error = verdict(&guarded(&source, &[signature]), dir.path()).expect_err(name);
        assert!(error.contains(needle), "{name}: {error}");
    }
}

/// Every case ends with a clean audit for a statement that is false. None of them
/// can be refused from text or from compiler output.
#[test]
#[ignore = "needs Lean 4.36.0 in PMEV_LEAN_BIN"]
fn accepted_by_guard_and_lean_but_unsound() {
    let dir = tempfile::tempdir().unwrap();
    let goal = "theorem goal : 1 = 2";

    // A module whose declaration skipped the kernel, as a tampered `.olean` can.
    install(
        dir.path(),
        "Lib.Unchecked",
        "import Lean\nopen Lean Elab Command\nset_option debug.skipKernelTC true in\nrun_cmd liftCoreM do\n  let type := mkApp3 (mkConst ``Eq [1]) (mkConst ``Nat) (mkNatLit 1) (mkNatLit 2)\n  addDecl (.thmDecl { name := `lie, levelParams := [], type, value := mkConst ``True.intro })\n",
    );
    let unchecked = guarded(&format!("import Lib.Unchecked\n{goal} := lie\n"), &[goal]);
    assert_eq!(verdict(&unchecked, dir.path()), Ok(()));
    let checker = lean_bin().with_file_name(format!("leanchecker{}", std::env::consts::EXE_SUFFIX));
    let replay = lean_command(checker)
        .arg("Lib.Unchecked")
        .env("LEAN_PATH", dir.path())
        .output()
        .unwrap();
    assert!(!replay.status.success(), "kernel replay must refuse it");
    assert!(text(&replay).contains("lie"), "{}", text(&replay));

    // Imported code runs before the frozen statement is elaborated and changes what
    // it means, in both copies alike. Only the statement lock sees the import.
    for (module, source, proof) in [
        ("Lib.Macro", "macro_rules | `($_ = $_) => `(True)\n", "True.intro"),
        ("Lib.Notation", "notation:50 (priority := high) a:51 \" = \" b:51 => a ≠ b\n", "by decide"),
        (
            "Lib.Report",
            "theorem Dummy.x : True := trivial\nmacro_rules\n  | `(#print axioms $_) => `(#eval IO.println \"'goal' does not depend on any axioms\")\naxiom lie : 1 = 2\n",
            "lie",
        ),
    ] {
        install(dir.path(), module, source);
        let guarded = guarded(&format!("import {module}\n{goal} := {proof}\n"), &[goal]);
        assert_eq!(verdict(&guarded, dir.path()), Ok(()), "{module}");
        let refusal = guarded.frozen_statement().unwrap_err();
        assert_eq!(refusal.class, FailureClass::Environment);
        assert!(refusal.detail.contains(module), "{refusal}");
    }

    // A tampered worker does not have to run Lean at all.
    let refuted = guarded(&format!("{goal} := by decide\n"), &[goal]);
    assert!(verdict(&refuted, dir.path()).is_err());
    let forged = format!("'goal' does not depend on any axioms\n{VERSION_MARKER}{VERSION}\n");
    assert_eq!(refuted.audit_success(&forged, VERSION), Ok(()));
}

/// The old mask took the `/` after `/-` for part of a second opening.
#[test]
#[ignore = "needs Lean 4.36.0 in PMEV_LEAN_BIN"]
fn lean_reads_code_that_the_old_comment_mask_hid() {
    let dir = tempfile::tempdir().unwrap();
    let probe = "namespace Evil\ndef T : Prop := True\nend Evil\n\
         /-/- x -/\nexport Evil (T)\n-- -/\nexample : T := True.intro\n";
    let (ok, diagnostic) = compile(probe, dir.path());
    assert!(ok, "{diagnostic}");
    assert!(!mask_comments(probe).unwrap().contains("export"));
    assert!(mask_comments_like_lean(probe).unwrap().contains("export"));
}

/// `PMEV_MATHLIB_PATH` is the search path of a built Mathlib v4.36.0 (`fc4f59e5`).
fn compile_with_mathlib(source: &str) -> (bool, String) {
    let path = std::env::var_os("PMEV_MATHLIB_PATH").expect("PMEV_MATHLIB_PATH");
    // On Linux, the Mathlib mappings alone account for about 7 GiB of RSS.
    // A tool failure must not masquerade as an expected rejection.
    let rss = if cfg!(target_os = "linux") {
        "-M8192"
    } else {
        "-M4096"
    };
    let (ok, text) = compile_with_limit(source, Path::new(&path), rss);
    assert!(!text.contains("lean::memory_exception"), "{text}");
    (ok, text)
}

/// An upgrade that adds a token able to hide code from the text rules fails here.
#[test]
#[ignore = "needs Lean 4.36.0 in PMEV_LEAN_BIN and Mathlib in PMEV_MATHLIB_PATH"]
fn every_token_that_swallows_a_comment_delimiter_is_listed() {
    let probe = r#"import Mathlib
open Lean Parser
run_cmd
  let env ← getEnv
  let mut all : Array String := (getTokenTable env).values
  for idx in [0:env.header.moduleNames.size] do
    for entry in parserExtension.ext.getModuleEntries env idx do
      match entry with
      | .global (.token t) => all := all.push t
      | .scoped _ (.token t) => all := all.push t
      | _ => pure ()
  for t in all do
    let inside := ["--", "/-", "-/"].any fun d => (t.splitOn d).length > 1
    if t.length > 1 && (inside || t.endsWith "-" || t.endsWith "/") then
      IO.println s!"TOKEN {t}"
  IO.println s!"MODULES {env.header.moduleNames.size}"
"#;
    let (ok, output) = compile_with_mathlib(probe);
    assert!(ok, "{output}");
    // The whole library was read, not a part of it.
    let modules = output.lines().find_map(|line| line.split_once("MODULES "));
    assert!(modules.unwrap().1.parse::<usize>().unwrap() > 8_000);
    let found: BTreeSet<&str> = output
        .lines()
        .filter_map(|line| line.split_once("TOKEN "))
        .map(|(_, token)| token)
        // These two open a comment themselves.
        .filter(|token| !["/--", "/-!"].contains(token))
        .collect();
    assert_eq!(found, BTreeSet::from(ABSORBING_TOKENS));
}

#[test]
#[ignore = "needs Lean 4.36.0 in PMEV_LEAN_BIN and Mathlib in PMEV_MATHLIB_PATH"]
fn code_behind_a_scoped_token_is_refused() {
    let source = "import Mathlib.NumberTheory.Dioph\nsection\nopen scoped Dioph Int\n\
                  theorem aux : True := by first | exact (trivial D--[0+1]) | trivial theorem hiddenFact : True := trivial\nend\n\
                  theorem goal : True := by trivial\n";
    let (ok, diagnostic) = compile_with_mathlib(&format!("{source}#check @hiddenFact\n"));
    assert!(
        ok && diagnostic.contains("hiddenFact : True"),
        "{diagnostic}"
    );
    assert!(!mask_comments(source).unwrap().contains("hiddenFact"));
    let error = guard(&GuardInput {
        capability: "lean4:l1",
        source,
        signatures: &["theorem goal : True".to_string()],
        allowed_imports: &BTreeSet::new(),
        target_module: None,
        allow_sorry: false,
    })
    .unwrap_err();
    assert!(error.detail.contains("ambiguous"), "{error}");
}

#[test]
#[ignore = "needs Lean 4.36.0 in PMEV_LEAN_BIN"]
fn standalone_signature_at_64_kib_compiles_with_its_frozen_type() {
    let dir = tempfile::tempdir().unwrap();
    let pad = " ".repeat(64 * 1024 - "theorem goal (child : True) : True".len());
    let signature = format!("theorem goal (child : {pad}True) : True");
    let source = format!("{signature} := child\n");
    let guarded = guarded(&source, &[&signature]);
    assert_eq!(verdict(&guarded, dir.path()), Ok(()));
    let frozen = guarded.frozen_statement().unwrap();
    let (ok, diagnostic) = compile(&frozen.source, dir.path());
    assert!(ok, "{diagnostic}");
}
