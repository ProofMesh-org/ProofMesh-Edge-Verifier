//! Keep test entry points here so their fully qualified names remain stable.

mod closure;
mod sandbox;

use super::compiler::{KPROOF_OUT, OLEAN_OUT};
use super::files::sha256_hex;
use super::review::CLOSURE_LIMIT_DETAIL;
use super::*;
use closure::*;
use sandbox::*;

use crate::metrics::Metrics;
use crate::statement_compiler::CompilerLimits;
use pmev_arbiter::kernel_pool::{KernelFailureKind, Staging};
use pmev_contract::pm_v1::is_valid_sha256_hex;
use pmev_sandbox::limits::MIB;
use pmev_sandbox::outcome::{Captured, ExecReport, KillReason, Termination};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

#[test]
fn seal_source_generation_and_digest_verification_work_on_real_kproofs() {
    let source = generate_seal_source(
        &BTreeSet::from(["Init".into()]),
        &["Big.Defs".into()],
        &["theorem Big.A.main (t : Big.Tree) : 0 < Big.size t".into()],
    )
    .unwrap();
    assert_eq!(
        source,
        "import Big.Defs\nimport Init\naxiom Big.A.main (t : Big.Tree) : 0 < Big.size t\n"
    );

    let a_digest = digest_of_constant(SAMPLE_A, "Big.A.main");
    let verified = verify_seal_kproof(
        SAMPLE_SEAL_A,
        &BTreeMap::from([("Big.A.main".into(), a_digest.clone())]),
    )
    .unwrap();
    assert_eq!(verified.get("Big.A.main"), Some(&a_digest));

    // Mismatched type digest (`a_other_type` vs `center_a`) MUST be refused!
    let wrong_digest = digest_of_constant(SAMPLE_A_OTHER, "Big.A.main");
    let err = verify_seal_kproof(
        SAMPLE_SEAL_A,
        &BTreeMap::from([("Big.A.main".into(), wrong_digest)]),
    )
    .unwrap_err();
    assert!(matches!(err, CompileError::Inconclusive(_)), "{err}");
}

#[test]
fn arbiter_closure_reviewer_enforces_size_limit_lock_and_dual_rejection() {
    let dir = tempfile::tempdir().unwrap();
    let staging = Staging::open(&dir.path().join("staging")).unwrap();
    let metrics = Arc::new(Metrics::default());
    let compiler = Arc::new(StubCompiler {
        statement_kproof: SAMPLE_STATEMENT.to_vec(),
    });

    // 0. Real 4-module synthesis + statement lock + both kernels accept -> Passed!
    let passing = ArbiterDagClosureReviewer::with_kernels(
        ArbiterDagClosureReviewerConfig::new("env-dag", dir.path().join("samples")),
        compiler.clone(),
        Box::new(FakeClosureKernels {
            sieve: Some(FakeKernelOutcome::Accept(vec![
                "propext",
                "Classical.choice",
            ])),
            official: FakeKernelOutcome::Accept(vec![]),
        }),
        staging.clone(),
        metrics.clone(),
    );
    let verdict = passing.review_closure(root_closure_request(dir.path(), SAMPLE_A, SAMPLE_ROOT));
    match verdict {
        ClosureVerdict::Passed {
            closure_sha256,
            theorem_type_digests,
            raw_module_kproof_sha256,
        } => {
            assert!(is_valid_sha256_hex(&closure_sha256));
            assert_eq!(raw_module_kproof_sha256, sha256_hex(SAMPLE_ROOT));
            assert_eq!(
                theorem_type_digests.get("Big.Main.goal"),
                Some(&digest_of_constant(SAMPLE_ROOT, "Big.Main.goal"))
            );
        }
        other => panic!("expected Passed, got {other:?}"),
    }

    // 0a. Official-only mode (D46, sieve = None): valid 4-module closure passes, refusal -> Rejected,
    //     and sorry still fails statement lock as InvalidCertificate!
    let official_only_pass = ArbiterDagClosureReviewer::with_kernels(
        ArbiterDagClosureReviewerConfig::new("env-dag", dir.path().join("samples")),
        compiler.clone(),
        Box::new(FakeClosureKernels {
            sieve: None,
            official: FakeKernelOutcome::Accept(vec![]),
        }),
        staging.clone(),
        metrics.clone(),
    );
    assert!(matches!(
        official_only_pass.review_closure(root_closure_request(dir.path(), SAMPLE_A, SAMPLE_ROOT)),
        ClosureVerdict::Passed { .. }
    ));
    assert!(matches!(
        official_only_pass.review_closure(root_closure_request(
            dir.path(),
            SAMPLE_A_SORRY,
            SAMPLE_ROOT
        )),
        ClosureVerdict::InvalidCertificate { .. }
    ));
    let official_only_refuse = ArbiterDagClosureReviewer::with_kernels(
        ArbiterDagClosureReviewerConfig::new("env-dag", dir.path().join("samples")),
        compiler.clone(),
        Box::new(FakeClosureKernels {
            sieve: None,
            official: FakeKernelOutcome::Refuse(KernelFailureKind::ProofRejected, "invalid"),
        }),
        staging.clone(),
        metrics.clone(),
    );
    assert!(matches!(
        official_only_refuse.review_closure(root_closure_request(
            dir.path(),
            SAMPLE_A,
            SAMPLE_ROOT
        )),
        ClosureVerdict::Rejected { .. }
    ));

    // 0b. Disallowed axiom in sieve verdict MUST NOT pass!
    let bad_axiom = ArbiterDagClosureReviewer::with_kernels(
        ArbiterDagClosureReviewerConfig::new("env-dag", dir.path().join("samples")),
        compiler.clone(),
        Box::new(FakeClosureKernels {
            sieve: Some(FakeKernelOutcome::Accept(vec!["Big.A.main"])),
            official: FakeKernelOutcome::Accept(vec![]),
        }),
        staging.clone(),
        metrics.clone(),
    );
    let verdict = bad_axiom.review_closure(root_closure_request(dir.path(), SAMPLE_A, SAMPLE_ROOT));
    assert!(
        matches!(verdict, ClosureVerdict::Inconclusive { .. }),
        "{verdict:?}"
    );

    // 0c. Kernel disagreement (sieve accepts, official refuses) -> Inconclusive + alert + sample!
    let samples_dir = dir.path().join("samples-disagree");
    let disagree = ArbiterDagClosureReviewer::with_kernels(
        ArbiterDagClosureReviewerConfig::new("env-dag", samples_dir.clone()),
        compiler.clone(),
        Box::new(FakeClosureKernels {
            sieve: Some(FakeKernelOutcome::Accept(vec!["propext"])),
            official: FakeKernelOutcome::Refuse(
                KernelFailureKind::ProofRejected,
                "nested index gap",
            ),
        }),
        staging.clone(),
        metrics.clone(),
    );
    let before = metrics.kernel_disagreements.get();
    let verdict = disagree.review_closure(root_closure_request(dir.path(), SAMPLE_A, SAMPLE_ROOT));
    assert!(
        matches!(verdict, ClosureVerdict::Inconclusive { .. }),
        "{verdict:?}"
    );
    assert_eq!(metrics.kernel_disagreements.get(), before + 1);
    let saved_kproofs = fs::read_dir(&samples_dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| Path::new(&e.file_name()).extension() == Some("kproof".as_ref()))
        .count();
    assert_eq!(saved_kproofs, 1);

    // 1. Real 4-module synthesis + statement lock reaches both kernels; matching
    //    ProofRejected from both kernels produces `ClosureVerdict::Rejected`.
    let reviewer = ArbiterDagClosureReviewer::with_kernels(
        ArbiterDagClosureReviewerConfig::new("env-dag", dir.path().join("samples")),
        compiler.clone(),
        Box::new(FakeClosureKernels {
            sieve: Some(FakeKernelOutcome::Refuse(
                KernelFailureKind::ProofRejected,
                "bad proof",
            )),
            official: FakeKernelOutcome::Refuse(KernelFailureKind::ProofRejected, "invalid"),
        }),
        staging.clone(),
        metrics.clone(),
    );
    let verdict = reviewer.review_closure(root_closure_request(dir.path(), SAMPLE_A, SAMPLE_ROOT));
    assert!(
        matches!(verdict, ClosureVerdict::Rejected { .. }),
        "{verdict:?}"
    );

    // 2. Mismatched rejection kinds (D22) MUST be Inconclusive, never Rejected!
    let mismatched = ArbiterDagClosureReviewer::with_kernels(
        ArbiterDagClosureReviewerConfig::new("env-dag", dir.path().join("samples")),
        compiler.clone(),
        Box::new(FakeClosureKernels {
            sieve: Some(FakeKernelOutcome::Refuse(
                KernelFailureKind::ProofRejected,
                "bad proof",
            )),
            official: FakeKernelOutcome::Refuse(KernelFailureKind::NotAllowed, "axiom"),
        }),
        staging.clone(),
        metrics.clone(),
    );
    let verdict =
        mismatched.review_closure(root_closure_request(dir.path(), SAMPLE_A, SAMPLE_ROOT));
    assert!(
        matches!(verdict, ClosureVerdict::Inconclusive { .. }),
        "{verdict:?}"
    );

    // 3. Closure exceeding max_closure_bytes ceiling MUST return ResourceLimit!
    let mut small_cfg = ArbiterDagClosureReviewerConfig::new("env-dag", dir.path().join("samples"));
    small_cfg.max_closure_bytes = 512;
    let tiny = ArbiterDagClosureReviewer::with_kernels(
        small_cfg,
        compiler.clone(),
        Box::new(FakeClosureKernels {
            sieve: Some(FakeKernelOutcome::Refuse(
                KernelFailureKind::ProofRejected,
                "unused",
            )),
            official: FakeKernelOutcome::Refuse(KernelFailureKind::ProofRejected, "unused"),
        }),
        staging.clone(),
        metrics.clone(),
    );
    let verdict = tiny.review_closure(root_closure_request(dir.path(), SAMPLE_A, SAMPLE_ROOT));
    assert_eq!(
        verdict,
        ClosureVerdict::ResourceLimit {
            detail: CLOSURE_LIMIT_DETAIL.into()
        }
    );

    // 4. Upstream type mismatch (`a_other_type`) is refused as Inconclusive (never Passed).
    let verdict = reviewer.review_closure(root_closure_request(
        dir.path(),
        SAMPLE_A_OTHER,
        SAMPLE_ROOT,
    ));
    assert!(
        matches!(verdict, ClosureVerdict::Inconclusive { .. }),
        "{verdict:?}"
    );

    // 5. Upstream sorry (`a_sorry`) is caught by the statement lock -> InvalidCertificate.
    let verdict = reviewer.review_closure(root_closure_request(
        dir.path(),
        SAMPLE_A_SORRY,
        SAMPLE_ROOT,
    ));
    assert!(
        matches!(verdict, ClosureVerdict::InvalidCertificate { .. }),
        "{verdict:?}"
    );

    // 6. Official kernel OOM (`NotChecked(Memory)`) -> ResourceLimit; timeout -> Inconclusive.
    let oom_official = ArbiterDagClosureReviewer::with_kernels(
        ArbiterDagClosureReviewerConfig::new("env-dag", dir.path().join("samples")),
        compiler.clone(),
        Box::new(FakeClosureKernels {
            sieve: Some(FakeKernelOutcome::Accept(vec![])),
            official: FakeKernelOutcome::NotChecked(KernelFailureKind::Memory, "oom"),
        }),
        staging.clone(),
        metrics.clone(),
    );
    assert!(matches!(
        oom_official.review_closure(root_closure_request(dir.path(), SAMPLE_A, SAMPLE_ROOT)),
        ClosureVerdict::ResourceLimit { .. }
    ));
    let timeout_official = ArbiterDagClosureReviewer::with_kernels(
        ArbiterDagClosureReviewerConfig::new("env-dag", dir.path().join("samples")),
        compiler,
        Box::new(FakeClosureKernels {
            sieve: Some(FakeKernelOutcome::Accept(vec![])),
            official: FakeKernelOutcome::NotChecked(KernelFailureKind::Timeout, "timeout"),
        }),
        staging,
        metrics,
    );
    assert!(matches!(
        timeout_official.review_closure(root_closure_request(dir.path(), SAMPLE_A, SAMPLE_ROOT)),
        ClosureVerdict::Inconclusive { .. }
    ));
}

#[test]
fn sandbox_dag_compiler_compiles_definitions_seals_and_classifies_errors() {
    let (_inst_dir, install) = toy_install();
    let work = tempfile::tempdir().unwrap();
    let fake_olean = b"compiled-olean-bytes".to_vec();
    let expected_blake3 = blake3::hash(&fake_olean).to_hex().to_string();

    // 1. Definition compile + export success, then Seal compile + export success.
    let olean_1 = fake_olean.clone();
    let olean_2 = fake_olean.clone();
    let runner = ScriptedRunner::new(vec![
        Box::new(move |spec, limits| {
            assert_dag_lean_limits(spec, limits, 4096, 12_288);
            // Audit MEDIUM #12: named definitions compile from `-R <src>` `<src>/Big/Defs.lean`.
            assert!(spec.args.iter().any(|a| a == "-R"));
            assert!(spec.args.iter().all(|a| a != "--stdin"));
            assert!(spec.stdin.is_empty());
            assert!(spec
                .args
                .last()
                .and_then(|a| a.to_str())
                .is_some_and(|p| p.ends_with("Big/Defs.lean") || p.ends_with("Big\\Defs.lean")));
            fs::write(spec.scratch.join(OLEAN_OUT), &olean_1).unwrap();
            Ok(report_ok(vec![OLEAN_OUT.into()]))
        }),
        Box::new(|spec, limits| {
            // Named definitions export under `Big.Defs`, never `_stdin`.
            assert_eq!(limits.memory_bytes, 4096 * MIB);
            assert_eq!(spec.args[0], "Big.Defs");
            fs::write(spec.scratch.join(KPROOF_OUT), SAMPLE_DEFS).unwrap();
            Ok(report_ok(vec![KPROOF_OUT.into()]))
        }),
        Box::new(move |spec, limits| {
            assert_dag_lean_limits(spec, limits, 4096, 12_288);
            // Verify upstream `.olean` was staged read-only and added to `LEAN_PATH`.
            let lean_path = spec.env.get(std::ffi::OsStr::new("LEAN_PATH")).unwrap();
            let first_dir = std::env::split_paths(lean_path).next().unwrap();
            assert!(first_dir.join("Big/Defs.olean").is_file());
            assert!(spec.args.iter().any(|a| a == "-R"));
            assert!(spec.args.iter().all(|a| a != "--stdin"));
            fs::write(spec.scratch.join(OLEAN_OUT), &olean_2).unwrap();
            Ok(report_ok(vec![OLEAN_OUT.into()]))
        }),
        Box::new(|spec, limits| {
            assert_eq!(limits.memory_bytes, 4096 * MIB);
            assert_eq!(spec.args[0], "Big.A");
            fs::write(spec.scratch.join(KPROOF_OUT), SAMPLE_SEAL_A).unwrap();
            Ok(report_ok(vec![KPROOF_OUT.into()]))
        }),
    ]);
    let compiler = SandboxDagCompiler::with_runner(
        BTreeMap::from([("env-dag".into(), install.clone())]),
        work.path(),
        CompilerLimits::default(),
        Arc::new(AtomicBool::new(false)),
        Box::new(runner),
    )
    .unwrap();

    let defs = compiler
        .compile_definition(DefinitionCompileRequest {
            environment_id: "env-dag".into(),
            module_name: "Big.Defs".into(),
            assembled_source: "import Init\ndef Big.two : Nat := 2\n".into(),
            upstream_olean_dirs: vec![],
        })
        .unwrap();
    assert_eq!(defs.public_olean_blake3, expected_blake3);
    assert_eq!(defs.raw_kproof_bytes, SAMPLE_DEFS);
    assert!(defs.olean_files.contains_key("Big/Defs.olean"));

    // Stage definitions `.olean` to pass as upstream read-only dir into `compile_seal`.
    let upstream_dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(upstream_dir.path().join("Big")).unwrap();
    fs::write(
        upstream_dir.path().join("Big/Defs.olean"),
        &defs.olean_files["Big/Defs.olean"],
    )
    .unwrap();

    let a_digest = digest_of_constant(SAMPLE_A, "Big.A.main");
    let seal = compiler
        .compile_seal(SealCompileRequest {
            environment_id: "env-dag".into(),
            module_name: "Big.A".into(),
            imports: BTreeSet::from(["Init".into()]),
            deps: vec!["Big.Defs".into()],
            signatures: vec!["theorem Big.A.main (t : Big.Tree) : 0 < Big.size t".into()],
            expected_theorem_type_digests: BTreeMap::from([(
                "Big.A.main".into(),
                a_digest.clone(),
            )]),
            upstream_olean_dirs: vec![upstream_dir.path().to_path_buf()],
        })
        .unwrap();
    assert_eq!(seal.public_olean_blake3, expected_blake3);
    assert_eq!(seal.seal_kproof_bytes, SAMPLE_SEAL_A);
    assert_eq!(seal.theorem_type_digests.get("Big.A.main"), Some(&a_digest));
    assert!(seal.to_source_module("Big.A").is_ok());

    // 2. Strict 3-way error classification: SourceRejected, ResourceLimit, Inconclusive.
    let err_runner = ScriptedRunner::new(vec![
        Box::new(|_, _| {
            Ok(ExecReport {
                termination: Termination::Exited(1),
                stdout: Captured {
                    bytes: br#"{"severity":"error","data":"type mismatch"}"#.to_vec(),
                    truncated: false,
                },
                stderr: Captured::default(),
                wall_time: Duration::from_millis(5),
                peak_memory_bytes: 1024,
                memory_limit_bytes: 64 * MIB,
                process_limit_hits: 0,
                scratch_exhausted: false,
                outputs: vec![],
            })
        }),
        Box::new(|_, _| {
            Ok(ExecReport {
                termination: Termination::Killed(KillReason::MemoryLimit),
                stdout: Captured::default(),
                stderr: Captured::default(),
                wall_time: Duration::from_millis(5),
                peak_memory_bytes: 1024,
                memory_limit_bytes: 64 * MIB,
                process_limit_hits: 0,
                scratch_exhausted: false,
                outputs: vec![],
            })
        }),
        Box::new(|_, _| {
            Ok(ExecReport {
                termination: Termination::Exited(1),
                stdout: Captured {
                    bytes: br#"{"severity":"error","data":"unknown module prefix 'Big'"}"#.to_vec(),
                    truncated: false,
                },
                stderr: Captured::default(),
                wall_time: Duration::from_millis(5),
                peak_memory_bytes: 1024,
                memory_limit_bytes: 64 * MIB,
                process_limit_hits: 0,
                scratch_exhausted: false,
                outputs: vec![],
            })
        }),
    ]);
    let err_work = tempfile::tempdir().unwrap();
    let err_compiler = SandboxDagCompiler::with_runner(
        BTreeMap::from([("env-dag".into(), install)]),
        err_work.path(),
        CompilerLimits::default(),
        Arc::new(AtomicBool::new(false)),
        Box::new(err_runner),
    )
    .unwrap();
    let req = DefinitionCompileRequest {
        environment_id: "env-dag".into(),
        module_name: "Big.Defs".into(),
        assembled_source: "import Init\ndef Big.bad : Nat := \"no\"\n".into(),
        upstream_olean_dirs: vec![],
    };
    assert!(matches!(
        err_compiler.compile_definition(req.clone()),
        Err(CompileError::SourceRejected(_))
    ));
    assert!(matches!(
        err_compiler.compile_definition(req.clone()),
        Err(CompileError::ResourceLimit(_))
    ));
    assert!(matches!(
        err_compiler.compile_definition(req),
        Err(CompileError::Inconclusive(_))
    ));
}

#[test]
fn sandbox_dag_compiler_binds_the_frozen_statement_to_the_named_proof_module() {
    const SOURCE: &str = "import Init\naxiom statement : True\n";
    let (_inst_dir, install) = toy_install();
    let work = tempfile::tempdir().unwrap();
    let runner = ScriptedRunner::new(vec![
        Box::new(|spec, limits| {
            assert_dag_lean_limits(spec, limits, 3072, 11_264);
            assert!(spec.args.iter().any(|arg| arg == "-R"));
            assert!(spec.args.iter().all(|arg| arg != "--stdin"));
            assert!(spec.stdin.is_empty());
            let file = Path::new(spec.args.last().unwrap());
            assert!(file.ends_with("Big/Root.lean"));
            assert_eq!(fs::read(file).unwrap(), SOURCE.as_bytes());
            fs::write(spec.scratch.join(OLEAN_OUT), b"statement-olean").unwrap();
            Ok(report_ok(vec![OLEAN_OUT.into()]))
        }),
        Box::new(|spec, limits| {
            assert_eq!(limits.memory_bytes, 3072 * MIB);
            assert_eq!(spec.args[0], "Big.Root");
            fs::write(spec.scratch.join(KPROOF_OUT), SAMPLE_STATEMENT).unwrap();
            Ok(report_ok(vec![KPROOF_OUT.into()]))
        }),
    ]);
    let compiler = SandboxDagCompiler::with_runner(
        BTreeMap::from([("env-dag".into(), install)]),
        work.path(),
        CompilerLimits {
            memory_bytes: 3072 * MIB,
            ..CompilerLimits::default()
        },
        Arc::new(AtomicBool::new(false)),
        Box::new(runner),
    )
    .unwrap();
    let statement = compiler
        .compile_statement(StatementCompileRequest {
            environment_id: "env-dag".into(),
            module_name: "Big.Root".into(),
            frozen_source: SOURCE.into(),
            upstream_olean_dirs: vec![],
        })
        .unwrap();
    assert_eq!(statement, SAMPLE_STATEMENT);
}
