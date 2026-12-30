use std::fs;
use std::time::Duration;

use serde_json::{json, Value};

use super::protocol::{read_reply, MISCLASSIFIED_LIMIT_SUFFIXES, REPLAY_ERROR_TRUNCATE_CHARS};
use super::*;
use crate::kernel_pool::{BaseRoot, KProof, Staging};
use crate::test_support::{eventually, limits, sign_tree, FakeKernel, TOOLCHAIN};

struct Fixture {
    fake: FakeKernel,
    toolchain: tempfile::TempDir,
    staging: Arc<Staging>,
    _staging_dir: tempfile::TempDir,
}

impl Fixture {
    fn new() -> Self {
        let toolchain = tempfile::tempdir().unwrap();
        let library = toolchain.path().join("lib").join("lean");
        fs::create_dir_all(&library).unwrap();
        for module in ["Init", "Extra"] {
            fs::write(library.join(format!("{module}.olean")), module).unwrap();
        }
        let staging_dir = tempfile::tempdir().unwrap();
        Self {
            fake: FakeKernel::new(),
            toolchain,
            staging: Staging::open(staging_dir.path()).unwrap(),
            _staging_dir: staging_dir,
        }
    }

    fn start(&self, toolchain: PathBuf) -> Result<ReplayPool, KernelFailure> {
        let library = self.toolchain.path().join("lib").join("lean");
        let root = BaseRoot {
            packs: sign_tree(&library),
            dir: library,
        };
        let config = ReplayConfig {
            program: self.fake.program.clone(),
            program_sha256: self.fake.sha256.clone(),
            toolchain,
            preload: vec!["Init".into()],
            proofs_per_process: NonZeroU32::new(2).unwrap(),
            limits: limits(),
        };
        let base = BaseInventory::new(TOOLCHAIN, vec![root]).unwrap();
        ReplayPool::start(config, Arc::new(base), &self.staging)
    }
}

#[test]
fn verdicts_of_the_tool_are_sorted() {
    let fixture = Fixture::new();
    let pool = fixture.start(fixture.toolchain.path().into()).unwrap();
    let bytes = include_bytes!("samples/good_nested.kproof.bin");
    let proof = KProof::from_bytes(bytes.to_vec()).unwrap();
    let proof = fixture.staging.stage(&proof).unwrap();
    let replay = |root: &str| pool.replay(&proof, &[format!("Proof.{root}")]);
    let accepted = replay("goal").unwrap();
    assert_eq!(accepted.sha256(), proof.sha256());
    assert_eq!(accepted.roots(), ["Proof.goal"]);
    for (root, kind) in [
        ("bad", KernelFailureKind::ProofRejected),
        ("sorry", KernelFailureKind::NotAllowed),
        ("missing", KernelFailureKind::MissingDependency),
        ("novel", KernelFailureKind::NotChecked),
    ] {
        let Err(ReplayFailure::Refused(failure)) = replay(root) else {
            panic!("{root}");
        };
        assert_eq!(failure.kind, kind, "{root}");
    }
    assert_eq!(pool.status().last_error, None);
    for root in ["crash", "garbage", "huge"] {
        let result = replay(root);
        assert!(
            matches!(result, Err(ReplayFailure::NotChecked(_))),
            "{root}"
        );
        replay("goal").unwrap();
    }
    assert!(pool.needs_oneshot(&["Extra".into()]));
    pool.replay_oneshot(&proof, &["Proof.goal".into()], &["Extra".into()])
        .unwrap();
    assert!(fixture.fake.starts().contains(&"Init Extra".to_owned()));
}

#[test]
fn a_process_serves_a_limited_number_of_proofs() {
    let fixture = Fixture::new();
    let pool = fixture.start(fixture.toolchain.path().into()).unwrap();
    let bytes = include_bytes!("samples/good_nested.kproof.bin");
    let proof = KProof::from_bytes(bytes.to_vec()).unwrap();
    let proof = fixture.staging.stage(&proof).unwrap();
    let ready = || assert!(pool.wait_ready(Duration::from_secs(60)));
    for starts in [1, 1, 2, 2] {
        ready();
        pool.replay(&proof, &["Proof.goal".into()]).unwrap();
        assert_eq!(pool.status().starts, starts);
    }
    // A new process, which gives up on its first proof.
    for starts in [4, 5] {
        ready();
        assert_eq!(pool.status().starts, starts - 1);
        let result = pool.replay(&proof, &["Proof.limit".into()]);
        assert!(matches!(result, Err(ReplayFailure::NotChecked(_))));
        ready();
        assert_eq!(pool.status().starts, starts);
    }
}

#[test]
fn a_tool_that_approves_a_counterexample_never_serves() {
    for (flaw, error) in [
        (
            "approve_all",
            "misjudged nested_index_full, swapped_recursor",
        ),
        ("other_lean", "not built with Lean"),
    ] {
        let fixture = Fixture::new();
        fixture.fake.set(flaw, true);
        let pool = fixture.start(fixture.toolchain.path().into()).unwrap();
        eventually(flaw, || {
            let status = pool.status();
            assert_eq!(status.starts, 0);
            status.last_error.is_some_and(|why| why.contains(error))
        });
    }
}

#[test]
fn the_library_of_the_toolchain_must_be_verified() {
    let fixture = Fixture::new();
    let elsewhere = tempfile::tempdir().unwrap();
    let failure = fixture.start(elsewhere.path().into()).err().unwrap();
    assert!(failure.detail.contains("not part of the verified base"));
}

fn accepted() -> Value {
    json!({"id": "a", "outcome": "accepted", "declarations": 4, "axioms": ["propext"], "error": null})
}

fn read(value: &Value) -> Result<Reply, Fault> {
    read_reply(value.to_string().as_bytes(), "a")
}

#[test]
fn only_a_consistent_acceptance_counts() {
    assert!(matches!(read(&accepted()), Ok(Reply::Accepted)));
    for (field, bad) in [
        ("id", json!("b")),
        ("id", Value::Null),
        ("outcome", json!("Accepted")),
        ("outcome", json!("verified")),
        ("outcome", Value::Null),
        ("declarations", json!(0)),
        ("declarations", Value::Null),
        ("axioms", json!(["sorryAx"])),
        ("axioms", json!([1])),
        ("axioms", Value::Null),
        ("error", json!("x")),
    ] {
        let mut value = accepted();
        value[field] = bad.clone();
        assert!(
            matches!(read(&value), Err(Fault::Protocol(_))),
            "{field} = {bad}"
        );
    }
    for line in [&b""[..], b"{", b"[]", b"\xff"] {
        assert!(read_reply(line, "a").is_err());
    }
}

#[test]
fn a_rejection_blames_the_proof_only_when_the_tool_says_so() {
    for (kind, expected) in [
        (json!("invalid"), KernelFailureKind::ProofRejected),
        (json!("not_allowed"), KernelFailureKind::NotAllowed),
        (json!("missing"), KernelFailureKind::MissingDependency),
        (json!("malformed"), KernelFailureKind::NotChecked),
        (json!("brand_new"), KernelFailureKind::NotChecked),
        (Value::Null, KernelFailureKind::NotChecked),
    ] {
        let value = json!({"id": "a", "outcome": "rejected", "kind": kind, "error": "x"});
        let Ok(Reply::Rejected(failure)) = read(&value) else {
            panic!("{kind}");
        };
        assert_eq!(failure.kind, expected, "{kind}");
    }
    for (outcome, kind) in [("error", "invalid"), ("rejected", "limit")] {
        let value = json!({"id": "a", "outcome": outcome, "kind": kind, "error": "x"});
        let Ok(Reply::Error(failure)) = read(&value) else {
            panic!("{outcome} {kind} says nothing about the proof");
        };
        assert_eq!(failure.kind, KernelFailureKind::NotChecked);
    }
}

#[test]
fn lean_436_resource_limits_reported_as_invalid_are_reclassified_as_not_checked() {
    for suffix in MISCLASSIFIED_LIMIT_SUFFIXES {
        for error in [
            suffix.to_owned(),
            format!("while replaying declaration 'Foo.bar':\n{suffix}"),
        ] {
            let value =
                json!({"id": "a", "outcome": "rejected", "kind": "invalid", "error": error});
            let Ok(Reply::Error(failure)) = read(&value) else {
                panic!("expected Reply::Error for {error}");
            };
            assert_eq!(failure.kind, KernelFailureKind::NotChecked, "{error}");
        }
    }
    // Spoofed/embedded text inside a declaration name, ordinary type mismatch,
    // untruncated `(kernel) ...` prefix, or 4000-char truncated message (Audit H1)
    // must stay ProofRejected.
    let deep_rec = MISCLASSIFIED_LIMIT_SUFFIXES[0];
    let spoof_prefix =
        "(kernel) failed to add declaration to environment, duplicate universe level parameter: '";
    let pad_len = REPLAY_ERROR_TRUNCATE_CHARS - spoof_prefix.len() - 1 - deep_rec.len();
    let truncated_spoof = format!("{spoof_prefix}{}\n{deep_rec}", "A".repeat(pad_len));
    assert_eq!(truncated_spoof.chars().count(), REPLAY_ERROR_TRUNCATE_CHARS);
    let kernel_prefix_spoof =
        format!("while replaying declaration 'Foo':\n(kernel) unknown constant 'x\n{deep_rec}");
    for error in [
        "while replaying declaration '(kernel) deep recursion detected, use `set_option maxRecDepth <num>` to increase the limit':\n(kernel) declaration type mismatch",
        "while replaying declaration 'Foo.bar':\n(kernel) unknown constant '(kernel) deep recursion detected, use `set_option maxRecDepth <num>` to increase the limit'",
        "prefix (kernel) deep recursion detected, use `set_option maxRecDepth <num>` to increase the limit",
        "while replaying declaration 'Foo.bar':\n(kernel) declaration type mismatch",
        truncated_spoof.as_str(),
        kernel_prefix_spoof.as_str(),
    ] {
        let value = json!({"id": "a", "outcome": "rejected", "kind": "invalid", "error": error});
        let Ok(Reply::Rejected(failure)) = read(&value) else {
            panic!("expected Reply::Rejected for {error}");
        };
        assert_eq!(failure.kind, KernelFailureKind::ProofRejected, "{error}");
    }
}

#[test]
fn another_lean_is_refused() {
    let ready = json!({"ready": true, "lean": LEAN_VERSION, "githash": LEAN_GITHASH, "modules": 1});
    assert!(read_ready(ready.to_string().as_bytes()).is_ok());
    for field in ["ready", "lean", "githash"] {
        let mut other = ready.clone();
        other[field] = json!("4.37.0");
        assert!(read_ready(other.to_string().as_bytes()).is_err(), "{field}");
    }
}
