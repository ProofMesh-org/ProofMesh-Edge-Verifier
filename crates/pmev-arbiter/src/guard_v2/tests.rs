use super::frozen::frozen_type_expr;
use super::*;
use pmev_contract::pm_v1::{FailureClass::*, Request, MAX_SOURCE_BYTES};

const GOAL: &str = "theorem goal : True";

fn check(
    source: &str,
    signatures: &[&str],
    allowed: &[&str],
    target_module: Option<&str>,
) -> Result<GuardedSource, GuardRejection> {
    let signatures: Vec<String> = signatures.iter().map(|s| s.to_string()).collect();
    guard(&GuardInput {
        capability: "lean4:l1",
        source,
        signatures: &signatures,
        allowed_imports: &allowed.iter().map(|s| s.to_string()).collect(),
        target_module,
        allow_sorry: false,
    })
}

fn goal(source: &str) -> Result<GuardedSource, GuardRejection> {
    check(source, &[GOAL], &[], None)
}

#[track_caller]
fn refused(
    result: Result<GuardedSource, GuardRejection>,
    class: FailureClass,
    detail: &str,
    case: &str,
) {
    let error = result.expect_err(case);
    assert_eq!(error.class, class, "{case}: {error}");
    assert!(error.detail.contains(detail), "{case}: {error}");
}

const AMBIGUOUS_COMMENT: &str = "comment delimiters are ambiguous";
const BAD_SCOPE: &str = "unsupported or ambiguous declaration scope";
const NO_SIGNATURE: &str = "expected exactly one frozen theorem signature";

// Keep the original guard_v2::tests::* names in the test harness.
include!("tests/rules.rs");
include!("tests/statements.rs");
include!("tests/diagnostics.rs");

/// Deterministic mutation of hostile fragments: no panic, bounded details, and an
/// accepted source is carried into the assembled file unchanged.
#[test]
fn hostile_fragments_never_panic() {
    const PARTS: &[&str] = &[
        "theorem goal : True",
        " := trivial",
        "\n",
        "\r\n",
        "\r",
        " ",
        "section",
        "namespace ",
        "ProofMesh.Shared",
        "ProofMesh.Node_a",
        "end",
        "/-",
        "-/",
        "--",
        "/--",
        "<-",
        "\\/",
        "ℕ",
        "é",
        "\u{2028}",
        "\u{85}",
        "\u{1c}",
        "import ",
        "Mathlib",
        "set_option ",
        "maxRecDepth 1 in",
        "instance",
        "local ",
        "open ",
        "«",
        "\"",
        "%",
        "a%",
        "#ab",
        "`(",
        "axiom",
        "'",
        "[",
        "]",
        ",",
        "'goal' depends on axioms:",
        "'goal' does not depend on any axioms",
        "propext",
        "<stdin>:3:1:",
        "<stdin>:",
        " warning:",
        " error:",
        "ProofMeshSelfcheckLean:4.36.0",
    ];
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut pick = |n: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state % n as u64) as usize
    };
    let fixed = goal(&format!("{GOAL} := trivial\n")).unwrap();
    let mut accepted = 0;
    for _ in 0..10_000 {
        let mut text = String::new();
        if pick(2) == 0 {
            text.push_str("section\nnamespace ProofMesh.Shared\nend ProofMesh.Shared\n");
        }
        for _ in 0..pick(12) {
            text.push_str(PARTS[pick(PARTS.len())]);
        }
        if pick(2) == 0 {
            text.push_str("\nend\ntheorem goal : True := trivial\n");
        }
        match goal(&text) {
            Ok(guarded) => {
                accepted += 1;
                let at = guarded.assembled.find(QUIET_SECTION).unwrap();
                let bindings_end = at + guarded.assembled[at..].find("end\n").unwrap() + 4;
                let rebuilt =
                    [&guarded.assembled[..at], &guarded.assembled[bindings_end..]].concat();
                assert!(
                    rebuilt
                        .replace('\n', "")
                        .starts_with(&text.replace('\n', "")),
                    "{text:?}"
                );
            }
            Err(error) => {
                assert!(!error.detail.is_empty() && error.detail.len() <= MAX_DETAIL_LEN);
            }
        }
        if let Err(error) = fixed.audit_success(&text, "4.36.0") {
            assert!(error.detail.len() <= MAX_DETAIL_LEN);
        }
        let _ = parse_axiom_reports(&format!("{text}\n{MARK}"), &["goal"]);
    }
    assert!(accepted > 250, "{accepted}");
}
