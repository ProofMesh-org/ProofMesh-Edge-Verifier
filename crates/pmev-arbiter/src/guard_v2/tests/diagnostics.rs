#[test]
fn diagnostics_map_back_to_submitted_lines() {
    let guarded = goal(&format!("import Mathlib\n{GOAL} := trivial\n")).unwrap();
    // Line 1 is the import, 2-6 are injected, 7 is the theorem.
    assert_eq!(
        guarded.assembled.lines().nth(6).unwrap(),
        "theorem goal : True := trivial"
    );
    for (from, to) in [
        ("<stdin>:7:3: error: x\n", "<stdin>:2:3: error: x\n"),
        ("<stdin>:1:0: error: x", "<stdin>:1:0: error: x"),
        ("<stdin>:4:0: error: x", "<stdin>:4:0: error: x"),
        ("<stdin>:6:0: error: x", "<stdin>:6:0: error: x"),
        (
            "  <stdin>:7:3: x\nother:7:1\n",
            "  <stdin>:7:3: x\nother:7:1\n",
        ),
        ("<stdin>:x:3: a\n<stdin>:", "<stdin>:x:3: a\n<stdin>:"),
        (
            "<stdin>:99999999999999999999999:0: x",
            "<stdin>:99999999999999999999999:0: x",
        ),
    ] {
        assert_eq!(guarded.remap_diagnostic(from), to);
    }
}

const MARK: &str = "ProofMeshSelfcheckLean:4.36.0\n";

#[test]
fn axiom_reports_parse_in_target_order() {
    let long = format!("ProofMesh.Node_{}.goal", "x".repeat(90));
    let diagnostic = format!(
        "<stdin>:1:0: warning: note\n'short' does not depend on any axioms\r\n'{long}' depends on axioms:\n[propext\n, Classical.choice,\n Quot.sound]\n<stdin>:99:0: warning: old\nlake: warning: cache\n{MARK}"
    );
    let reports = parse_axiom_reports(&diagnostic, &["short", &long]).unwrap();
    assert_eq!(
        reports[0],
        AxiomReport {
            name: "short",
            axioms: vec![]
        }
    );
    assert_eq!(
        reports[1],
        AxiomReport {
            name: &long,
            axioms: ALLOWED_AXIOMS.to_vec()
        }
    );
    assert_eq!(audit_axiom_reports(&diagnostic, &["short", &long]), Ok(()));
}

#[test]
fn unapproved_axioms_reject_the_proof() {
    for axioms in [
        "sorryAx",
        "propext,\n sorryAx,\n Quot.sound",
        "propext, Lean.ofReduceBool",
        "propext, Lean.trustCompiler",
        "customAx",
        "Classical.choice2",
        "Propext",
    ] {
        let error = audit_axiom_reports(
            &format!("'goal' depends on axioms: [{axioms}]\n{MARK}"),
            &["goal"],
        )
        .expect_err(axioms);
        assert_eq!(error.class, ProofRejected, "{axioms}");
    }
}

#[test]
fn forged_or_damaged_axiom_reports_are_environment_faults() {
    use AxiomParseError::{Ambiguous, Malformed};
    let clean = "'goal' depends on axioms: [propext]\n";
    let none = "'goal' does not depend on any axioms\n";
    for (body, tail, expected) in [
        ("", MARK, Malformed),
        (clean, "", Malformed),
        (
            clean,
            "ProofMeshSelfcheckLean:4.36.0\nunknown tail\n",
            Malformed,
        ),
        (
            clean,
            "ProofMeshSelfcheckLean:4.36.0\nProofMeshSelfcheckLean:4.36.0\n",
            Ambiguous,
        ),
        ("'other' does not depend on any axioms\n", MARK, Malformed),
        (
            "'goal' does not depend on any axioms\n'goal' depends on axioms: [propext]\n",
            MARK,
            Ambiguous,
        ),
        (
            "'other' does not depend on any axioms\n'goal' does not depend on any axioms\n",
            MARK,
            Ambiguous,
        ),
        ("'goal' depends on axioms: []\n", MARK, Malformed),
        ("'goal' depends on axioms: [propext,]\n", MARK, Malformed),
        (
            "'goal' depends on axioms: [propext] trailing\n",
            MARK,
            Malformed,
        ),
        ("'goal' depends on axioms: [propext\n", MARK, Malformed),
        ("'goal' depends on axioms: [prop\n ext]\n", MARK, Malformed),
        (
            "'goal' depends on axioms: [propext\n Quot.sound]\n",
            MARK,
            Malformed,
        ),
        (
            "'goal' depends on axioms: [propext,\n\n Quot.sound]\n",
            MARK,
            Malformed,
        ),
        (
            "'goal' depends on axioms: [propext,\n<stdin>:1:0: warning: x\nQuot.sound]\n",
            MARK,
            Malformed,
        ),
        (
            "'goal' depends on axioms: [propext]\nunknown output\n",
            MARK,
            Malformed,
        ),
        (
            "'goal' depends on axioms: [propext]\n<stdin>:9:0 warning: x\n",
            MARK,
            Malformed,
        ),
        (
            "'goal' depends on axioms: [propext]\n<stdin>:x:0: warning: x\n",
            MARK,
            Malformed,
        ),
        (" 'goal' does not depend on any axioms\n", MARK, Malformed),
    ] {
        let diagnostic = format!("{body}{tail}");
        assert_eq!(
            parse_axiom_reports(&diagnostic, &["goal"]),
            Err(expected),
            "{diagnostic}"
        );
        let error = audit_axiom_reports(&diagnostic, &["goal"]).unwrap_err();
        assert_eq!(error.class, Environment, "{diagnostic}");
    }
    let swapped =
        format!("'two' does not depend on any axioms\n'one' does not depend on any axioms\n{MARK}");
    assert_eq!(
        parse_axiom_reports(&swapped, &["one", "two"]),
        Err(Malformed)
    );
    assert_eq!(
        parse_axiom_reports(&format!("{none}{MARK}"), &["goal", "goal"]),
        Err(Malformed)
    );

    let empty = audit_axiom_reports(MARK, &["goal"]).unwrap_err();
    assert_eq!(
        empty.detail,
        "missing Lean axiom report (empty compiler output)"
    );
    let noisy = format!("old\n1\n2\n3\n{}ℕ→Prop\n{MARK}", "警告".repeat(300));
    let detail = audit_axiom_reports(&noisy, &["goal"]).unwrap_err().detail;
    assert!(detail.starts_with("missing Lean axiom report\n") && detail.ends_with("ℕ→Prop"));
    assert!(
        detail.len() <= "missing Lean axiom report\n".len() + 300 && !detail.contains(MARK.trim())
    );
}

#[test]
fn a_successful_exit_still_needs_clean_output() {
    let proof = goal(&format!("{GOAL} := trivial\n")).unwrap();
    let report = "'goal' does not depend on any axioms\n";
    let audit = |text: &str| proof.audit_success(text, "4.36.0");
    assert_eq!(audit(&format!("{report}{MARK}")), Ok(()));
    let huge = format!("{}\n{report}{MARK}", "x".repeat(MAX_DIAGNOSTIC_BYTES));
    for (text, class, detail) in [
        (
            format!("{report}ProofMeshSelfcheckLean:4.35.0\n"),
            Environment,
            "Lean version",
        ),
        (report.to_string(), Environment, "Lean version"),
        (format!("{report}{MARK}{MARK}"), Environment, "Lean version"),
        (
            format!("<stdin>:9:1: error: x\n{report}{MARK}"),
            Environment,
            "source errors",
        ),
        (
            format!("<stdin>:9:1: error(lean.x): x\n{report}{MARK}"),
            Environment,
            "source errors",
        ),
        (
            format!("<stdin>:9:1: warning: declaration uses `sorry`\n{report}{MARK}"),
            ProofRejected,
            "<stdin>:4:1: warning",
        ),
        (huge, Environment, "exceed the audit limit"),
    ] {
        let error = audit(&text).unwrap_err();
        assert_eq!(error.class, class, "{error}");
        assert!(error.detail.contains(detail), "{error}");
    }
}
