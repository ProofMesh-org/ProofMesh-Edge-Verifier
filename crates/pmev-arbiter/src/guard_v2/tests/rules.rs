#[test]
fn forbidden_tokens_are_named_with_their_line() {
    for (line, token) in [
        ("axiom lie : False", "axiom"),
        ("theorem lie : False := sorryAx _", "sorry"),
        ("theorem lie : 1 = 2 := by admit", "admit"),
        ("theorem x : 2 = 2 := by native_decide", "native"),
        ("theorem x : 2 = 2 := by decide +native", "native"),
        ("theorem x : 2 = 2 := Lean.ofReduceBool _ _ rfl", "Lean"),
        ("open Lean", "Lean"),
        ("macro \"trivial\" : tactic => x", "macro"),
        ("macro_rules | x => y", "macro"),
        ("local notation x => y", "notation"),
        ("infixl:65 x => y", "infix"),
        ("syntax x : tactic", "syntax"),
        ("elab_rules : tactic", "elab"),
        ("unsafe def f := 1", "unsafe"),
        ("opaque f : Nat", "opaque"),
        ("partial def f := f", "partial"),
        ("@[implemented_by g] def f := 1", "@["),
        ("attribute [simp] f", "attribute"),
        ("def «goal» := 1", "«"),
        ("def f := \"theorem goal : True\"", "\""),
        ("def f := _root_.True", "_root_"),
        ("#print axioms goal", "#print"),
        ("#eval 1", "#eval"),
        ("run_cmd x", "run_cmd"),
        ("def f := `(tactic| x)", "`(tactic|"),
        ("def f := $(x)", "$("),
        ("set_option debug.skipKernelTC true", "set_option"),
        ("variable (h : False)", "variable"),
        ("add_decl_doc x", "add_decl_doc"),
        ("def f (a b : Nat) := a%b", "a%"),
        ("-- axiom in a comment", "axiom"),
        ("/- a /- nested macro -/ comment -/", "macro"),
    ] {
        for source in [
            format!("def ok := 1\n{line}\n{GOAL} := trivial\n"),
            format!("def ok := 1\n{line}\n{GOAL} := by\n  sorry\n"),
        ] {
            let error = goal(&source).expect_err(line);
            assert_eq!(error.class, ProofRejected, "{line}");
            let first = error.detail.lines().next().unwrap();
            assert!(
                first.starts_with(&format!("line 2: \"{token}\" is not allowed")),
                "{line}: {first}"
            );
        }
    }
    for line in [
        "def variable_count := 1",
        "def Leaning := 1",
        "def myaxiom := 1",
        "@[local simp] theorem f : 1 = 1 := rfl",
        "def f (a b : Nat) := a % b",
        "set_option maxHeartbeats 400000 in",
        "set_option maxRecDepth 4096 in",
    ] {
        let source = format!("{line}\n{GOAL} := trivial\n");
        assert!(goal(&source).is_ok(), "{line}: {:?}", goal(&source));
    }
    refused(
        goal(&format!(
            "@[simp] theorem f : 1 = 1 := rfl\n{GOAL} := trivial\n"
        )),
        Environment,
        "global simp normalization",
        "@[simp]",
    );
}

#[test]
fn resource_options_have_bounds() {
    for (option, max) in [
        ("maxHeartbeats", 400_000u64),
        ("maxRecDepth", 4_096),
        ("synthInstance.maxSize", 256),
        ("synthInstance.maxHeartbeats", 80_000),
    ] {
        for (value, ok) in [
            (0, false),
            (1, true),
            (max, true),
            (max + 1, false),
            (u64::MAX, false),
        ] {
            let source = format!("set_option {option} {value} in\n{GOAL} := trivial\n");
            let result = goal(&source);
            if ok {
                assert!(result.is_ok(), "{source}: {result:?}");
            } else {
                refused(result, ProofRejected, "out of allowed range", &source);
            }
        }
    }
    refused(
        goal(&format!(
            "set_option maxHeartbeats 100\n{GOAL} := trivial\n"
        )),
        ProofRejected,
        "\"set_option\" is not allowed",
        "without in",
    );
}

#[test]
fn import_header_rules() {
    let with = |header: &str| format!("{header}\n{GOAL} := trivial\n");
    let run = |header: &str, allowed: &[&str], target: Option<&str>| {
        check(&with(header), &[GOAL], allowed, target)
    };
    for header in [
        "import Mathlib",
        "import Mathlib.Data.Nat.Basic\nimport Lib.A\n\n-- note\nimport New.B",
        "/- a\nb -/ import Main\r\nimport Statements\r",
    ] {
        let guarded = run(header, &[], None).unwrap_or_else(|e| panic!("{header}: {e:?}"));
        assert_eq!(guarded.imports.len(), header.matches("import").count());
    }
    let grh = ["ResearchSupport.GRH"];
    assert!(run("import Conjectures.A", &["Conjectures.A"], None).is_ok());
    assert!(run("import ResearchSupport.GRHSource.X", &grh, None).is_ok());
    for (header, allowed, target, detail) in [
        (
            "import Lean",
            &[][..],
            None,
            "line 1: import Lean is not allowed",
        ),
        (
            "import Mathlib\nimport Conjectures.A",
            &[],
            None,
            "line 2: import Conjectures.A is not",
        ),
        (
            "import MathlibX",
            &[],
            None,
            "import MathlibX is not allowed",
        ),
        (
            "import ResearchSupport.GRHSource",
            &grh,
            None,
            "is not allowed",
        ),
        (
            "import ResearchSupport.GRHSourceX.Y",
            &grh,
            None,
            "is not allowed",
        ),
        (
            "import Lib.Self",
            &["Lib.Self"],
            Some("Lib.Self"),
            "import Lib.Self is not allowed",
        ),
        (
            "def x := 1\nimport Mathlib",
            &[],
            None,
            "line 2: the word \"import\" appears after",
        ),
        (
            "import Mathlib Lib.A",
            &[],
            None,
            "line 1: the word \"import\" appears after",
        ),
        (
            "import «Mathlib»",
            &[],
            None,
            "line 1: the word \"import\" appears after",
        ),
        ("/- unclosed", &[], None, "unbalanced comment"),
        ("-/", &[], None, "unbalanced comment"),
        (
            "\u{feff}import Mathlib",
            &[],
            None,
            "invisible or direction-changing",
        ),
        ("-- \u{202e}", &[], None, "invisible or direction-changing"),
        ("-- \u{b}", &[], None, "control characters"),
        ("def a := 1\rimport Lean", &[], None, "control characters"),
        ("-- \0", &[], None, "NUL byte"),
    ] {
        refused(run(header, allowed, target), ProofRejected, detail, header);
    }
    refused(goal(""), ProofRejected, "proof file is empty", "empty");

    let names: Vec<String> = (0..=MAX_COMMUNITY_IMPORTS)
        .map(|i| format!("Conjectures.C{i}"))
        .collect();
    let allowed: Vec<&str> = names.iter().map(String::as_str).collect();
    let header = |n: usize| format!("import {}", names[..n].join("\nimport "));
    assert!(run(&header(MAX_COMMUNITY_IMPORTS), &allowed, None).is_ok());
    refused(
        run(&header(MAX_COMMUNITY_IMPORTS + 1), &allowed, None),
        ProofRejected,
        "community imports (33) exceed limit of 32",
        "33 imports",
    );
}

#[test]
fn source_and_signature_limits_are_exact() {
    let base = format!("{GOAL} := trivial\n--");
    let fill = |len: usize| format!("{base}{}", "x".repeat(len - base.len()));
    assert!(goal(&fill(MAX_SOURCE_BYTES)).is_ok());
    refused(
        goal(&fill(MAX_SOURCE_BYTES + 1)),
        ProofRejected,
        "exceeds",
        "size",
    );

    let source = format!("{GOAL} := trivial\n");
    let huge = "x".repeat(64 * 1024 + 1);
    let wide = "x".repeat(16 * 1024 + 1);
    let many = vec![GOAL; MAX_SIGNATURES + 1];
    for signatures in [&[][..], &[huge.as_str()], &[GOAL, wide.as_str()], &many] {
        refused(
            check(&source, signatures, &[], None),
            Environment,
            "invalid frozen declaration set",
            "signature set",
        );
    }
    let names: Vec<String> = (0..MAX_SIGNATURES)
        .map(|i| format!("theorem t{i} : True"))
        .collect();
    let signatures: Vec<&str> = names.iter().map(String::as_str).collect();
    let source = names.join(" := trivial\n") + " := trivial\n";
    let guarded = check(&source, &signatures, &[], None).unwrap();
    assert_eq!(guarded.target_constants.len(), MAX_SIGNATURES);
    assert_eq!(guarded.target_constants[127], "t127");
}

#[test]
fn details_are_bounded_on_a_character_boundary() {
    let source = format!("{}{GOAL} := trivial\n", "axiom «ℕ»\n".repeat(20_000));
    let detail = goal(&source).unwrap_err().detail;
    assert!(detail.len() <= MAX_DETAIL_LEN && detail.len() > MAX_DETAIL_LEN - 100);
    let wide = GuardRejection::proof(&"证".repeat(MAX_DETAIL_LEN));
    assert_eq!(wide.detail.len(), MAX_DETAIL_LEN / 3 * 3);
}
