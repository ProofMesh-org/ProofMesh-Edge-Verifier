#[test]
fn frozen_signatures_match_verbatim_and_once() {
    for source in [
        "theorem goal : True := trivial\n",
        "  theorem goal : True\n  := trivial\n",
        "theorem goal : True :=\n  trivial\n",
        "theorem goal2 : True := trivial\ntheorem goal : True := goal2\n",
        "-- theorem goal : True := x\ntheorem goal : True := trivial\n",
    ] {
        assert!(goal(source).is_ok(), "{source}: {:?}", goal(source));
    }
    for source in [
        "theorem goal : False := x\n",
        "theorem goal  : True := trivial\n",
        "theorem goal : True ∧ True := x\n",
        "theorem goal (h : False) : True := trivial\n",
        "theorem goal : True :=trivial\n",
        "theorem goal : True:= trivial\n",
        "theorem goal : True\n",
        "lemma goal : True := trivial\n",
        "def x := 1 theorem goal : True := trivial\n",
        "theorem goal2 : True := trivial\n",
        "/- theorem goal : True := trivial -/\n",
        "theorem goal : True := trivial\ntheorem goal : True := trivial\n",
        "theorem goal : True := trivial\ndef goal : Nat := 1\n",
    ] {
        refused(goal(source), ProofRejected, NO_SIGNATURE, source);
    }
    let source = "theorem goal : True := trivial\n";
    for signature in [
        "goal : True",
        "lemma goal : True",
        "theorem goal",
        "theorem goal :",
        "theorem goal' : True",
        "theorem _goal : True",
        "theorem (goal) : True",
        "theorem goal := x",
        "",
    ] {
        refused(
            check(source, &[signature], &[], None),
            Environment,
            "invalid frozen signature",
            signature,
        );
    }
    refused(
        check(source, &[GOAL, GOAL], &[], None),
        Environment,
        "duplicate audit target",
        "duplicate",
    );
}

#[test]
fn binders_close_over_the_expected_type() {
    for (signature, expected) in [
        ("theorem goal : a = b", Some("(a = b)")),
        (
            "theorem goal (n : Nat) {m : Nat} : n = m",
            Some("(∀ (n : Nat) {m : Nat}, (n = m))"),
        ),
        (
            "theorem goal ⦃n : Nat⦄ [h : C n] :\n  P n",
            Some("(∀ ⦃n : Nat⦄ [h : C n], (P n))"),
        ),
        (
            "theorem goal (h : x := 1) : P",
            Some("(∀ (h : x := 1), (P))"),
        ),
        ("theorem goal (h : x)", None),
        ("theorem goal ((h : x) : y", None),
    ] {
        assert_eq!(
            frozen_type_expr(signature).as_deref(),
            expected,
            "{signature}"
        );
    }
}

#[test]
fn targets_are_qualified_or_refused() {
    let node = |body: &str| {
        format!("section\nnamespace ProofMesh.Node_a\n{body}\nend ProofMesh.Node_a\nend\n")
    };
    for (source, constant) in [
        ("theorem goal : True := trivial\n".into(), "goal"),
        ("section\nopen scoped BigOperators\ntheorem goal : True := trivial\nend\n".into(), "goal"),
        ("section S\nlocal noncomputable instance : C := x\ntheorem goal : True := trivial\nend S\n".into(), "goal"),
        (node("theorem goal : True := trivial"), "ProofMesh.Node_a.goal"),
        (
            "section\nprivate abbrev proofMeshRootFrozenContract : Prop :=\n  True\nend\n".to_owned()
                + &node("private abbrev proofMeshFrozenType : Prop :=\n  True\ntheorem goal : True := trivial"),
            "ProofMesh.Node_a.goal",
        ),
    ] {
        let guarded = goal(&source).unwrap_or_else(|e| panic!("{source}: {e:?}"));
        assert_eq!(guarded.target_constants, [constant], "{source}");
    }
    for source in [
        "namespace A\ndef False : Prop := True\nend A\nopen A\ntheorem goal : True := trivial",
        "private abbrev False : Prop := True\ntheorem goal : True := trivial",
        "private abbrev proofMeshFrozenType : Prop := True\ntheorem goal : True := trivial",
        "section\nprivate abbrev proofMeshRootFrozenContract : Prop := True def False : Prop := True\nend\ntheorem goal : True := trivial",
        "section\nlocal instance : C := x instance (priority := 10000) : D := y\ntheorem goal : True := trivial\nend",
        "end\ntheorem goal : True := trivial",
        "section\ntheorem goal : True := trivial",
        "namespace Other\ntheorem goal : True := trivial\nend Other",
        "namespace ProofMesh.Node_A\ntheorem goal : True := trivial\nend B",
        "namespace ProofMesh.Node_A\nnamespace B\ntheorem goal : True := trivial\nend B\nend ProofMesh.Node_A",
        "theorem goal : True := trivial\ninstance : C := x",
        "local instance : C := x\ntheorem goal : True := trivial",
        "theorem goal : True := trivial\nexport Nat (succ)",
        "open scoped BigOperators\ntheorem goal : True := trivial",
        "section\nscoped def helper : Nat := 1\ntheorem goal : True := trivial\nend",
        "mutual\ntheorem goal : True := trivial\nend",
        "def proofMeshExecutorExpectedType_0 : Prop := True\ntheorem goal : True := trivial",
        "-- proofMeshExecutorExpectedType\ntheorem goal : True := trivial",
    ] {
        refused(goal(source), Environment, BAD_SCOPE, source);
    }
    let deep = |n: usize| {
        format!(
            "{}{GOAL} := trivial\n{}",
            "section\n".repeat(n),
            "end\n".repeat(n)
        )
    };
    assert!(goal(&deep(128)).is_ok());
    refused(goal(&deep(129)), Environment, BAD_SCOPE, "deep nesting");
}

#[test]
fn comments_that_two_readers_delimit_differently_are_refused() {
    for hiding in [
        "/-/- x -/\nexport Evil (T)\n-- -/\n",
        "/--/ def x := 1 /- -/\n",
        "def f := a <-- b\n",
        "def f := a //- b -/\n",
        "def f := a \\/- b -/\n",
        "def f := a </- b -/\n",
        "def f := a D--[0+1]\n",
        "def f := a D/- b -/\n",
        "def f := (a).D--b\n",
        "def f := 1D--b\n",
    ] {
        let source = format!("{hiding}{GOAL} := trivial\n");
        refused(goal(&source), ProofRejected, AMBIGUOUS_COMMENT, hiding);
    }
    for clear in [
        "/- a /- b -/ c -/\n",
        "/-- doc -/\ndef f := 1\n",
        "/-! module /- nested -/ doc -/\n",
        "-- line with /- and -/\n",
        "-----\n",
        "def aD := 1\ndef f := aD-- comment\n",
        "def Nat.D := 1\ndef f := Nat.D/- comment -/\n",
        "def x1D' := 1\ndef f := x1D'-- comment\n",
    ] {
        let source = format!("{clear}{GOAL} := trivial\n");
        assert!(goal(&source).is_ok(), "{clear}: {:?}", goal(&source));
    }
}

#[test]
fn assembled_text_is_exact() {
    let quiet =
        "section\nset_option linter.unusedVariables false\nset_option linter.deprecated false\n";
    let shared = "import Lib.A\nsection\nnamespace ProofMesh.Shared\ndef P : Prop := True\nend ProofMesh.Shared\n\nend\n";
    let body = "theorem goal (n : Nat) : ProofMesh.Shared.P := trivial\n";
    let signature = "theorem goal (n : Nat) : ProofMesh.Shared.P";
    let source = format!("{shared}{body}");
    let guarded = check(&source, &[signature], &["Lib.A"], None).unwrap();
    let prefix = format!(
        "{shared}{quiet}private abbrev proofMeshExecutorExpectedType_0 : Prop := (∀ (n : Nat), (ProofMesh.Shared.P))\nend\n"
    );
    let snippet = format!("{quiet}example : proofMeshExecutorExpectedType_0 := @goal\nend\n");
    assert_eq!(guarded.frozen_type_check_snippet, snippet);
    assert_eq!(
        guarded.assembled,
        format!("{prefix}{body}\n{snippet}#print axioms goal\n#eval IO.println (\"ProofMeshSelfcheckLean:\" ++ Lean.versionString)\n")
    );
    let frozen = guarded.frozen_statement().unwrap();
    assert_eq!(frozen.source, prefix);
    assert_eq!(
        frozen.targets,
        [FrozenTarget {
            constant: "goal".into(),
            expected_type: "proofMeshExecutorExpectedType_0".into(),
        }]
    );
}

#[test]
fn only_a_closed_leading_shared_block_precedes_the_expected_types() {
    let before = |source: &str| {
        let guarded = goal(source).unwrap_or_else(|e| panic!("{source}: {e:?}"));
        let at = guarded
            .assembled
            .find("proofMeshExecutorExpectedType_0")
            .unwrap();
        let head = &guarded.assembled[..at];
        (
            head.contains("ProofMesh.Shared"),
            head.contains("sneaky"),
            guarded,
        )
    };
    let shared = "namespace ProofMesh.Shared\ndef ok := 1\nend ProofMesh.Shared\n";
    let tail = format!("{GOAL} := trivial\n");
    for source in [
        format!("{shared}{tail}"),
        format!("section\n{shared}end\n{tail}"),
        format!("section\n{shared}\n-- note\nend\n{tail}"),
    ] {
        let (has_shared, _, guarded) = before(&source);
        assert!(has_shared && guarded.frozen_statement().is_ok(), "{source}");
    }
    for source in [
        format!("section\n{shared}def sneaky := 1\nend\n{tail}"),
        // Unicode blanks count as content here, as they did in the old executor.
        format!("section\n{shared}\u{2028}\nend\n{tail}"),
        format!("def sneaky := 1\n{shared}{tail}"),
        format!("section\ndef sneaky := 1\n{shared}end\n{tail}"),
    ] {
        let (has_shared, has_sneaky, guarded) = before(&source);
        assert!(!has_shared && !has_sneaky, "{source}");
        let error = guarded.frozen_statement().unwrap_err();
        assert_eq!(error.class, Environment);
        assert!(error.detail.contains("not a leading block"), "{error}");
    }
    let (_, has_sneaky, _) = before(&format!("{shared}def sneaky := 1\n{tail}"));
    assert!(!has_sneaky);
}

#[test]
fn unapproved_imports_cannot_freeze_a_statement() {
    let source = format!("import Mathlib\nimport Lib.A\n{GOAL} := trivial\n");
    let frozen = |allowed: &[&str]| {
        let guarded = check(&source, &[GOAL], allowed, None).unwrap();
        guarded.frozen_statement().map(|_| ()).map_err(Clone::clone)
    };
    assert!(frozen(&["Lib.A"]).is_ok());
    let error = frozen(&[]).unwrap_err();
    assert_eq!(error.class, Environment);
    assert!(
        error.detail.contains("import Lib.A was not approved"),
        "{error}"
    );
}

#[test]
fn payload_fields_reach_the_guard() {
    let payload = LeanPayload {
        request: Request {
            schema_version: 1,
            request_id: "pmjob-0123456789abcdef0123456789abcdef".into(),
            project_id: "p".into(),
            bench_id: "b".into(),
            manifest_version: "0.1.0".into(),
            work_id: "n42".into(),
            work_version: 1,
            delivery_id: "vj_0123456789abcdef0123456789abcdef".into(),
            capability: "lean4:l1".into(),
            environment_id: "e".into(),
            content_sha256: "0".repeat(64),
        },
        source: format!("import Conjectures.A\n{GOAL} := sorry\n"),
        signatures: vec![GOAL.into()],
        allowed_imports: Some(["Conjectures.A".to_string()].into()),
        required_modules: BTreeSet::new(),
        target_module: Some("Conjectures.B".into()),
        allow_sorry: true,
        submitter_member_id: None,
    };
    let guarded = guard(&GuardInput::from_payload(&payload)).unwrap();
    assert!(guarded
        .assembled
        .contains("#check \"ProofMeshBenchmarkLeanStarted\""));
    assert!(!guarded.assembled.contains("#print axioms"));
    for broken in [
        LeanPayload {
            allowed_imports: None,
            ..payload.clone()
        },
        LeanPayload {
            target_module: Some("Conjectures.A".into()),
            ..payload.clone()
        },
        LeanPayload {
            allow_sorry: false,
            ..payload.clone()
        },
        LeanPayload {
            source: format!("{GOAL} := sorryAx _\n"),
            ..payload
        },
    ] {
        assert!(
            guard(&GuardInput::from_payload(&broken)).is_err(),
            "{broken:?}"
        );
    }
}
