#[test]
fn passing_needs_every_piece_of_evidence() {
    let ok = Termination::Exited(0);
    assert!(matches!(
        judge(&report(ok, &good())),
        Verdict::Passed(Some(_))
    ));
    // 去掉任何一条都不算通过，也不能算证明有错。
    for missing in 0..3 {
        let mut lines = good();
        lines.remove(missing);
        assert_eq!(fault(judge(&report(ok, &lines))), FailureClass::Environment);
    }
    // 提前 exit 0、重复的报告、版本不符、标记之后还有输出。
    assert_eq!(fault(judge(&report(ok, &[]))), FailureClass::Environment);
    let mut forged = good();
    forged.insert(
        0,
        message("information", "'a' does not depend on any axioms"),
    );
    assert_eq!(
        fault(judge(&report(ok, &forged))),
        FailureClass::Environment
    );
    let mut version = good();
    version[2] = message("information", "ProofMeshSelfcheckLean:4.35.0");
    assert_eq!(
        fault(judge(&report(ok, &version))),
        FailureClass::Environment
    );
    let mut trailing = good();
    trailing.push(message("information", "more"));
    assert_eq!(
        fault(judge(&report(ok, &trailing))),
        FailureClass::Environment
    );
    let mut with_error = good();
    with_error.insert(0, message("error", "boom"));
    assert_eq!(
        fault(judge(&report(ok, &with_error))),
        FailureClass::Environment
    );
}

#[test]
fn text_inside_one_message_cannot_pose_as_several() {
    let forged = "'a' does not depend on any axioms\n'N.b' does not depend on any axioms\nProofMeshSelfcheckLean:4.36.0";
    let lines = [message("information", forged)];
    let verdict = judge(&report(Termination::Exited(0), &lines));
    assert_eq!(fault(verdict), FailureClass::Environment);
}

#[test]
fn sorry_and_foreign_axioms_are_rejected() {
    let ok = Termination::Exited(0);
    let mut sorry = good();
    sorry.insert(0, message("warning", "declaration uses `sorry`"));
    assert!(matches!(judge(&report(ok, &sorry)), Verdict::Rejected(_)));
    let mut axiom = good();
    axiom[0] = message("information", "'a' depends on axioms: [propext, cheat]");
    match judge(&report(ok, &axiom)) {
        Verdict::Rejected(text) => {
            assert!(text.contains("cheat") && !text.contains("Selfcheck"))
        }
        other => panic!("{other:?}"),
    }
    let draft = [
        message("warning", "declaration uses `sorry`"),
        message("information", TEMPLATE_EVIDENCE),
        message("information", "ProofMeshSelfcheckLean:4.36.0"),
    ];
    assert!(matches!(
        judge_with(&report(ok, &draft), true),
        Verdict::Passed(_)
    ));
    assert_eq!(
        fault(judge_with(&report(ok, &draft[..1]), true)),
        FailureClass::Environment
    );
}
