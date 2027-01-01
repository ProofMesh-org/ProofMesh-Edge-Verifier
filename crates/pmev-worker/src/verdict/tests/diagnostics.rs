#[test]
fn source_errors_need_exit_code_one() {
    let lines = [
        message("information", "#check output"),
        message("warning", "w"),
        message("error", "type mismatch"),
    ];
    match judge(&report(Termination::Exited(1), &lines)) {
        Verdict::Rejected(text) => assert_eq!(
            text,
            "<stdin>:3:1: error: type mismatch\n<stdin>:3:1: warning: w"
        ),
        other => panic!("{other:?}"),
    }
    for odd in [
        Termination::Exited(2),
        Termination::Exited(-1),
        Termination::Signaled(11),
    ] {
        assert_eq!(
            fault(judge(&report(odd, &lines))),
            FailureClass::Environment
        );
    }
    assert_eq!(
        fault(judge(&report(Termination::Exited(1), &[]))),
        FailureClass::Environment
    );
}

#[test]
fn a_missing_import_is_an_environment_fault() {
    // 取自 Lean 4.36.0 的真实输出。
    let line = r#"{"caption":"","data":"object file '/x/Conj/P.olean' of module Conj.P does not exist","endPos":null,"fileName":"<stdin>","isSilent":false,"keepFullRange":false,"kind":"[anonymous]","pos":{"column":0,"line":1},"severity":"error"}"#;
    let verdict = judge(&report(Termination::Exited(1), &[line.to_owned()]));
    assert_eq!(fault(verdict), FailureClass::Environment);
    let lines = [
        message("warning", &"deprecated".repeat(900)),
        line.to_owned(),
    ];
    let Verdict::Fault(submission) = judge(&report(Termination::Exited(1), &lines)) else {
        panic!("expected import fault");
    };
    let EdgeResult::InfraFault(fault) = *submission.result else {
        panic!("expected environment fault");
    };
    let detail = fault.detail.unwrap();
    assert!(detail.starts_with("<stdin>:1:0: error: object file"));
    assert!(detail.len() <= MAX_DETAIL_LEN);
}

#[test]
fn paths_and_tokens_are_removed_before_truncation() {
    let mut redact = Redactor::default();
    let root = if cfg!(windows) {
        r"C:\Users\alice\jobs"
    } else {
        "/home/alice/jobs"
    };
    redact.add(std::path::Path::new(root), "<job>");
    let text = redact.clean(&format!("at {root}/x and {root}"));
    assert_eq!(text, "at <job>/x and <job>");
    if cfg!(windows) {
        assert_eq!(redact.clean(r"c:\users\ALICE\jobs\y"), r"<job>\y");
        assert_eq!(redact.clean("C:/Users/alice/jobs/y"), "<job>/y");
    }
    // 让令牌跨过每一个可能的切口。
    for pad in 1_900..2_200 {
        let data = format!(
            "{}pmt_{}{}",
            "x".repeat(pad),
            "s".repeat(60),
            "\u{4e2d}".repeat(3_000)
        );
        let mut lines = good();
        lines.insert(0, message("warning", &data));
        match judge(&report(Termination::Exited(0), &lines)) {
            Verdict::Passed(Some(text)) => {
                assert!(text.len() <= MAX_DETAIL_LEN);
                assert!(!text.contains("ssss"), "{pad}");
                assert!(text.ends_with("ProofMeshSelfcheckLean:4.36.0"));
            }
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn hostile_output_is_ignored_not_trusted() {
    let mut run = report(Termination::Exited(1), &[]);
    run.stdout.bytes = b"\xff\xfe{\"severity\":\"error\"}\n[1,2]\n{\"severity\":3}\nnull".to_vec();
    assert_eq!(fault(judge(&run)), FailureClass::Environment);
    for bad in [
        "'a' depends on axioms: [",
        "'a' depends on axioms: []",
        "'a' depends on axioms: [x,]",
        "'a",
        "",
    ] {
        assert_eq!(axiom_report(bad), None, "{bad}");
    }
}
