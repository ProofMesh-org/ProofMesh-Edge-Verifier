use super::*;

#[test]
fn modules_wait_for_all_their_dependencies() {
    let plan = plan();
    let mut progress = Progress::new(&plan);
    assert_eq!(progress.ready(&plan), ["Big.Defs"]);
    assert_eq!(progress.start(&plan, "Big.A"), Err(ProgressError::NotReady));
    assert_eq!(progress.order(&plan, "Big.A"), None);
    assert_eq!(progress.assumptions(&plan, "Big.A"), None);
    assert_eq!(
        progress.start(&plan, "Big.Gone"),
        Err(ProgressError::UnknownModule)
    );

    seal(&plan, &mut progress, "Big.Defs");
    assert_eq!(progress.ready(&plan), ["Big.Side", "Big.A"]);
    progress.start(&plan, "Big.A").unwrap();
    progress.start(&plan, "Big.A").unwrap();
    assert_eq!(progress.ready(&plan), ["Big.Side"]);
    assert_eq!(progress.running(&plan), ["Big.A"]);
    seal(&plan, &mut progress, "Big.A");
    seal(&plan, &mut progress, "Big.B");
    assert_eq!(
        progress.start(&plan, "Big.Root"),
        Err(ProgressError::NotReady)
    );
    seal(&plan, &mut progress, "Big.Side");
    let order = progress.order(&plan, "Big.Root").unwrap();
    let names: Vec<_> = order.dependencies.keys().map(String::as_str).collect();
    assert_eq!(names, ["Big.A", "Big.B", "Big.Defs", "Big.Side"]);
}

/// 伪造上游与 D39 封口公理收紧：换产物、漏报、多报，或携带任何非空 `assumed`。
#[test]
fn forged_dependencies_are_refused() {
    let plan = plan();
    let mut progress = Progress::new(&plan);
    for name in ["Big.Defs", "Big.Side", "Big.A"] {
        seal(&plan, &mut progress, name);
    }
    progress.start(&plan, "Big.B").unwrap();
    // 合成器仍可经 assumptions 查询上游已封口定理的类型摘要用于替换与核对。
    let expected_type = kind("Big.A.main");
    assert_eq!(
        progress.assumptions(&plan, "Big.B"),
        Some(BTreeMap::from([("Big.A.main", expected_type.as_str())]))
    );
    let good = certificate(&plan, &progress, "Big.B");
    // 间接上游 Defs 也在内，无关的 Side 不在；按 D39 assumed 必须为空。
    assert_eq!(good.dependencies.len(), 2);
    assert!(good.assumed.is_empty());

    use ProgressError as E;
    type Change = fn(&mut Certificate);
    let cases: &[(Change, E)] = &[
        (
            |c| {
                c.dependencies.insert("Big.A".into(), sha("forged"));
            },
            E::DependencyMismatch,
        ),
        (
            |c| {
                c.dependencies.remove("Big.Defs");
            },
            E::DependencyMismatch,
        ),
        (
            |c| {
                c.dependencies
                    .insert("Big.Side".into(), sha("artifact of Big.Side"));
            },
            E::DependencyMismatch,
        ),
        // D39：即使名字和类型都与上游已封口定理完全一致，非空 assumed 也一律拒绝。
        (
            |c| {
                c.assumed.insert("Big.A.main".into(), kind("Big.A.main"));
            },
            E::UnexpectedAxiom,
        ),
        // 名字对，类型不对。
        (
            |c| {
                c.assumed.insert("Big.A.main".into(), sha("False"));
            },
            E::UnexpectedAxiom,
        ),
        // 已封口，但不是 B 的上游。
        (
            |c| {
                c.assumed
                    .insert("Big.Side.main".into(), kind("Big.Side.main"));
            },
            E::UnexpectedAxiom,
        ),
        // 不按前缀放行，也不能假设自己。
        (
            |c| {
                c.assumed.insert("Big.A.main.x".into(), kind("Big.A.main"));
            },
            E::UnexpectedAxiom,
        ),
        (
            |c| {
                c.assumed.insert("Big.B.main".into(), kind("Big.B.main"));
            },
            E::UnexpectedAxiom,
        ),
        (
            |c| {
                c.axioms.insert("sorryAx".into());
            },
            E::UnexpectedAxiom,
        ),
        // 封口命题不能混进内核公理一栏绕过类型比对。
        (
            |c| {
                c.axioms.insert("Big.A.main".into());
            },
            E::UnexpectedAxiom,
        ),
        (|c| c.theorems.clear(), E::TheoremMismatch),
        (
            |c| {
                c.theorems.insert("Big.B.extra".into(), kind("x"));
            },
            E::TheoremMismatch,
        ),
        (
            |c| {
                c.theorems.insert("Big.B.main".into(), "x".into());
            },
            E::InvalidCertificate,
        ),
        (|c| c.artifact_sha256 = "x".into(), E::InvalidCertificate),
        (|c| c.module_name = "Big.Gone".into(), E::UnknownModule),
        (|c| c.module_name = "Big.A".into(), E::TheoremMismatch),
    ];
    let before = progress.clone();
    for (i, (change, expected)) in cases.iter().enumerate() {
        let mut bad = good.clone();
        change(&mut bad);
        assert_eq!(progress.seal(&plan, &bad), Err(*expected), "case {i}");
        assert_eq!(progress, before, "case {i}");
    }
    progress.seal(&plan, &good).unwrap();
    progress.seal(&plan, &good).unwrap();

    // 已封口的结论不能被改写。
    let mut other = good.clone();
    other.artifact_sha256 = sha("other");
    assert_eq!(progress.seal(&plan, &other), Err(E::Conflict));
    let mut other = good;
    other.theorems.insert("Big.B.main".into(), kind("other"));
    assert_eq!(progress.seal(&plan, &other), Err(E::Conflict));
    assert_eq!(
        progress.fail(&plan, "Big.B", FailureClass::ProofRejected, ""),
        Err(E::Conflict)
    );
}

#[test]
fn sealing_needs_a_started_module() {
    let plan = plan();
    let mut progress = Progress::new(&plan);
    let certificate = certificate(&plan, &progress, "Big.Defs");
    assert_eq!(
        progress.seal(&plan, &certificate),
        Err(ProgressError::NotRunning)
    );
    assert_eq!(
        progress.fail(&plan, "Big.Defs", FailureClass::Timeout, ""),
        Err(ProgressError::NotRunning)
    );
}

/// D39：根模块自身以完整闭包证书封口时即直接闭环，无需第二轮内核复核；
/// 同时继续拒绝伪造证书，并兼容遗留 `closure = pending` 快照。
#[test]
fn completion_needs_the_closure_review() {
    let plan = plan();
    let mut early = Progress::new(&plan);
    for name in ["Big.Defs", "Big.Side", "Big.A", "Big.B"] {
        seal(&plan, &mut early, name);
    }
    // 根模块尚未封口：整体仍未完成，不能提前 close。
    assert!(!early.awaits_closure());
    assert_eq!(early.outcome(&plan), None);
    assert_eq!(early.closure_sha256(&plan), None);
    assert_eq!(
        early.close(&plan, &closure(&plan)),
        Err(ProgressError::NotReady)
    );
    assert_eq!(
        early.fail_closure(FailureClass::ResourceLimit),
        Err(ProgressError::NotReady)
    );

    // 根模块携带非空 assumed 时不得封口，也不得闭环。
    early.start(&plan, "Big.Root").unwrap();
    let root_cert = certificate(&plan, &early, "Big.Root");
    let mut bad_root = root_cert.clone();
    bad_root
        .assumed
        .insert("Big.B.main".into(), kind("Big.B.main"));
    assert_eq!(
        early.seal(&plan, &bad_root),
        Err(ProgressError::UnexpectedAxiom)
    );
    assert_eq!(early.outcome(&plan), None);
    assert_eq!(early.closure_sha256(&plan), None);

    // 根模块以合法完整闭包证书（assumed 为空、仅标准内核公理）封口后，直接达成 Complete。
    early.seal(&plan, &root_cert).unwrap();
    early.seal(&plan, &root_cert).unwrap();
    assert_eq!(early.outcome(&plan), Some(DagOutcome::Complete));
    assert!(!early.awaits_closure());
    assert_eq!(
        early.closure_sha256(&plan),
        Some(root_cert.artifact_sha256.as_str())
    );
    assert_eq!(
        early.fail_closure(FailureClass::ResourceLimit),
        Err(ProgressError::Conflict)
    );

    // `ClosureCertificate::from_root` 与 `close_from_root` 直接复用根证书且校验不变量。
    let derived = ClosureCertificate::from_root(&plan, &root_cert).unwrap();
    assert_eq!(derived.manifest_sha256, plan.manifest_sha256());
    assert_eq!(derived.definitions, closure(&plan).definitions);
    assert_eq!(derived.theorems, root_cert.theorems);
    early.close(&plan, &derived).unwrap();
    early.close_from_root(&plan, &root_cert).unwrap();
    assert_eq!(
        ClosureCertificate::from_root(&plan, &bad_root),
        Err(ProgressError::UnexpectedAxiom)
    );
    let mut wrong_artifact = root_cert.clone();
    wrong_artifact.artifact_sha256 = sha("other-root-closure");
    assert_eq!(
        early.close_from_root(&plan, &wrong_artifact),
        Err(ProgressError::Conflict)
    );
    let mut non_root_cert = root_cert.clone();
    non_root_cert.module_name = "Big.B".into();
    assert_eq!(
        ClosureCertificate::from_root(&plan, &non_root_cert),
        Err(ProgressError::InvalidCertificate)
    );

    // 遗留 `closure = pending` 快照仍必须逐项校验闭包证书后才可关闭。
    let mut progress = legacy_pending_closure(&plan);
    assert!(progress.awaits_closure());
    assert_eq!(progress.outcome(&plan), None);
    assert_eq!(progress.closure_sha256(&plan), None);
    use ProgressError as E;
    type Change = fn(&mut ClosureCertificate);
    let cases: &[(Change, E)] = &[
        (|c| c.manifest_sha256 = sha("x"), E::DependencyMismatch),
        (|c| c.definitions.clear(), E::DependencyMismatch),
        (
            |c| {
                c.definitions.insert("Big.Defs".into(), sha("x"));
            },
            E::DependencyMismatch,
        ),
        (
            |c| {
                c.theorems.insert("Big.Root.main".into(), kind("True"));
            },
            E::TheoremMismatch,
        ),
        (|c| c.theorems.clear(), E::TheoremMismatch),
        // 闭包里不得再剩封口公理，哪怕是如实封口的。
        (
            |c| {
                c.axioms.insert("Big.A.main".into());
            },
            E::UnexpectedAxiom,
        ),
        (
            |c| {
                c.axioms.insert("sorryAx".into());
            },
            E::UnexpectedAxiom,
        ),
    ];
    for (i, (change, expected)) in cases.iter().enumerate() {
        let mut bad = closure(&plan);
        change(&mut bad);
        assert_eq!(progress.close(&plan, &bad), Err(*expected), "case {i}");
        assert_eq!(progress.outcome(&plan), None, "case {i}");
        // 即使在已通过根封口自动闭环的进度上，伪造的闭包证书同样被拒。
        assert_eq!(early.close(&plan, &bad), Err(*expected), "early case {i}");
    }

    let mut limited = progress.clone();
    limited.fail_closure(FailureClass::ResourceLimit).unwrap();
    limited.fail_closure(FailureClass::ResourceLimit).unwrap();
    let fault = |class| {
        Some(DagOutcome::Fault {
            module: None,
            class,
        })
    };
    assert_eq!(limited.outcome(&plan), fault(FailureClass::ResourceLimit));
    assert_eq!(limited.close(&plan, &closure(&plan)), Err(E::Conflict));

    // 中心自相矛盾时不能把责任算到证明上。
    let mut contradicted = progress.clone();
    contradicted
        .fail_closure(FailureClass::ProofRejected)
        .unwrap();
    assert_eq!(
        contradicted.outcome(&plan),
        fault(FailureClass::Environment)
    );

    // 遗留快照可经 `close_from_root` 直接用根证书关闭。
    let mut via_root = progress.clone();
    via_root.close_from_root(&plan, &root_cert).unwrap();
    assert_eq!(via_root.outcome(&plan), Some(DagOutcome::Complete));
    assert_eq!(
        via_root.closure_sha256(&plan),
        Some(root_cert.artifact_sha256.as_str())
    );

    progress.close(&plan, &closure(&plan)).unwrap();
    progress.close(&plan, &closure(&plan)).unwrap();
    assert_eq!(progress.outcome(&plan), Some(DagOutcome::Complete));
    assert!(!progress.awaits_closure());
    assert_eq!(
        progress.fail_closure(FailureClass::ResourceLimit),
        Err(E::Conflict)
    );
}
