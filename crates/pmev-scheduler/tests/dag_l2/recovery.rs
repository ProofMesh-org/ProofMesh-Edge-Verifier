use super::*;

#[test]
fn a_failure_stops_new_work_and_the_order_of_reports_does_not_matter() {
    let plan = plan();
    let mut start = Progress::new(&plan);
    seal(&plan, &mut start, "Big.Defs");
    start.start(&plan, "Big.A").unwrap();
    start.start(&plan, "Big.Side").unwrap();

    let reports = [
        ("Big.A", FailureClass::Timeout),
        ("Big.Side", FailureClass::ProofRejected),
    ];
    let mut outcomes = Vec::new();
    for reversed in [false, true] {
        let mut progress = start.clone();
        let mut reports = reports;
        if reversed {
            reports.reverse();
        }
        for (i, (name, class)) in reports.into_iter().enumerate() {
            progress.fail(&plan, name, class, "").unwrap();
            progress.fail(&plan, name, class, "").unwrap();
            assert!(progress.ready(&plan).is_empty());
            if i == 0 && class == FailureClass::Timeout {
                // Side 可能还会被拒，先不下结论。
                assert_eq!(progress.outcome(&plan), None);
                assert_eq!(progress.running(&plan), ["Big.Side"]);
            }
        }
        assert!(progress
            .statuses(&plan)
            .contains(&("Big.Root", ModuleStatus::Skipped)));
        assert!(!progress.awaits_closure());
        outcomes.push(progress.outcome(&plan));
    }
    let rejected = Some(DagOutcome::Rejected {
        module: "Big.Side".into(),
    });
    assert_eq!(outcomes, [rejected.clone(), rejected]);

    // 在途模块可以正常收尾，但救不回整体。
    let mut progress = start;
    progress
        .fail(&plan, "Big.A", FailureClass::ResourceLimit, "")
        .unwrap();
    let late = certificate(&plan, &progress, "Big.Side");
    progress.seal(&plan, &late).unwrap();
    assert_eq!(
        progress.outcome(&plan),
        Some(DagOutcome::Fault {
            module: Some("Big.A".into()),
            class: FailureClass::ResourceLimit
        })
    );
    assert_eq!(
        progress.fail(&plan, "Big.A", FailureClass::Timeout, ""),
        Err(ProgressError::Conflict)
    );
}

#[test]
fn an_expired_dag_waits_for_nothing_but_keeps_what_was_decided() {
    let plan = plan();
    let mut start = Progress::new(&plan);
    assert_eq!(start.started_at_ms(), None);
    start.start_clock(7);
    start.start_clock(9);
    assert_eq!(start.started_at_ms(), Some(7));
    seal(&plan, &mut start, "Big.Defs");
    start.start(&plan, "Big.A").unwrap();
    let timeout = Some(DagOutcome::Fault {
        module: None,
        class: FailureClass::Timeout,
    });

    let mut late = start.clone();
    late.expire(&plan);
    late = Progress::from_json(&plan, &late.to_json()).unwrap();
    assert_eq!(late.outcome(&plan), timeout);
    assert!(late.ready(&plan).is_empty());
    assert_eq!(late.running(&plan), ["Big.A"]);
    assert_eq!(late.start(&plan, "Big.Side"), Err(ProgressError::NotReady));

    // 已知的故障比“到期”更具体；已定的结局到期后不变。
    let mut fault = start.clone();
    fault.start(&plan, "Big.Side").unwrap();
    let class = FailureClass::ResourceLimit;
    fault.fail(&plan, "Big.A", class, "").unwrap();
    assert_eq!(fault.outcome(&plan), None);
    fault.expire(&plan);
    let module = Some("Big.A".into());
    assert_eq!(
        fault.outcome(&plan),
        Some(DagOutcome::Fault { module, class })
    );
    let mut rejected = start;
    rejected
        .fail(&plan, "Big.A", FailureClass::ProofRejected, "")
        .unwrap();
    let mut complete = sealed(&plan);
    for progress in [&mut rejected, &mut complete] {
        let before = progress.clone();
        progress.expire(&plan);
        assert_eq!(*progress, before);
    }

    // 根模块正在执行时到期，晚到的根封口也不能把超时改写为 Complete。
    let mut racing = Progress::new(&plan);
    for name in ["Big.Defs", "Big.Side", "Big.A", "Big.B"] {
        seal(&plan, &mut racing, name);
    }
    racing.start(&plan, "Big.Root").unwrap();
    let root_cert = certificate(&plan, &racing, "Big.Root");
    racing.expire(&plan);
    assert_eq!(racing.outcome(&plan), timeout);
    racing.seal(&plan, &root_cert).unwrap();
    assert_eq!(racing.outcome(&plan), timeout);
    assert_eq!(racing.closure_sha256(&plan), None);
    assert!(!racing.awaits_closure());
    assert_eq!(
        racing.close(&plan, &closure(&plan)),
        Err(ProgressError::Conflict)
    );

    let mut unreviewed = legacy_pending_closure(&plan);
    unreviewed.expire(&plan);
    assert_eq!(unreviewed.outcome(&plan), timeout);
    assert!(!unreviewed.awaits_closure());
    assert_eq!(
        unreviewed.close(&plan, &closure(&plan)),
        Err(ProgressError::Conflict)
    );
}

#[test]
fn central_attempts_are_limited_across_restarts() {
    let plan = plan();
    let mut progress = Progress::new(&plan);
    assert_eq!(
        progress.begin_compile(&plan, "Big.Defs"),
        Err(ProgressError::NotRunning)
    );
    progress.start(&plan, "Big.Defs").unwrap();
    for more in [true, true, true, false, false] {
        assert_eq!(progress.begin_compile(&plan, "Big.Defs"), Ok(more));
        progress = Progress::from_json(&plan, &progress.to_json()).unwrap();
    }
    assert_eq!(progress.begin_closure(), Err(ProgressError::NotReady));
    // 按 D39 封口根模块后已闭环，无需单独的闭包计次。
    let mut complete = sealed(&plan);
    assert_eq!(complete.begin_closure(), Err(ProgressError::NotReady));
    // 遗留未闭环快照仍保留闭包计次上限。
    let mut progress = legacy_pending_closure(&plan);
    for more in [true, true, true, false] {
        assert_eq!(progress.begin_closure(), Ok(more));
        progress = Progress::from_json(&plan, &progress.to_json()).unwrap();
    }
}

#[test]
fn failure_details_are_bounded() {
    let names: Vec<String> = (0..MAX_MODULES - 1).map(|i| format!("Big.M{i}")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let mut modules = vec![proof("Big.Root", &names)];
    modules.extend(names.iter().map(|name| proof(name, &[])));
    let manifest = Manifest {
        modules,
        ..manifest()
    };
    let plan = parse(&manifest).unwrap();
    let mut progress = Progress::new(&plan);
    let detail = "\u{1}坏".repeat(200);
    assert_eq!(progress.ready(&plan).len(), names.len());
    for name in &names {
        progress.start(&plan, name).unwrap();
    }
    for name in &names {
        progress
            .fail(&plan, name, FailureClass::Timeout, &detail)
            .unwrap();
    }
    let kept: Vec<_> = names
        .iter()
        .filter_map(|name| progress.detail(&plan, name))
        .collect();
    assert_eq!(kept.len(), MAX_MODULES - 1);
    assert!(kept
        .iter()
        .all(|d| d.len() == 256 && d.starts_with(" 坏 坏")));
    let text = progress.to_json();
    assert_eq!(Progress::from_json(&plan, &text), Ok(progress));
}

#[test]
fn progress_survives_a_restart_at_every_step() {
    let plan = plan();
    let reload = |p: &Progress| Progress::from_json(&plan, &p.to_json()).unwrap();
    let mut progress = reload(&Progress::new(&plan));
    while let Some(name) = progress.ready(&plan).first().copied() {
        progress.start(&plan, name).unwrap();
        progress = reload(&progress);
        // 在途的模块按同一份订单重派。
        assert_eq!(progress.running(&plan), [name]);
        seal(&plan, &mut progress, name);
        progress = reload(&progress);
    }
    let reloaded = reload(&progress);
    assert_eq!(reloaded.outcome(&plan), Some(DagOutcome::Complete));
    assert_eq!(
        reloaded.closure_sha256(&plan),
        Some(sha("artifact of Big.Root").as_str())
    );
}

#[test]
fn corrupt_progress_never_counts_as_sealed() {
    let plan = plan();
    let mut progress = sealed(&plan);
    progress.close(&plan, &closure(&plan)).unwrap();
    let good: serde_json::Value = serde_json::from_str(&progress.to_json()).unwrap();
    let bad = |change: &dyn Fn(&mut serde_json::Value)| {
        let mut value = good.clone();
        change(&mut value);
        assert_ne!(value, good);
        assert_eq!(
            Progress::from_json(&plan, &value.to_string()),
            Err(ProgressError::Corrupt),
            "{value}"
        );
    };
    bad(&|v| v["schema_version"] = 2.into());
    bad(&|v| v["manifest_sha256"] = sha("x").into());
    bad(&|v| v["modules"].as_array_mut().unwrap().truncate(4));
    bad(&|v| v["extra"] = 1.into());
    // 上游未封口，下游却已封口；或仍有模块未封口，闭包却已通过。
    bad(&|v| v["modules"][4] = "waiting".into());
    bad(&|v| v["modules"][0] = "waiting".into());
    bad(&|v| v["modules"][0] = "building".into());
    bad(&|v| v["modules"][1]["sealed"]["artifact"] = "x".into());
    bad(&|v| v["modules"][1]["sealed"]["theorems"] = serde_json::json!({}));
    bad(&|v| v["modules"][1]["sealed"]["theorems"]["Big.B.main"] = "x".into());
    bad(&|v| v["central_attempts"] = serde_json::json!([]));
    bad(&|v| v["details"]["1"] = "of a sealed module".into());
    bad(&|v| v["details"]["9"] = "of no module".into());
    for text in ["", "{}", "null"] {
        assert_eq!(
            Progress::from_json(&plan, text),
            Err(ProgressError::Corrupt)
        );
    }
}
