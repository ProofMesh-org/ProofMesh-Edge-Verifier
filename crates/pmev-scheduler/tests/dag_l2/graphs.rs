use super::*;

/// 随机图与逐轮删除的朴素算法比对，再随机推进，检查不变量。
#[test]
fn random_graphs_agree_with_a_naive_model() {
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut below = |n: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % n
    };
    let (mut cyclic, mut complete, mut failed) = (0, 0, 0);
    for _ in 0..400 {
        let n = 2 + below(8) as usize;
        let name = |i: usize| format!("Big.M{i}");
        let mut edges = vec![BTreeSet::new(); n];
        for (i, list) in edges.iter_mut().enumerate() {
            for d in 0..n {
                // 多数边指向编号小的模块；少量反向边会造出环。
                let odds = if d < i { 3 } else { 40 };
                if d != i && (i == n - 1 || below(odds) == 0) {
                    list.insert(d);
                }
            }
        }
        let manifest = Manifest {
            schema_version: 1,
            root: name(n - 1),
            modules: (0..n)
                .map(|i| {
                    let deps: Vec<String> = edges[i].iter().map(|&d| name(d)).collect();
                    proof(
                        &name(i),
                        &deps.iter().map(String::as_str).collect::<Vec<_>>(),
                    )
                })
                .collect(),
        };
        let mut left: BTreeSet<usize> = (0..n).collect();
        while let Some(i) = left.iter().copied().find(|&i| edges[i].is_disjoint(&left)) {
            left.remove(&i);
        }
        let plan = match parse(&manifest) {
            Err(error) => {
                assert_eq!(error, ManifestError::Cycle);
                assert!(!left.is_empty());
                cyclic += 1;
                continue;
            }
            Ok(plan) => plan,
        };
        assert!(left.is_empty());

        let mut progress = Progress::new(&plan);
        let mut done = BTreeSet::new();
        loop {
            let ready = progress.ready(&plan);
            for module in &ready {
                let deps = &plan.module(module).unwrap().deps;
                assert!(deps.iter().all(|d| done.contains(d)));
            }
            for module in ready {
                progress.start(&plan, module).unwrap();
            }
            let running = progress.running(&plan);
            if running.is_empty() {
                break;
            }
            let module = running[below(running.len() as u64) as usize];
            if below(12) == 0 {
                progress
                    .fail(&plan, module, FailureClass::Timeout, "")
                    .unwrap();
            } else {
                seal(&plan, &mut progress, module);
                done.insert(module.to_owned());
            }
            progress = Progress::from_json(&plan, &progress.to_json()).unwrap();
        }
        assert!(!progress.awaits_closure());
        if done.len() == n {
            assert_eq!(progress.outcome(&plan), Some(DagOutcome::Complete));
            assert!(progress.closure_sha256(&plan).is_some());
            complete += 1;
        } else {
            assert!(matches!(
                progress.outcome(&plan),
                Some(DagOutcome::Fault { .. })
            ));
            assert_eq!(progress.closure_sha256(&plan), None);
            failed += 1;
        }
    }
    assert!(cyclic > 20 && complete > 20 && failed > 20);
}
