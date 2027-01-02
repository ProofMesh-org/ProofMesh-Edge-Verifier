use super::*;

#[test]
fn modules_come_after_their_dependencies() {
    let plan = plan();
    let order: Vec<_> = plan.modules().map(|m| m.module_name.as_str()).collect();
    // 并列时按清单中的先后。
    assert_eq!(
        order,
        ["Big.Defs", "Big.Side", "Big.A", "Big.B", "Big.Root"]
    );
    assert_eq!(plan.root().module_name, "Big.Root");
    let text = serde_json::to_string(&manifest()).unwrap();
    assert_eq!(plan.manifest_sha256(), sha(&text));
    assert_eq!(
        plan.assemble("Big.B", "theorem x").unwrap(),
        "import Big.A\nimport Init\ntheorem x"
    );
}

#[test]
fn bad_manifests_are_refused() {
    use ManifestError as E;
    type Change = fn(&mut Manifest);
    let cases: &[(Change, E)] = &[
        (|m| m.schema_version = 2, E::UnsupportedVersion),
        (|m| m.modules.clear(), E::ModuleCount),
        (|m| m.root = "Big.Gone".into(), E::MissingRoot),
        (|m| m.root = "Big.Defs".into(), E::RootIsNotAProof),
        // 环：不经过根、自环和整圈。
        (|m| m.modules[3].deps.push("Big.B".into()), E::Cycle),
        (|m| m.modules[1].deps.push("Big.Root".into()), E::Cycle),
        (
            |m| m.modules[3].deps.push("Big.A".into()),
            E::InvalidDependency("Big.A".into()),
        ),
        (
            |m| m.modules[3].deps.push("Big.Defs".into()),
            E::InvalidDependency("Big.A".into()),
        ),
        (
            |m| m.modules[3].deps.push("Big.Gone".into()),
            E::MissingDependency {
                module: "Big.A".into(),
                dependency: "Big.Gone".into(),
            },
        ),
        (
            |m| m.modules[3].deps.push("x\ny".repeat(9_999)),
            E::MissingDependency {
                module: "Big.A".into(),
                dependency: "an invalid name".into(),
            },
        ),
        (
            |m| m.modules[4].deps.push("Big.A".into()),
            E::DefinitionNeedsProof("Big.Defs".into()),
        ),
        (
            |m| m.modules.push(proof("Big.Extra", &["Big.Defs"])),
            E::Unreachable("Big.Extra".into()),
        ),
        // 重名，含只差大小写的。
        (
            |m| m.modules.push(proof("Big.A", &[])),
            E::DuplicateModule("Big.A".into()),
        ),
        (
            |m| m.modules.push(proof("big.a", &[])),
            E::DuplicateModule("big.a".into()),
        ),
        (
            |m| m.modules[1].signatures = m.modules[3].signatures.clone(),
            E::DuplicateConstant("Big.A.main".into()),
        ),
        (
            |m| m.modules[1].signatures[0] = "theorem propext : False".into(),
            E::DuplicateConstant("propext".into()),
        ),
        // 冒用库的名字，或与外部 import 同一首段。
        (
            |m| m.modules.push(proof("Mathlib.Extra", &[])),
            E::ReservedName("Mathlib.Extra".into()),
        ),
        (
            |m| m.modules.push(proof("MATHLIB", &[])),
            E::ReservedName("MATHLIB".into()),
        ),
        (
            |m| {
                m.modules[1].imports.insert("Big.Installed".into());
            },
            E::ReservedName("Big.Root".into()),
        ),
        (|m| m.modules[1].module_name = "../B".into(), E::InvalidName),
        (
            |m| m.modules[1].module_name = "Big.NUL".into(),
            E::InvalidName,
        ),
        (
            |m| m.modules[1].module_name = "Big.com1".into(),
            E::InvalidName,
        ),
        (
            |m| m.modules[1].source_sha256 = "AB".repeat(32),
            E::InvalidDigest("Big.B".into()),
        ),
        // 头部为空会让源码开头的 prelude 生效。
        (
            |m| m.modules[4].imports.clear(),
            E::InvalidImports("Big.Defs".into()),
        ),
        (
            |m| {
                m.modules[1].imports.insert("Init\nimport Evil".into());
            },
            E::InvalidImports("Big.B".into()),
        ),
        (
            |m| m.modules[1].signatures.clear(),
            E::InvalidSignatures("Big.B".into()),
        ),
        (
            |m| m.modules[4].signatures.push("theorem Big.x : True".into()),
            E::InvalidSignatures("Big.Defs".into()),
        ),
        (
            |m| m.modules[1].signatures[0] = "axiom Big.B.main : False".into(),
            E::InvalidSignatures("Big.B".into()),
        ),
        (
            |m| m.modules[1].signatures[0] = "theorem «Big» : True".into(),
            E::InvalidSignatures("Big.B".into()),
        ),
        (
            |m| m.modules[1].signatures[0] = "theorem Big.".into(),
            E::InvalidSignatures("Big.B".into()),
        ),
    ];
    for (i, (change, expected)) in cases.iter().enumerate() {
        let mut bad = manifest();
        change(&mut bad);
        let error = parse(&bad).unwrap_err();
        assert_eq!(error, *expected, "case {i}");
        assert!(error.to_string().len() < 700);
    }
}

#[test]
fn malformed_text_is_refused() {
    let good = serde_json::to_string(&manifest()).unwrap();
    let extra = good.replacen('{', "{\"x\":1,", 1);
    let role = good.replacen("\"definitions\"", "\"trusted\"", 1);
    let deep = "[".repeat(200_000);
    for text in ["", "{}", "null", &good[1..], &extra, &role, &deep] {
        assert_eq!(Plan::parse(text).unwrap_err(), ManifestError::Malformed);
    }
    let padded = good.clone() + &" ".repeat(MAX_MANIFEST_BYTES - good.len());
    assert!(Plan::parse(&padded).is_ok());
    assert_eq!(
        Plan::parse(&(padded + " ")).unwrap_err(),
        ManifestError::TooLarge
    );
}

/// 一条长链，每个模块最多再依赖前面的 `fan` 个。
fn chain(length: usize, fan: usize) -> Manifest {
    let name = |i: usize| format!("Big.M{i}");
    let modules = (0..length).map(|i| {
        let deps: Vec<String> = (i.saturating_sub(fan)..i).map(name).collect();
        proof(
            &name(i),
            &deps.iter().map(String::as_str).collect::<Vec<_>>(),
        )
    });
    Manifest {
        schema_version: 1,
        root: name(length - 1),
        // 倒序列出，拓扑排序不能依赖清单的次序。
        modules: modules.rev().collect(),
    }
}

#[test]
fn limits_are_exact() {
    assert_eq!(MAX_MANIFEST_BYTES, 2 * 1024 * 1024);
    assert_eq!(MAX_USER_MODULES, 64);
    assert_eq!(MAX_HOST_ANCHOR_MODULES, 1);
    assert_eq!(MAX_MODULES, 65);
    assert_eq!(MAX_DAG_MODULE_SOURCE_BYTES, 4 * 1024 * 1024);
    assert_eq!(MAX_DEFINITIONS_SOURCE_BYTES, 2 * 1024 * 1024);
    assert_eq!(MAX_USER_TOTAL_SOURCE_BYTES, 16 * 1024 * 1024);
    assert_eq!(MAX_HOST_ANCHOR_HEADROOM_BYTES, 64 * 1024);
    assert_eq!(MAX_TOTAL_SOURCE_BYTES, 16 * 1024 * 1024 + 64 * 1024);

    let plan = parse(&chain(MAX_MODULES, MAX_MODULES)).unwrap();
    assert_eq!(plan.modules().next().unwrap().module_name, "Big.M0");
    assert_eq!(
        parse(&chain(MAX_MODULES + 1, 1)).unwrap_err(),
        ManifestError::ModuleCount
    );

    let mut over_edges = chain(MAX_MODULES, 1);
    while over_edges
        .modules
        .iter()
        .map(|m| m.deps.len())
        .sum::<usize>()
        <= MAX_EDGES
    {
        over_edges.modules[0].deps.push("Big.M0".into());
    }
    assert_eq!(parse(&over_edges).unwrap_err(), ManifestError::TooManyEdges);
}

/// 定理数到上限、名字到最长时，进度仍不超过存储层的 2 MiB。
#[test]
fn the_largest_progress_fits_the_store() {
    let mut large = chain(32, 1);
    for (i, module) in large.modules.iter_mut().enumerate() {
        module.signatures = (0..128)
            .map(|j| format!("theorem {:x<256} : True", format!("t{i}_{j}_")))
            .collect();
    }
    let plan = parse(&large).unwrap();
    let progress = sealed(&plan);
    assert!(!progress.awaits_closure());
    assert_eq!(progress.outcome(&plan), Some(DagOutcome::Complete));
    assert!(progress.closure_sha256(&plan).is_some());
    let text = progress.to_json();
    // 失败说明最多再占几十 KiB：条数、长度都有上限，也不含需要长转义的控制字符。
    assert!(text.len() > 1_000_000 && text.len() < 2 * 1_024 * 1_024);
    assert_eq!(Progress::from_json(&plan, &text).unwrap(), progress);

    large.modules.push(proof("Big.One", &[]));
    assert_eq!(parse(&large).unwrap_err(), ManifestError::TooManyTheorems);
}

#[test]
fn sources_match_the_manifest() {
    let (manifest, plan) = (manifest(), plan());
    let good = sources(&manifest);
    assert_eq!(plan.check_sources(&good), Ok(()));

    let digest = manifest.modules[1].source_sha256.clone();
    let mut missing = good.clone();
    missing.remove(&digest);
    assert_eq!(
        plan.check_sources(&missing),
        Err(ManifestError::MissingSource("Big.B".into()))
    );
    let mut unused = good.clone();
    unused.insert(sha("x"), "x".into());
    assert_eq!(
        plan.check_sources(&unused),
        Err(ManifestError::UnusedSource)
    );
    let mut swapped = good.clone();
    swapped.insert(digest.clone(), "theorem Big.B.main : False := sorry".into());
    assert_eq!(
        plan.check_sources(&swapped),
        Err(ManifestError::SourceMismatch)
    );
    for bad in [
        "".to_owned(),
        "a\0".into(),
        "a".repeat(MAX_DAG_MODULE_SOURCE_BYTES + 1),
    ] {
        let mut large = good.clone();
        large.insert(digest.clone(), bad);
        assert_eq!(
            plan.check_sources(&large),
            Err(ManifestError::SourceTooLarge)
        );
    }
}

#[test]
fn grayscale_dag_64_modules_16_mib_total_and_4_mib_single_module_boundaries() {
    let exact_4m = format!(
        "theorem Big.B.main : Big.two = 2 := rfl\n{}",
        " ".repeat(MAX_DAG_MODULE_SOURCE_BYTES - "theorem Big.B.main : Big.two = 2 := rfl\n".len())
    );
    let mut m = manifest();
    m.modules[1].source_sha256 = sha(&exact_4m);
    let mut s = sources(&m);
    s.remove(&sha("theorem Big.B.main : Big.two = 2 := rfl\n"));
    s.insert(sha(&exact_4m), exact_4m);
    assert_eq!(parse(&m).unwrap().check_sources(&s), Ok(()));

    // 64 user modules (1 definitions + 63 proofs = 16 MiB exact) + 1 Host `PmSeal.Anchor`
    // seal root module (up to 64 KiB headroom) = 65 modules & 16 MiB + 64 KiB admitted!
    let mut modules = Vec::with_capacity(MAX_MODULES);
    let mut map = BTreeMap::new();
    let defs_src = DEFS.to_owned();
    map.insert(sha(&defs_src), defs_src.clone());
    modules.push(Module {
        module_name: "Gray.Defs".into(),
        role: Role::Definitions,
        source_sha256: sha(&defs_src),
        deps: Vec::new(),
        imports: BTreeSet::from(["Init".into()]),
        signatures: Vec::new(),
    });
    let remaining_user = MAX_USER_TOTAL_SOURCE_BYTES - defs_src.len();
    let user_proof_count = MAX_USER_MODULES - 1;
    for idx in 0..user_proof_count {
        let target_len = remaining_user / user_proof_count
            + usize::from(idx < remaining_user % user_proof_count);
        let name = format!("Gray.P{idx}");
        let sig = format!("theorem {name}.ok : Big.two = 2");
        let head = format!("{sig} := rfl\n");
        let code = format!("{head}{}", " ".repeat(target_len - head.len()));
        let digest = sha(&code);
        map.insert(digest.clone(), code);
        let deps = if idx == 0 {
            vec!["Gray.Defs".to_owned()]
        } else {
            vec!["Gray.Defs".to_owned(), format!("Gray.P{}", idx - 1)]
        };
        modules.push(Module {
            module_name: name,
            role: Role::Proof,
            source_sha256: digest,
            deps,
            imports: BTreeSet::new(),
            signatures: vec![sig],
        });
    }
    assert_eq!(modules.len(), MAX_USER_MODULES);
    assert_eq!(
        map.values().map(String::len).sum::<usize>(),
        MAX_USER_TOTAL_SOURCE_BYTES
    );

    let anchor_sig = "theorem PmSeal.Anchor.goal : Big.two = 2".to_owned();
    let anchor_head = format!("{anchor_sig} := Gray.P{}.ok\n", user_proof_count - 1);
    let anchor_code = format!(
        "{anchor_head}{}",
        " ".repeat(MAX_HOST_ANCHOR_HEADROOM_BYTES - anchor_head.len())
    );
    let anchor_sha = sha(&anchor_code);
    map.insert(anchor_sha.clone(), anchor_code);
    modules.push(Module {
        module_name: "PmSeal.Anchor".into(),
        role: Role::Proof,
        source_sha256: anchor_sha,
        deps: vec![
            "Gray.Defs".to_owned(),
            format!("Gray.P{}", user_proof_count - 1),
        ],
        imports: BTreeSet::from(["Init".into()]),
        signatures: vec![anchor_sig],
    });
    assert_eq!(modules.len(), MAX_MODULES);
    assert_eq!(
        map.values().map(String::len).sum::<usize>(),
        MAX_TOTAL_SOURCE_BYTES
    );

    let full_65 = Manifest {
        schema_version: 1,
        root: "PmSeal.Anchor".into(),
        modules,
    };
    let full_plan = parse(&full_65).unwrap();
    assert_eq!(full_plan.check_sources(&map), Ok(()));

    // 66 modules is rejected with ModuleCount.
    let mut over_66 = full_65.clone();
    over_66.modules.push(Module {
        module_name: "PmSeal.Extra".into(),
        role: Role::Proof,
        source_sha256: sha("theorem PmSeal.Extra.ok : True := trivial\n"),
        deps: vec!["PmSeal.Anchor".into()],
        imports: BTreeSet::from(["Init".into()]),
        signatures: vec!["theorem PmSeal.Extra.ok : True".into()],
    });
    over_66.root = "PmSeal.Extra".into();
    assert_eq!(parse(&over_66).unwrap_err(), ManifestError::ModuleCount);

    // +1 byte pushes total source past 16 MiB + 64 KiB.
    let mut over_total = full_65;
    let last = over_total.modules.last_mut().unwrap();
    let old_code = map.remove(&last.source_sha256).unwrap();
    let bigger = format!("{old_code} ");
    last.source_sha256 = sha(&bigger);
    map.insert(last.source_sha256.clone(), bigger);
    assert_eq!(
        parse(&over_total).unwrap().check_sources(&map),
        Err(ManifestError::SourceTooLarge)
    );

    // Pre-deduplication total > 16 MiB + 64 KiB via shared source_sha256 is also refused.
    let shared_code = format!("-- shared\n{}", " ".repeat(3_500_000));
    let shared_sha = sha(&shared_code);
    let mut shared_map = BTreeMap::from([
        (sha(DEFS), DEFS.to_owned()),
        (shared_sha.clone(), shared_code),
    ]);
    let mut shared_mods = vec![definitions("Gray.Defs", &[])];
    for idx in 0..5 {
        let name = format!("Gray.S{idx}");
        let deps = if idx == 0 {
            vec!["Gray.Defs".into()]
        } else {
            vec![format!("Gray.S{}", idx - 1)]
        };
        shared_mods.push(Module {
            module_name: name.clone(),
            role: Role::Proof,
            source_sha256: shared_sha.clone(),
            deps,
            imports: BTreeSet::new(),
            signatures: vec![format!("theorem {name}.ok : True")],
        });
    }
    let shared_manifest = Manifest {
        schema_version: 1,
        root: "Gray.S4".into(),
        modules: shared_mods,
    };
    assert_eq!(
        parse(&shared_manifest).unwrap().check_sources(&shared_map),
        Err(ManifestError::SourceTooLarge)
    );
    shared_map.clear();
}

#[test]
fn grayscale_definitions_budget_rejects_over_2_mib() {
    let make_defs = |prefix: &str, len: usize| {
        let head = format!("def {prefix} : Nat := 2\n");
        format!("{head}{}", " ".repeat(len - head.len()))
    };
    let root_src = "theorem Gray.Root.ok : True := trivial\n";
    let root_mod = |deps: &[&str]| Module {
        module_name: "Gray.Root".into(),
        role: Role::Proof,
        source_sha256: sha(root_src),
        deps: deps.iter().map(|d| (*d).to_owned()).collect(),
        imports: BTreeSet::from(["Init".into()]),
        signatures: vec!["theorem Gray.Root.ok : True".into()],
    };

    // Exact 2 MiB definitions module is accepted.
    let exact_2m = make_defs("Gray.d0", MAX_DEFINITIONS_SOURCE_BYTES);
    let ok_manifest = Manifest {
        schema_version: 1,
        root: "Gray.Root".into(),
        modules: vec![
            Module {
                module_name: "Gray.Defs".into(),
                role: Role::Definitions,
                source_sha256: sha(&exact_2m),
                deps: Vec::new(),
                imports: BTreeSet::from(["Init".into()]),
                signatures: Vec::new(),
            },
            root_mod(&["Gray.Defs"]),
        ],
    };
    let ok_sources = BTreeMap::from([
        (sha(&exact_2m), exact_2m),
        (sha(root_src), root_src.to_owned()),
    ]);
    assert_eq!(
        parse(&ok_manifest).unwrap().check_sources(&ok_sources),
        Ok(())
    );

    // Single definitions module of 2 MiB + 1 (still <= 4 MiB per-module cap) is rejected.
    let over_single = make_defs("Gray.d1", MAX_DEFINITIONS_SOURCE_BYTES + 1);
    let bad_single = Manifest {
        schema_version: 1,
        root: "Gray.Root".into(),
        modules: vec![
            Module {
                module_name: "Gray.Defs".into(),
                role: Role::Definitions,
                source_sha256: sha(&over_single),
                deps: Vec::new(),
                imports: BTreeSet::from(["Init".into()]),
                signatures: Vec::new(),
            },
            root_mod(&["Gray.Defs"]),
        ],
    };
    let bad_single_sources = BTreeMap::from([
        (sha(&over_single), over_single),
        (sha(root_src), root_src.to_owned()),
    ]);
    let err = parse(&bad_single)
        .unwrap()
        .check_sources(&bad_single_sources)
        .unwrap_err();
    assert_eq!(err, ManifestError::DefinitionsBudgetExceeded);
    assert_eq!(err.error_code(), "definitions_budget_exceeded");

    // Two definitions modules summing to 2 MiB + 1 are also rejected.
    let d_a = make_defs("Gray.da", 1024 * 1024);
    let d_b = make_defs("Gray.db", 1024 * 1024 + 1);
    let bad_multi = Manifest {
        schema_version: 1,
        root: "Gray.Root".into(),
        modules: vec![
            Module {
                module_name: "Gray.DefsA".into(),
                role: Role::Definitions,
                source_sha256: sha(&d_a),
                deps: Vec::new(),
                imports: BTreeSet::from(["Init".into()]),
                signatures: Vec::new(),
            },
            Module {
                module_name: "Gray.DefsB".into(),
                role: Role::Definitions,
                source_sha256: sha(&d_b),
                deps: vec!["Gray.DefsA".into()],
                imports: BTreeSet::new(),
                signatures: Vec::new(),
            },
            root_mod(&["Gray.DefsB"]),
        ],
    };
    let bad_multi_sources = BTreeMap::from([
        (sha(&d_a), d_a),
        (sha(&d_b), d_b),
        (sha(root_src), root_src.to_owned()),
    ]);
    assert_eq!(
        parse(&bad_multi).unwrap().check_sources(&bad_multi_sources),
        Err(ManifestError::DefinitionsBudgetExceeded)
    );
}

#[test]
fn sources_cannot_import_on_their_own() {
    for (text, refused) in [
        ("import Mathlib.Evil\ntheorem x", true),
        ("/- c -/import Mathlib.Evil", true),
        ("-- an import in a comment", true),
        ("def important := 1", false),
        ("def my_import := 1", false),
    ] {
        let mut manifest = manifest();
        manifest.modules[4].source_sha256 = sha(text);
        let mut sources = sources(&manifest);
        sources.remove(&sha(DEFS));
        sources.insert(sha(text), text.into());
        let expected = if refused {
            Err(ManifestError::ImportInSource("Big.Defs".into()))
        } else {
            Ok(())
        };
        assert_eq!(
            parse(&manifest).unwrap().check_sources(&sources),
            expected,
            "{text}"
        );
    }
}

/// 根的承诺覆盖它在别的模块里引用到的定义与命题，而不受证明写法影响。
#[test]
fn the_root_seal_covers_every_statement_and_definition() {
    let root = |m: &Manifest| parse(m).unwrap().seal("Big.Root").unwrap();
    let base = root(&manifest());
    let mut other_proof = manifest();
    other_proof.modules[3].source_sha256 = sha("another proof");
    assert_eq!(root(&other_proof), base);

    type Change = fn(&mut Manifest);
    let changes: [Change; 5] = [
        |m| m.modules[4].source_sha256 = sha("def Big.two : Nat := 3"),
        |m| m.modules[3].signatures[0] += " ",
        |m| m.modules[2].signatures[0] += " ",
        |m| {
            m.modules[4].imports.insert("Mathlib".into());
        },
        |m| m.modules[1].deps.push("Big.Side".into()),
    ];
    let mut seen = BTreeSet::from([base]);
    for change in changes {
        let mut changed = manifest();
        change(&mut changed);
        assert!(seen.insert(root(&changed)));
    }
}
