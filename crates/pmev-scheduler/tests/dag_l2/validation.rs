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
    let plan = parse(&chain(MAX_MODULES, 1)).unwrap();
    assert_eq!(plan.modules().next().unwrap().module_name, "Big.M0");
    assert_eq!(
        parse(&chain(MAX_MODULES + 1, 1)).unwrap_err(),
        ManifestError::ModuleCount
    );

    // 8 + ... 使边数恰为上限：去掉前几个模块缺的，再补齐。
    let mut dense = chain(1_000, 9);
    let edges = |m: &Manifest| m.modules.iter().map(|m| m.deps.len()).sum::<usize>();
    let mut i = 0;
    while edges(&dense) > MAX_EDGES {
        dense.modules[i].deps.remove(0);
        i += 1;
    }
    assert_eq!(edges(&dense), MAX_EDGES);
    assert!(parse(&dense).is_ok());
    dense.modules[0].deps.insert(0, "Big.M0".into());
    assert_eq!(parse(&dense).unwrap_err(), ManifestError::TooManyEdges);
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
    for bad in ["".to_owned(), "a\0".into(), "a".repeat(2 * 1_024 * 1_024)] {
        let mut large = good.clone();
        large.insert(digest.clone(), bad);
        assert_eq!(
            plan.check_sources(&large),
            Err(ManifestError::SourceTooLarge)
        );
    }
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
