fn import_assignment_catalog(
    store: &Store,
    ext_built: &BuiltPack,
    verified_ext_manifest: &pmev_cas::packfile::VerifiedManifest,
) -> ModuleIndexCatalog {
    let profiles = BTreeMap::from([
        ("Community.LeafA", (1_000, 512)), // fast & light -> CompileFromSource
        ("Community.MidB", (1_500, 768)),  // fast & light, depends on LeafA + Mathlib.Base
        ("Community.Slow", (20_000, 512)), // > 15s -> Precompiled (CompileTooSlow)
        ("Community.Heavy", (1_000, 8_192)), // > 4096 MB -> Precompiled (TooMuchMemory)
        ("Community.Unmeasured", (0, 0)),  // unmeasured -> Precompiled (Unmeasured)
        ("Community.Cached", (1_000, 512)), // all 3 D7 files cached -> AlreadyCached -> Precompiled
    ]);
    let sources = BTreeMap::from([
        (
            "Community.LeafA",
            (
                "import Mathlib.Base\ntheorem leafA : True := trivial\n",
                vec!["Mathlib.Base"],
            ),
        ),
        (
            "Community.MidB",
            (
                "import Community.LeafA\nimport Mathlib.Base\ntheorem midB : True := leafA\n",
                vec!["Community.LeafA", "Mathlib.Base"],
            ),
        ),
        (
            "Community.Slow",
            ("theorem slow : True := trivial\n", vec![]),
        ),
        (
            "Community.Heavy",
            ("theorem heavy : True := trivial\n", vec![]),
        ),
        (
            "Community.Unmeasured",
            ("theorem unmeasured : True := trivial\n", vec![]),
        ),
        (
            "Community.Cached",
            ("theorem cached : True := trivial\n", vec![]),
        ),
    ]);
    let index_doc = make_index_doc(ext_built, ENV_ID, &profiles, &sources);
    let index_json = serde_json::to_vec_pretty(&index_doc).unwrap();
    let parsed_doc = ModuleIndexCatalog::parse_index_json(&index_json).unwrap();
    assert_eq!(
        import_index_into_store(store, &parsed_doc, verified_ext_manifest, None, true).unwrap(),
        6
    );
    ModuleIndexCatalog::from_json(&index_json).unwrap()
}
