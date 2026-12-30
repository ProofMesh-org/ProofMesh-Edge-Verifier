use super::*;

#[test]
fn a_swapped_private_sidecar_invalidates_the_artifact() {
    let root = tempfile::tempdir().unwrap();
    let files = BTreeMap::from([
        ("Big/Defs.olean".into(), b"public".to_vec()),
        ("Big/Defs.olean.server".into(), b"server".to_vec()),
        ("Big/Defs.olean.private".into(), b"private".to_vec()),
    ]);
    fs::create_dir(root.path().join("Big")).unwrap();
    for (name, content) in &files {
        fs::write(root.path().join(name), content).unwrap();
    }
    let olean_digests = digests(&files);
    let meta = ModuleArtifactMeta {
        module_name: "Big.Defs".into(),
        role: Role::Definitions,
        artifact_sha256: String::new(),
        public_olean_blake3: Some(olean_digests["Big/Defs.olean"].clone()),
        raw_kproof_sha256: String::new(),
        seal_kproof_sha256: None,
        olean_rel_paths: files.keys().cloned().collect(),
        olean_digests,
    };
    verify_tree(root.path(), &meta).unwrap();
    fs::write(root.path().join("Big/Defs.olean.private"), b"changed").unwrap();
    assert!(verify_tree(root.path(), &meta).is_err());
}
