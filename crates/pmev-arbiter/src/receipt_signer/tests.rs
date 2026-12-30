use super::*;
use pmev_contract::pm_v1::{FailureClass, Outcome};
use std::fs;

const KEY: &str = "receipt-key-0123456789abcdef01234567";
const OLD_KEY: &str = "retired-key-0123456789abcdef01234567";

fn key(secret: &str, kid: &str) -> ReceiptKey {
    ReceiptKey::new(secret, Some(kid.into())).unwrap()
}

fn signer(dir: &Path) -> ReceiptSigner {
    ReceiptSigner::new(dir, key(KEY, "k1"), Vec::new()).unwrap()
}

fn receipt() -> Receipt {
    Receipt {
        schema_version: 1,
        request_id: "pmjob-0123456789abcdef0123456789abcdef".into(),
        project_id: "goldbach".into(),
        bench_id: "lean4-proof".into(),
        manifest_version: "0.1.0".into(),
        work_id: "n42".into(),
        work_version: 3,
        delivery_id: "vj_1".into(),
        capability: "lean4:l1".into(),
        environment_id: "lean436-mathlib".into(),
        content_sha256: "a".repeat(64),
        lease_id: "lease-000000000001a4f2".into(),
        worker_id: "draft-0123456789ab".into(),
        epoch: 1,
        attempt: 1,
        outcome: Outcome::Passed,
        failure_class: None,
        trusted: true,
        detail: None,
    }
}

#[test]
fn payload_is_canonical_and_the_mac_matches_a_fixed_vector() {
    let dir = tempfile::tempdir().unwrap();
    let signed = signer(dir.path()).sign(&receipt()).unwrap();
    let expected = concat!(
        r#"{"attempt":1,"bench_id":"lean4-proof","capability":"lean4:l1","#,
        r#""content_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","#,
        r#""delivery_id":"vj_1","detail":null,"environment_id":"lean436-mathlib","epoch":1,"#,
        r#""failure_class":null,"lease_id":"lease-000000000001a4f2","manifest_version":"0.1.0","#,
        r#""outcome":"passed","project_id":"goldbach","#,
        r#""request_id":"pmjob-0123456789abcdef0123456789abcdef","schema_version":1,"#,
        r#""trusted":true,"work_id":"n42","work_version":3,"worker_id":"draft-0123456789ab"}"#,
    );
    assert_eq!(signed.payload, expected);
    assert_eq!(
        signed.mac,
        "da6c0ef7a2608267ae14163991ea6277b586ee82d130a5637493fc38958fa6e5"
    );
    assert_eq!(signed.kid.as_deref(), Some("k1"));
}

#[test]
fn refuses_drafts_and_inconsistent_receipts() {
    let dir = tempfile::tempdir().unwrap();
    let signer = signer(dir.path());
    let mut draft = receipt();
    draft.capability = DRAFT_CAPABILITY.into();
    assert!(matches!(
        signer.sign(&draft),
        Err(SignerError::DraftNotSignable)
    ));
    let mut bad = receipt();
    bad.failure_class = Some(FailureClass::Timeout);
    assert!(matches!(
        signer.issue(&bad),
        Err(SignerError::InvalidReceipt(_))
    ));
    assert!(!dir.path().join("signed_receipts").exists());
}

#[test]
fn rejects_weak_keys_and_ambiguous_key_ids() {
    for weak in [
        "",
        "short",
        &"x".repeat(31),
        &" ".repeat(40),
        &format!("pmt_{KEY}"),
    ] {
        assert!(matches!(
            ReceiptKey::new(weak, None),
            Err(SignerError::InvalidKey)
        ));
    }
    assert!(matches!(
        ReceiptKey::new(KEY, Some("a b".into())),
        Err(SignerError::InvalidKeyId)
    ));
    let dir = Path::new("unused");
    for retired in [
        vec![key(OLD_KEY, "k1")],
        vec![key(KEY, "k0"), key(OLD_KEY, "k0")],
    ] {
        assert!(matches!(
            ReceiptSigner::new(dir, key(KEY, "k1"), retired),
            Err(SignerError::DuplicateKeyId)
        ));
    }
}

#[test]
fn debug_output_never_contains_a_key() {
    let signer =
        ReceiptSigner::new(Path::new("state"), key(KEY, "k1"), vec![key(OLD_KEY, "k0")]).unwrap();
    for text in [format!("{signer:?}"), format!("{signer:#?}")] {
        assert!(text.contains("[REDACTED]") && text.contains("k0"));
        assert!(!text.contains(KEY) && !text.contains(OLD_KEY));
        assert!(!text.contains("0123456789abcdef"));
    }
}

#[test]
fn issue_is_idempotent_and_survives_rotation() {
    let dir = tempfile::tempdir().unwrap();
    let old = ReceiptSigner::new(dir.path(), key(OLD_KEY, "k0"), Vec::new()).unwrap();
    let first = old.issue(&receipt()).unwrap();
    assert_eq!(old.issue(&receipt()).unwrap(), first);

    let rotated = ReceiptSigner::new(dir.path(), key(KEY, "k1"), vec![key(OLD_KEY, "k0")]).unwrap();
    assert_eq!(rotated.issue(&receipt()).unwrap(), first);
    assert_eq!(rotated.sign(&receipt()).unwrap().kid.as_deref(), Some("k1"));

    // Without the retired key the old receipt is unusable and gets replaced.
    let forgetful = signer(dir.path());
    assert!(matches!(
        forgetful.load(&receipt()),
        Err(SignerError::Corrupt(_))
    ));
    let replaced = forgetful.issue(&receipt()).unwrap();
    assert_eq!(replaced.kid.as_deref(), Some("k1"));
    assert_eq!(forgetful.load(&receipt()).unwrap(), Some(replaced));
}

#[test]
fn load_detects_changed_files_and_changed_verdicts() {
    let dir = tempfile::tempdir().unwrap();
    let signer = signer(dir.path());
    let receipt = receipt();
    assert_eq!(signer.load(&receipt).unwrap(), None);
    let signed = signer.issue(&receipt).unwrap();
    let path = signer.sidecar_path(&receipt.request_id);

    let mut other = receipt.clone();
    other.attempt = 2;
    assert!(matches!(
        signer.load(&other),
        Err(SignerError::Corrupt("differs from the recorded verdict"))
    ));

    let mut forged = signed.clone();
    forged.payload = forged.payload.replace("\"attempt\":1", "\"attempt\":2");
    let mut unlabeled = signed.clone();
    unlabeled.kid = None;
    let mut upper = signed.clone();
    upper.mac = upper.mac.to_uppercase();
    for bad in [&forged, &unlabeled, &upper] {
        assert!(!signer.verify(bad));
        assert!(signer.persist(bad).is_err());
        fs::write(&path, serde_json::to_vec(bad).unwrap()).unwrap();
        assert!(matches!(
            signer.load(&receipt),
            Err(SignerError::Corrupt(_))
        ));
    }
    for bytes in [&b""[..], b"{}", b"null", &vec![b' '; 70_000]] {
        fs::write(&path, bytes).unwrap();
        assert!(matches!(
            signer.load(&receipt),
            Err(SignerError::Corrupt(_))
        ));
    }

    // Reformatting the payload keeps its meaning but not its MAC.
    let mut spaced = signed.clone();
    spaced.payload = spaced.payload.replace(",", ", ");
    assert!(!signer.verify(&spaced));

    signer.remove(&receipt.request_id).unwrap();
    signer.remove(&receipt.request_id).unwrap();
    assert_eq!(signer.load(&receipt).unwrap(), None);
}

#[test]
fn leaves_no_temporary_files_and_hides_request_ids() {
    let dir = tempfile::tempdir().unwrap();
    let signer = signer(dir.path());
    let mut hostile = receipt();
    hostile.request_id = "..".into();
    signer.issue(&hostile).unwrap();
    signer.issue(&receipt()).unwrap();
    let names: Vec<_> = fs::read_dir(dir.path().join("signed_receipts"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(names.len(), 2);
    assert!(names.iter().all(|n| n.len() == 69 && n.ends_with(".json")));
}

#[test]
fn other_lanes_name_the_canonical_worker() {
    for (capability, expected) in [
        ("lean4:l1", "edge"),
        ("lean4:l1-glue", "edge"),
        ("lean4:l2", "center"),
        ("lean4:axioms", "center"),
        ("lean4:certificate", "center"),
        ("lean4:module-build", "center"),
    ] {
        assert_eq!(receipt_worker_id(capability, "edge", "center"), expected);
    }
}

#[cfg(unix)]
#[test]
fn unix_modes_links_and_fifos() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let dir = tempfile::tempdir().unwrap();
    let signer = signer(dir.path());
    let receipt = receipt();
    signer.issue(&receipt).unwrap();
    let path = signer.sidecar_path(&receipt.request_id);
    let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&path), 0o600);
    assert_eq!(mode(path.parent().unwrap()), 0o700);

    let copy = dir.path().join("copy.json");
    fs::rename(&path, &copy).unwrap();
    symlink(&copy, &path).unwrap();
    assert!(matches!(
        signer.load(&receipt),
        Err(SignerError::Corrupt("sidecar is a symbolic link"))
    ));
    fs::remove_file(&path).unwrap();
    // Must return at once instead of waiting for a writer.
    let status = std::process::Command::new("mkfifo").arg(&path).status();
    assert!(status.unwrap().success());
    assert!(matches!(
        signer.load(&receipt),
        Err(SignerError::Corrupt("sidecar is not a regular file"))
    ));
}
