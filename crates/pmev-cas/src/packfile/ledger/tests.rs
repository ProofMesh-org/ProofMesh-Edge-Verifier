use super::super::testing::{key, trust_root, Fixture};
use super::super::{sign_manifest, sign_trust_root};
use super::*;

fn chain() -> (TrustRoot, Vec<u8>, TrustRoot, Vec<u8>, TrustRoot) {
    let v1 = trust_root(1, 2, &[key(1), key(2), key(3)]);
    let v2 = trust_root(2, 2, &[key(2), key(3), key(4)]);
    let v3 = trust_root(3, 2, &[key(3), key(4), key(5)]);
    let doc2 = sign_trust_root(&v2, &[key(1), key(2), key(3), key(4)]).unwrap();
    let doc3 = sign_trust_root(&v3, &[key(2), key(3), key(4), key(5)]).unwrap();
    (v1, doc2, v2, doc3, v3)
}

#[test]
fn ledger_persists_multi_step_rotations_and_replays_on_restart() {
    let dir = tempfile::tempdir().unwrap();
    let ledger_dir = dir.path().join("trust-roots");
    let (v1, doc2, v2, doc3, v3) = chain();

    let mut ledger = TrustRootLedger::open(v1.clone(), &ledger_dir).unwrap();
    assert_eq!(ledger.version(), 1);
    assert_eq!(ledger.root(), &v1);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&ledger_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
    }

    assert_eq!(ledger.apply_rotation(&doc2).unwrap(), 2);
    assert_eq!(ledger.root(), &v2);
    assert_eq!(ledger.apply_rotation(&doc3).unwrap(), 3);
    assert_eq!(ledger.root(), &v3);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(ledger_dir.join("v2.pmroot"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // 重启后从创世根重放 v2 与 v3，结果完全一致。
    drop(ledger);
    let reopened = TrustRootLedger::open(v1, &ledger_dir).unwrap();
    assert_eq!(reopened.version(), 3);
    assert_eq!(reopened.root(), &v3);

    let fixture = Fixture::new();
    let old_toc = sign_manifest(&fixture.pack.manifest, &[key(1), key(2)]).unwrap();
    let new_toc = sign_manifest(&fixture.pack.manifest, &[key(4), key(5)]).unwrap();
    assert!(reopened.store().open_manifest(&old_toc).is_err());
    assert!(reopened.store().open_manifest(&new_toc).is_ok());

    // 配置里的创世根升级到 v2 后，已有 v2.pmroot 不阻塞启动，仍能重放 v3.pmroot。
    let bumped = TrustRootLedger::open(v2, &ledger_dir).unwrap();
    assert_eq!(bumped.version(), 3);
    assert_eq!(bumped.root(), &v3);
}

#[test]
fn ledger_rejects_rollback_skips_and_forged_rotations_without_mutating_disk() {
    let dir = tempfile::tempdir().unwrap();
    let ledger_dir = dir.path().join("trust-roots");
    let (v1, doc2, _v2, doc3, _v3) = chain();

    let mut ledger = TrustRootLedger::open(v1.clone(), &ledger_dir).unwrap();
    // 跳版本（v1 -> v3）被拒且不落盘。
    assert!(matches!(
        ledger.apply_rotation(&doc3),
        Err(TrustRootLedgerError::Pack(PackError::RootVersion {
            current: 1,
            got: 3
        }))
    ));
    assert!(!ledger_dir.join("v3.pmroot").exists());

    // 伪造签名被拒且不落盘。
    let forged = sign_trust_root(&trust_root(2, 2, &[key(8), key(9)]), &[key(8), key(9)]).unwrap();
    assert!(matches!(
        ledger.apply_rotation(&forged),
        Err(TrustRootLedgerError::Pack(PackError::Untrusted { .. }))
    ));
    assert!(!ledger_dir.join("v2.pmroot").exists());

    // 正常推进到 v3 后，回滚到 v2 或重放 v1 均被拒绝。
    assert_eq!(ledger.apply_rotation(&doc2).unwrap(), 2);
    assert_eq!(ledger.apply_rotation(&doc3).unwrap(), 3);
    assert!(matches!(
        ledger.apply_rotation(&doc2),
        Err(TrustRootLedgerError::Pack(PackError::RootVersion {
            current: 3,
            got: 2
        }))
    ));
    // 历史 v1 文档的旧密钥已失效（Untrusted），即使由当前 v3 密钥重签回滚也被 RootVersion 拒绝。
    let old_doc1 = sign_trust_root(&v1, &[key(1), key(2)]).unwrap();
    assert!(matches!(
        ledger.apply_rotation(&old_doc1),
        Err(TrustRootLedgerError::Pack(PackError::Untrusted { .. }))
    ));
    let resigned_doc1 = sign_trust_root(&v1, &[key(3), key(4)]).unwrap();
    assert!(matches!(
        ledger.apply_rotation(&resigned_doc1),
        Err(TrustRootLedgerError::Pack(PackError::RootVersion {
            current: 3,
            got: 1
        }))
    ));
    assert_eq!(ledger.version(), 3);
}

#[test]
fn ledger_open_fails_closed_on_gaps_corruption_and_bad_filenames() {
    let (v1, doc2, _v2, doc3, _v3) = chain();

    // 缺 v2.pmroot、只有 v3.pmroot -> VersionGap。
    let gap_dir = tempfile::tempdir().unwrap();
    fs::write(gap_dir.path().join("v3.pmroot"), &doc3).unwrap();
    assert!(matches!(
        TrustRootLedger::open(v1.clone(), gap_dir.path()),
        Err(TrustRootLedgerError::VersionGap {
            expected: 2,
            found: 3
        })
    ));

    // 损坏的 v2.pmroot -> InvalidEntry（绝不静默跳过）。
    let corrupt_dir = tempfile::tempdir().unwrap();
    let mut bad_doc2 = doc2.clone();
    *bad_doc2.last_mut().unwrap() ^= 0xff;
    fs::write(corrupt_dir.path().join("v2.pmroot"), &bad_doc2).unwrap();
    assert!(matches!(
        TrustRootLedger::open(v1.clone(), corrupt_dir.path()),
        Err(TrustRootLedgerError::InvalidEntry { .. })
    ));

    // 超长文件 -> TooLarge。
    let big_dir = tempfile::tempdir().unwrap();
    fs::write(
        big_dir.path().join("v2.pmroot"),
        vec![0u8; MAX_TRUST_ROOT_LEN + 1],
    )
    .unwrap();
    assert!(matches!(
        TrustRootLedger::open(v1.clone(), big_dir.path()),
        Err(TrustRootLedgerError::TooLarge { version: 2 })
    ));

    // 非规范文件名（含前导零、v0 或乱写）-> InvalidEntry。
    for bad_name in ["v0.pmroot", "v02.pmroot", "v+2.pmroot", "bad.pmroot"] {
        let bad_dir = tempfile::tempdir().unwrap();
        fs::write(bad_dir.path().join(bad_name), &doc2).unwrap();
        assert!(
            matches!(
                TrustRootLedger::open(v1.clone(), bad_dir.path()),
                Err(TrustRootLedgerError::InvalidEntry { .. })
            ),
            "{bad_name}"
        );
    }

    // 残留临时文件在 open 时被清理，不影响正常重放。
    let tmp_dir = tempfile::tempdir().unwrap();
    fs::write(tmp_dir.path().join(".v2-999-0.tmp"), b"partial").unwrap();
    fs::write(tmp_dir.path().join("v2.pmroot"), &doc2).unwrap();
    let ledger = TrustRootLedger::open(v1, tmp_dir.path()).unwrap();
    assert_eq!(ledger.version(), 2);
    assert!(!tmp_dir.path().join(".v2-999-0.tmp").exists());
}

#[cfg(unix)]
#[test]
fn ledger_rejects_symlinks_for_dir_and_rotation_files() {
    let (v1, doc2, _, _, _) = chain();
    let dir = tempfile::tempdir().unwrap();
    let real_file = dir.path().join("real-v2");
    fs::write(&real_file, &doc2).unwrap();

    let ledger_dir = dir.path().join("ledger");
    fs::create_dir(&ledger_dir).unwrap();
    std::os::unix::fs::symlink(&real_file, ledger_dir.join("v2.pmroot")).unwrap();
    assert!(matches!(
        TrustRootLedger::open(v1.clone(), &ledger_dir),
        Err(TrustRootLedgerError::Io(_))
    ));

    let real_dir = dir.path().join("real-dir");
    fs::create_dir(&real_dir).unwrap();
    let link_dir = dir.path().join("link-dir");
    std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();
    assert!(matches!(
        TrustRootLedger::open(v1, &link_dir),
        Err(TrustRootLedgerError::UnsafeLayout(_))
    ));
}
