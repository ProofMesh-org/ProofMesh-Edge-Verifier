// ---------------------------------------------------------------- 多文件

/// 从装有 1.0.0 及其导出程序的状态开始。
fn lab_with_export() -> Lab {
    let lab = Lab::new();
    lab.publish_bundle(1, "1.0.0", b"old".to_vec(), b"old export");
    // 当前程序没有附件，按同版本补装。
    drop(install(&lab.updater()).unwrap());
    assert_eq!(lab.export().unwrap(), b"old export");
    lab
}

#[test]
fn worker_and_export_switch_and_roll_back_together() {
    let mut lab = lab_with_export();
    lab.publish_bundle(2, "1.1.0", fixture("1.1.0", "ok"), b"new export");
    let activated = install(&lab.updater()).unwrap();
    assert_eq!(lab.export().unwrap(), b"new export");
    drop(activated);

    lab.running = "1.1.0";
    lab.updater().on_startup().unwrap();
    lab.updater().rollback().unwrap();
    assert_eq!(fs::read(lab.exe()).unwrap(), b"old");
    assert_eq!(lab.export().unwrap(), b"old export");
    lab.running = "1.0.0";
    assert_eq!(lab.updater().on_startup().unwrap(), Startup::Normal);
    assert_eq!(lab.component_sets(), 1);
    assert_eq!(lab.export().unwrap(), b"old export");

    // 确认之后才丢掉旧的一套。
    lab.publish_bundle(3, "1.2.0", fixture("1.2.0", "ok"), b"newer export");
    drop(install(&lab.updater()).unwrap());
    lab.running = "1.2.0";
    lab.updater().on_startup().unwrap();
    assert_eq!(lab.component_sets(), 2);
    lab.updater().confirm_startup().unwrap();
    assert_eq!(lab.component_sets(), 1);
    assert_eq!(lab.export().unwrap(), b"newer export");
    assert_eq!(lab.updater().check().unwrap(), Check::UpToDate);
}

#[test]
fn one_bad_file_aborts_the_whole_update() {
    let lab = lab_with_export();
    let unchanged = || {
        assert_eq!(fs::read(lab.exe()).unwrap(), b"old");
        assert_eq!(lab.export().unwrap(), b"old export");
        assert_eq!(lab.component_sets(), 1);
        assert_eq!(lab.siblings(), lab.only_exe());
    };
    lab.publish_bundle(2, "1.1.0", fixture("1.1.0", "ok"), b"new export");
    lab.server.put("/export", b"bad export".to_vec());
    assert_err!(install(&lab.updater()), UpdateError::HashMismatch);
    unchanged();

    // 下载之后、安装之前被改动。
    lab.server.put("/export", b"new export".to_vec());
    let updater = lab.updater();
    let release = available(updater.check());
    for file in [&release.components[0], &release.worker] {
        let bundle = fetched(&updater, &release).unwrap();
        let path = updater.partial(file);
        let mut bytes = fs::read(&path).unwrap();
        bytes[0] ^= 1;
        fs::write(&path, bytes).unwrap();
        assert_err!(updater.activate(&bundle), UpdateError::HashMismatch);
        unchanged();
    }
    drop(install(&updater).unwrap());
    assert_eq!(lab.export().unwrap(), b"new export");
}

#[test]
fn damaged_components_are_reinstalled_without_touching_the_worker() {
    let lab = lab_with_export();
    assert_eq!(lab.updater().check().unwrap(), Check::UpToDate);
    let component = installed_component(&lab.exe(), "kproof-export")
        .unwrap()
        .unwrap();
    let record = component.program.ancestors().nth(2).unwrap();
    let record = record.join(RECORD_FILE);
    let damage: [&dyn Fn(); 4] = [
        &|| fs::write(&component.program, b"old exporT").unwrap(),
        &|| fs::remove_file(&component.program).unwrap(),
        &|| fs::write(&record, b"{").unwrap(),
        &|| fs::remove_file(&record).unwrap(),
    ];
    for damage in damage {
        damage();
        let release = available(lab.updater().check());
        assert_eq!(release.size(), 10);
        drop(install(&lab.updater()).unwrap());
        assert_eq!(lab.export().unwrap(), b"old export");
        assert_eq!(fs::read(lab.exe()).unwrap(), b"old");
        assert_eq!(lab.updater().on_startup().unwrap(), Startup::Normal);
    }
    assert_eq!(lab.server.hits("/artifact"), 0);

    // 自行编译的同版本程序不套用发布的附件；中途换掉程序也不行。
    fs::remove_file(&record).unwrap();
    let updater = lab.updater();
    let bundle = fetched(&updater, &available(updater.check())).unwrap();
    fs::write(lab.exe(), b"own build").unwrap();
    assert_err!(updater.activate(&bundle), UpdateError::Replayed);
    assert_eq!(updater.check().unwrap(), Check::UpToDate);
    assert!(lab.export().is_none());
}

#[test]
fn component_records_cannot_point_elsewhere() {
    let lab = lab_with_export();
    let dir = components_dir(&lab.exe()).join(hash_file(&lab.exe()).unwrap());
    let record = json!({"files": [{"role": "../../x", "sha256": "00".repeat(32)}]});
    fs::write(dir.join(RECORD_FILE), record.to_string()).unwrap();
    assert!(installed_component(&lab.exe(), "../../x").is_err());
    fs::write(
        dir.join(RECORD_FILE),
        vec![b' '; MAX_RECORD_BYTES as usize + 1],
    )
    .unwrap();
    assert!(installed_component(&lab.exe(), "kproof-export").is_err());
}

#[test]
fn failed_self_check_keeps_the_download() {
    let lab = lab_with_export();
    lab.publish_bundle(2, "1.1.0", fixture("1.1.0", "fail"), b"new export");
    let updater = lab.updater();
    for _ in 0..2 {
        assert_err!(install(&updater), UpdateError::SelfCheckFailed(_));
        assert_eq!(lab.export().unwrap(), b"old export");
        assert_eq!(lab.component_sets(), 1);
    }
    assert_eq!(lab.server.hits("/artifact"), 1);
}
