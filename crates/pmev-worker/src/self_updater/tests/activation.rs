// ---------------------------------------------------------------- 替换与回滚

#[test]
fn installs_confirms_and_cleans_up() {
    let mut lab = Lab::new();
    let new = fixture("1.1.0", "ok");
    lab.publish(1, "1.1.0", new.clone());
    let old = lab.updater();
    let activated = install(&old).unwrap();
    assert_eq!(activated.version, Version::new(1, 1, 0));
    assert!(fs::read(lab.exe()).unwrap() == new);
    assert_eq!(fs::read(old.sibling("previous")).unwrap(), b"old");

    // 换版后到重启前：不接新任务，不重复升级，旧进程也不能替新版确认。
    let gate = ActivityGate::new(&old.config.state_dir).unwrap();
    assert!(gate.begin_task().unwrap().is_none());
    assert_eq!(old.check().unwrap(), Check::RestartPending);
    drop(activated);
    old.confirm_startup().unwrap();
    assert_eq!(old.check().unwrap(), Check::RestartPending);

    lab.running = "1.1.0";
    let new = lab.updater();
    let expected = Startup::Probation {
        version: Version::new(1, 1, 0),
        starts: 1,
    };
    assert_eq!(new.on_startup().unwrap(), expected);
    new.confirm_startup().unwrap();
    new.confirm_startup().unwrap();
    assert_eq!(lab.siblings(), lab.only_exe());
    assert_eq!(new.on_startup().unwrap(), Startup::Normal);
    assert_eq!(new.check().unwrap(), Check::UpToDate);
    assert!(gate.begin_task().unwrap().is_some());
}

/// 复制的描述符相当于另一线程 fork 出、尚未 exec 的子进程所继承的那一份。
#[test]
fn released_locks_do_not_linger_in_inherited_descriptors() {
    let dir = tempfile::tempdir().unwrap();
    let gate = ActivityGate::new(dir.path()).unwrap();
    let task = gate.begin_task().unwrap().unwrap();
    let _inherited = task._lock.0.try_clone().unwrap();
    drop(task);
    let exclusive = gate.exclusive().unwrap();
    let _inherited = exclusive.0.try_clone().unwrap();
    assert!(gate.begin_task().unwrap().is_none());
    drop(exclusive);
    assert!(gate.begin_task().unwrap().is_some());
}

#[test]
fn release_that_expired_while_waiting_is_not_activated() {
    let lab = Lab::new();
    lab.publish(1, "1.1.0", fixture("1.1.0", "ok"));
    let updater = lab.updater();
    let mut artifact = fetched(&updater, &available(updater.check())).unwrap();
    artifact.release.expires_at_ms = now_ms().unwrap();
    assert_err!(updater.activate(&artifact), UpdateError::Expired);
    assert_eq!(fs::read(lab.exe()).unwrap(), b"old");
}

#[test]
fn running_task_blocks_activation() {
    let lab = Lab::new();
    lab.publish(1, "1.1.0", fixture("1.1.0", "ok"));
    let updater = lab.updater();
    let artifact = fetched(&updater, &available(updater.check())).unwrap();
    let gate = ActivityGate::new(&updater.config.state_dir).unwrap();
    let first = gate.begin_task().unwrap().unwrap();
    let second = gate.begin_task().unwrap().unwrap();
    assert_err!(updater.activate(&artifact), UpdateError::Busy);
    drop(first);
    assert_err!(updater.activate(&artifact), UpdateError::Busy);
    assert_eq!(fs::read(lab.exe()).unwrap(), b"old");
    assert_eq!(lab.siblings(), lab.only_exe());
    drop(second);
    let _activated = updater.activate(&artifact).unwrap();
    assert_eq!(lab.server.hits("/artifact"), 1);
}

#[test]
fn failing_candidates_are_never_activated() {
    let lab = Lab::new();
    let cases = [
        fixture("1.1.0", "fail"),
        fixture("1.1.0", "silent"),
        fixture("1.1.0", "hang"),
        // 清单说 1.1.0，程序自称 1.0.5。
        fixture("1.0.5", "ok"),
        b"not an executable".to_vec(),
    ];
    for (index, artifact) in cases.into_iter().enumerate() {
        lab.publish(index as u64 + 1, "1.1.0", artifact);
        let mut updater = lab.updater();
        updater.self_check_timeout = Duration::from_secs(if index == 2 { 2 } else { 60 });
        let result = install(&updater);
        assert!(
            matches!(result, Err(UpdateError::SelfCheckFailed(_))),
            "case {index}: {result:?}"
        );
        assert_eq!(fs::read(lab.exe()).unwrap(), b"old");
        assert_eq!(lab.siblings(), lab.only_exe());
        assert_eq!(updater.on_startup().unwrap(), Startup::Normal);
    }
}

#[test]
fn unconfirmed_version_rolls_back_and_is_not_retried() {
    let mut lab = Lab::new();
    lab.publish(1, "1.1.0", fixture("1.1.0", "ok"));
    drop(install(&lab.updater()).unwrap());
    lab.running = "1.1.0";
    for starts in 1..=MAX_PROBATION_STARTS {
        let startup = lab.updater().on_startup().unwrap();
        assert!(matches!(startup, Startup::Probation { starts: s, .. } if s == starts));
    }
    let expected = Startup::RolledBack {
        failed: Version::new(1, 1, 0),
        restored: Version::new(1, 0, 0),
    };
    assert_eq!(lab.updater().on_startup().unwrap(), expected);
    assert_eq!(fs::read(lab.exe()).unwrap(), b"old");

    lab.running = "1.0.0";
    assert_eq!(lab.updater().on_startup().unwrap(), Startup::Normal);
    let failed = Check::PreviouslyFailed(Version::new(1, 1, 0));
    assert_eq!(lab.updater().check().unwrap(), failed);
    lab.publish(2, "1.1.1", fixture("1.1.1", "ok"));
    available(lab.updater().check());
}

#[test]
fn explicit_rollback_needs_an_intact_backup() {
    let lab = Lab::new();
    assert_err!(lab.updater().rollback(), UpdateError::NothingToRollBack);
    let new = fixture("1.1.0", "ok");
    lab.publish(1, "1.1.0", new.clone());
    let updater = lab.updater();
    drop(install(&updater).unwrap());
    updater.on_startup().unwrap();

    fs::write(updater.sibling("previous"), b"evil").unwrap();
    assert_err!(updater.rollback(), UpdateError::BackupDamaged);
    assert!(fs::read(lab.exe()).unwrap() == new);

    fs::write(updater.sibling("previous"), b"old").unwrap();
    assert!(matches!(
        updater.rollback().unwrap(),
        Startup::RolledBack { .. }
    ));
    assert_eq!(fs::read(lab.exe()).unwrap(), b"old");
}

#[test]
fn interrupted_activation_and_rollback_are_reconciled() {
    let lab = Lab::new();
    let updater = lab.updater();
    let old_hash = hash_file(&lab.exe()).unwrap();
    let journal = |starts: u32| State {
        pending: Some(Pending {
            from_version: Version::new(1, 0, 0),
            to_version: Version::new(1, 1, 0),
            from_sha256: old_hash.clone(),
            to_sha256: "ab".repeat(32),
            starts,
        }),
        ..State::default()
    };
    // 记账后、替换前断电：新版从未运行，不算失败。
    updater.save_state(&journal(0)).unwrap();
    assert_eq!(updater.on_startup().unwrap(), Startup::Normal);
    assert!(updater.load_state().unwrap().rejected.is_empty());
    // 已换回旧程序、记账前断电：仍要记住失败的版本。
    updater.save_state(&journal(2)).unwrap();
    assert_eq!(updater.on_startup().unwrap(), Startup::Normal);
    let state = updater.load_state().unwrap();
    assert_eq!(state.rejected, ["ab".repeat(32)]);
    assert!(state.pending.is_none());
}

#[test]
fn heartbeat_cannot_confirm_a_version_after_its_executable_was_replaced() {
    let mut lab = Lab::new();
    lab.publish(1, "1.1.0", fixture("1.1.0", "ok"));
    drop(install(&lab.updater()).unwrap());
    lab.running = "1.1.0";
    let updater = lab.updater();
    assert!(matches!(
        updater.on_startup().unwrap(),
        Startup::Probation { .. }
    ));
    // Simulate interruption after restoring the binary but before journaling rejection.
    fs::write(lab.exe(), b"old").unwrap();
    updater.confirm_startup().unwrap();
    assert!(updater.load_state().unwrap().pending.is_some());
    lab.running = "1.0.0";
    assert_eq!(lab.updater().on_startup().unwrap(), Startup::Normal);
    assert_eq!(
        lab.updater().check().unwrap(),
        Check::PreviouslyFailed(Version::new(1, 1, 0))
    );
}

#[test]
fn newer_manifest_or_other_updater_blocks_stale_activation() {
    let lab = Lab::new();
    lab.publish(1, "1.1.0", fixture("1.1.0", "ok"));
    let updater = lab.updater();
    let artifact = fetched(&updater, &available(updater.check())).unwrap();
    let lock = updater.lock_operation().unwrap();
    assert_err!(updater.activate(&artifact), UpdateError::UpdateInProgress);
    assert_err!(updater.check(), UpdateError::UpdateInProgress);
    drop(lock);
    lab.publish(2, "1.2.0", b"artifact".to_vec());
    available(updater.check());
    assert_err!(updater.activate(&artifact), UpdateError::Replayed);
    assert_eq!(fs::read(lab.exe()).unwrap(), b"old");
}

/// 被替换的程序此刻正在运行；Windows 上走两步改名的路径。
#[test]
fn replaces_and_rolls_back_a_running_executable() {
    let lab = Lab::new();
    let (old, new) = (self_copy("1.0.0", "hang"), fixture("1.1.0", "ok"));
    let updater = lab.updater();
    fs::remove_file(lab.exe()).unwrap();
    fs::write(lab.exe(), &old).unwrap();
    #[cfg(unix)]
    fs::set_permissions(
        lab.exe(),
        std::os::unix::fs::PermissionsExt::from_mode(0o755),
    )
    .unwrap();
    let mut running = hold(&lab.exe());

    lab.publish(1, "1.1.0", new.clone());
    drop(install(&updater).unwrap());
    assert!(running.try_wait().unwrap().is_none());
    assert!(fs::read(lab.exe()).unwrap() == new);

    updater.on_startup().unwrap();
    updater.rollback().unwrap();
    assert!(running.try_wait().unwrap().is_none());
    assert!(fs::read(lab.exe()).unwrap() == old);
    running.kill().unwrap();
    running.wait().unwrap();
    assert_eq!(updater.on_startup().unwrap(), Startup::Normal);
    assert_eq!(lab.siblings(), lab.only_exe());
}

fn hold(program: &Path) -> std::process::Child {
    let mut command = Command::new(program);
    command.args(fixture_args()).stdout(Stdio::piped());
    let mut attempts = 0;
    let mut child = loop {
        match command.spawn() {
            // 其他测试线程 fork 出的子进程可能短暂继承了写句柄。
            Err(e) if e.kind() == io::ErrorKind::ExecutableFileBusy && attempts < 100 => {
                attempts += 1;
                std::thread::sleep(Duration::from_millis(50));
            }
            result => break result.unwrap(),
        }
    };
    let stdout = BufReader::new(child.stdout.take().unwrap());
    assert!(stdout
        .lines()
        .map_while(io::Result::ok)
        .any(|line| line == "holding"));
    child
}

#[test]
fn corrupt_state_is_reported_not_ignored() {
    let lab = Lab::new();
    let updater = lab.updater();
    fs::write(updater.state_path(), b"{\"sequence\":").unwrap();
    assert_err!(updater.check(), UpdateError::Malformed { .. });
    fs::write(
        updater.state_path(),
        vec![b' '; MAX_STATE_BYTES as usize + 1],
    )
    .unwrap();
    assert_err!(updater.on_startup(), UpdateError::TooLarge(_));
}

#[test]
fn post_rename_sync_failure_keeps_claims_paused_and_rollback_intact() {
    let mut lab = lab_with_export();
    let old_export = installed_component(&lab.exe(), "kproof-export")
        .unwrap()
        .unwrap();
    let new = fixture("1.1.0", "ok");
    lab.publish_bundle(2, "1.1.0", new.clone(), b"new export");
    let mut old = lab.updater();
    old.sync_executable_dir = deny_directory_sync;
    let activated = install(&old).unwrap();
    assert_eq!(fs::read(lab.exe()).unwrap(), new);
    assert!(matches!(
        activated.durability,
        Err(UpdateError::Io {
            context: "sync directory",
            ..
        })
    ));
    assert!(old.gate.begin_task().unwrap().is_none());
    let pending = old.load_state().unwrap().pending.unwrap();
    assert_eq!(pending.starts, 0);
    assert_eq!(pending.to_sha256, hash_file(&lab.exe()).unwrap());
    assert_eq!(
        pending.from_sha256,
        hash_file(&old.sibling("previous")).unwrap()
    );
    assert_eq!(fs::read(old.sibling("previous")).unwrap(), b"old");
    assert_eq!(fs::read(old_export.program).unwrap(), b"old export");
    assert_eq!(lab.export().unwrap(), b"new export");
    assert_eq!(lab.component_sets(), 2);
    drop(activated);

    lab.running = "1.1.0";
    let restarted = lab.updater();
    assert_eq!(
        restarted.on_startup().unwrap(),
        Startup::Probation {
            version: Version::new(1, 1, 0),
            starts: 1,
        }
    );
    restarted.rollback().unwrap();
    assert_eq!(fs::read(lab.exe()).unwrap(), b"old");
    assert_eq!(lab.export().unwrap(), b"old export");
}

fn deny_directory_sync(_: &Path) -> Result<()> {
    Err(io_err("sync directory")(
        io::ErrorKind::PermissionDenied.into(),
    ))
}

#[test]
fn persistent_directory_sync_failure_still_exits_and_rejects_after_rollback() {
    let mut lab = lab_with_export();
    lab.publish_bundle(2, "1.1.0", fixture("1.1.0", "ok"), b"new export");
    let mut old = lab.updater();
    old.sync_executable_dir = deny_directory_sync;
    let activated = install(&old).unwrap();
    assert!(activated.durability.is_err());
    drop(activated);

    lab.running = "1.1.0";
    let mut running = lab.updater();
    running.sync_executable_dir = deny_directory_sync;
    assert!(matches!(
        running.on_startup().unwrap(),
        Startup::Probation { .. }
    ));
    let rejected = hash_file(&lab.exe()).unwrap();
    assert_eq!(
        running.rollback().unwrap(),
        Startup::RolledBack {
            failed: Version::new(1, 1, 0),
            restored: Version::new(1, 0, 0),
        }
    );
    assert_eq!(fs::read(lab.exe()).unwrap(), b"old");
    assert_eq!(lab.export().unwrap(), b"old export");
    // Even an erroneous callback in the still-running process cannot confirm.
    running.confirm_startup().unwrap();
    let state = running.load_state().unwrap();
    assert_eq!(state.pending.unwrap().to_sha256, rejected);
    assert_eq!(state.rejected, [rejected]);
    assert_eq!(lab.component_sets(), 2);

    lab.running = "1.0.0";
    let restored = lab.updater();
    assert_eq!(restored.on_startup().unwrap(), Startup::Normal);
    assert!(restored.load_state().unwrap().pending.is_none());
    assert_eq!(
        restored.check().unwrap(),
        Check::PreviouslyFailed(Version::new(1, 1, 0))
    );
    assert_eq!(lab.component_sets(), 1);
    assert_eq!(lab.export().unwrap(), b"old export");
}

#[test]
fn startup_retries_a_rollback_if_the_unsynced_rename_was_lost() {
    let mut lab = Lab::new();
    let new = fixture("1.1.0", "ok");
    lab.publish(1, "1.1.0", new.clone());
    drop(install(&lab.updater()).unwrap());
    lab.running = "1.1.0";
    let mut running = lab.updater();
    running.sync_executable_dir = deny_directory_sync;
    running.on_startup().unwrap();
    assert!(matches!(
        running.rollback().unwrap(),
        Startup::RolledBack { .. }
    ));

    // The journal survived a crash but the executable directory reverted.
    fs::rename(lab.exe(), running.sibling("previous")).unwrap();
    fs::write(lab.exe(), new).unwrap();
    let restarted = lab.updater();
    assert!(matches!(
        restarted.on_startup().unwrap(),
        Startup::RolledBack { .. }
    ));
    assert_eq!(fs::read(lab.exe()).unwrap(), b"old");
    assert!(restarted.load_state().unwrap().pending.is_none());
}
