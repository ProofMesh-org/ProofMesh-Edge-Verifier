// ---------------------------------------------------------------- 续传与磁盘

#[test]
fn interrupted_downloads_resume_where_they_stopped() {
    let lab = Lab::new();
    let content: Vec<u8> = (0..300_000u32).map(|n| (n % 251) as u8).collect();
    lab.publish(1, "1.1.0", content.clone());
    lab.server.edit("/artifact", |reply| reply.cut = 100_000);
    let updater = lab.updater();
    let release = available(updater.check());
    assert!(downloaded(&updater, &release) == content);
    assert_eq!(lab.server.offsets("/artifact"), [0, 100_000, 200_000]);

    // 换一个进程接着下；已经下完的不再请求。
    let partial = updater.partial(&release.worker);
    fs::write(&partial, &content[..250_000]).unwrap();
    assert!(downloaded(&lab.updater(), &release) == content);
    assert_eq!(lab.server.offsets("/artifact").last(), Some(&250_000));
    let hits = lab.server.hits("/artifact");
    assert!(downloaded(&updater, &release) == content);
    assert_eq!(lab.server.hits("/artifact"), hits);

    // 残留的内容不对时，下一次从头来。
    fs::write(&partial, vec![9; 250_000]).unwrap();
    assert_err!(fetched(&updater, &release), UpdateError::HashMismatch);
    fs::write(&partial, vec![9; 300_001]).unwrap();
    assert!(downloaded(&updater, &release) == content);
}

#[test]
fn servers_without_ranges_are_restarted_a_bounded_number_of_times() {
    let lab = Lab::new();
    let content = vec![7; 300_000];
    lab.publish(1, "1.1.0", content.clone());
    lab.server.edit("/artifact", |reply| reply.ranges = false);
    let updater = lab.updater();
    let release = available(updater.check());
    let partial = updater.partial(&release.worker);
    create_private_dir(&updater.downloads()).unwrap();
    fs::write(&partial, vec![1; 1000]).unwrap();
    assert!(downloaded(&updater, &release) == content);

    fs::remove_file(&partial).unwrap();
    lab.server.edit("/artifact", |reply| reply.cut = 200_000);
    let before = lab.server.hits("/artifact");
    assert_err!(fetched(&updater, &release), UpdateError::Http(_));
    let tries = lab.server.hits("/artifact") - before;
    assert_eq!(tries, MAX_STALLS as usize);
}

#[test]
fn a_wrong_range_is_never_appended() {
    let lab = Lab::new();
    lab.publish(1, "1.1.0", b"artifact".to_vec());
    let updater = lab.updater();
    let release = available(updater.check());
    for range in [
        "bytes 1-7/8",
        "bytes 0-7/9",
        "bytes 0-8/8",
        "bytes 5-2/8",
        "x",
    ] {
        let header = format!("Content-Range: {range}\r\n");
        let body = b"artifact".to_vec();
        lab.server.reply("/artifact", 206, &header, body, false);
        assert_err!(fetched(&updater, &release), UpdateError::SizeMismatch);
    }
}

#[test]
fn cancelling_keeps_the_partial_file() {
    let lab = Lab::new();
    lab.publish(1, "1.1.0", vec![7; 300_000]);
    let updater = lab.updater();
    let release = available(updater.check());
    let partial = updater.partial(&release.worker);
    let length = || fs::metadata(&partial).map_or(0, |meta| meta.len());
    let result = updater.download(&release, &|| length() > 0);
    assert_err!(result, UpdateError::Cancelled);
    assert!((1..300_000).contains(&length()));
    assert_eq!(downloaded(&updater, &release).len(), 300_000);
}

#[test]
fn lack_of_space_is_noticed_before_downloading() {
    let lab = Lab::new();
    lab.publish(1, "1.1.0", b"artifact".to_vec());
    let mut updater = lab.updater();
    updater.disk_margin = u64::MAX;
    let release = available(updater.check());
    assert_err!(fetched(&updater, &release), UpdateError::DiskFull { .. });
    assert_eq!(lab.server.hits("/artifact"), 0);
}

#[cfg(unix)]
#[test]
fn installed_files_have_safe_modes() {
    use std::os::unix::fs::PermissionsExt;
    let lab = Lab::new();
    lab.publish(1, "1.1.0", fixture("1.1.0", "ok"));
    let updater = lab.updater();
    drop(install(&updater).unwrap());
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&updater.config.state_dir), 0o700);
    assert_eq!(mode(&lab.exe()) & 0o722, 0o700);
}
