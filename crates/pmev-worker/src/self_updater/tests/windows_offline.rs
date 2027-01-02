//! 本地临时目录中的普通字节文件。两次进程调用均由替身回答，不启动服务器或候选程序。
use super::*;
use std::os::windows::process::ExitStatusExt;
use std::process::ExitStatus;
use std::time::Instant;

fn fake_run(
    path: &Path,
    args: &[OsString],
    mut out: &File,
    err: Option<&File>,
) -> Option<Result<ExitStatus>> {
    assert_eq!(path.file_name().unwrap(), "worker.staged.invalid");
    let data = fs::read(path).unwrap();
    if args == [std::ffi::OsStr::new("self-check")] {
        assert!(err.is_none());
        assert_ne!(data, b"old");
        writeln!(out, "pmev-worker 1.1.0 self-check ok").unwrap();
        return Some(Ok(ExitStatus::from_raw(0)));
    }
    assert_eq!(args, [std::ffi::OsStr::new("windows-job-check")]);
    let mut err = err.unwrap();
    let status = match data.as_slice() {
        b"ime" => {
            writeln!(
                err,
                "pmev-worker: PMEV_WINDOWS_JOB_ERROR_V1 job_ime_unavailable 87"
            )
            .unwrap();
            1
        }
        b"late" => return Some(Err(UpdateError::SelfCheckFailed("timed out".into()))),
        b"extra" => {
            writeln!(out, "PMEV_WINDOWS_JOB_OK_V1").unwrap();
            writeln!(err, "private-test").unwrap();
            0
        }
        b"long" => {
            out.write_all(&[b'A'; 4097]).unwrap();
            0
        }
        b"good" => {
            writeln!(out, "PMEV_WINDOWS_JOB_OK_V1").unwrap();
            0
        }
        _ => panic!("unexpected candidate"),
    };
    Some(Ok(ExitStatus::from_raw(status)))
}

fn files(dir: &Path, candidate: &[u8]) -> (Updater, VerifiedBundle) {
    let executable = dir.join("worker.invalid");
    fs::write(&executable, b"old").unwrap();
    let config = UpdaterConfig {
        feed_url: "https://unused.invalid/".into(),
        state_dir: dir.join("state"),
        executable,
        running_version: Version::new(1, 0, 0),
        target: TARGET.into(),
        allow_loopback_http: true,
    };
    let mut updater = Updater::new(config, &root_json(1, &[&new_key()], 1, &new_key())).unwrap();
    updater.check_process = Some(fake_run);
    fs::create_dir_all(updater.downloads()).unwrap();
    let bytes = dir.join("bytes");
    fs::write(&bytes, candidate).unwrap();
    let worker = ReleaseFile {
        role: "worker".into(),
        url: "https://unused.invalid/file".into(),
        size: candidate.len() as u64,
        sha256: files::hash_file(&bytes).unwrap(),
        lean_version: None,
    };
    fs::rename(bytes, updater.partial(&worker)).unwrap();
    let repair = candidate == b"old";
    let release = Release {
        version: Version::new(1, if repair { 0 } else { 1 }, 0),
        sequence: 1,
        expires_at_ms: now_ms().unwrap() + DAY,
        worker,
        components: vec![],
        repair,
    };
    (updater, VerifiedBundle { release })
}

#[test]
fn failing_second_check_preserves_old_bytes_download_and_unchanged_state() {
    for reply in ["ime", "late", "extra", "long"] {
        let dir = TempDir::new().unwrap();
        let (updater, mut bundle) = files(dir.path(), reply.as_bytes());
        // 已装附件与下载缓存共用同一父目录。预置旧附件和一个已下载的新附件。
        let root = components::components_dir(&updater.config.executable);
        let old = root.join(files::hash_file(&updater.config.executable).unwrap());
        fs::create_dir_all(&old).unwrap();
        fs::write(old.join("old.data"), b"keep").unwrap();
        let bytes = dir.path().join("new.data");
        fs::write(&bytes, b"next").unwrap();
        let component = ReleaseFile {
            role: "example".into(),
            sha256: files::hash_file(&bytes).unwrap(),
            size: 4,
            ..bundle.release.worker.clone()
        };
        let pending_file = updater.partial(&component);
        fs::rename(bytes, &pending_file).unwrap();
        bundle.release.components.push(component);
        let error = updater.activate(&bundle).unwrap_err();
        assert!(matches!(error, UpdateError::SelfCheckFailed(_)));
        let message = error.to_string();
        assert!(message.contains("保留原程序") && !message.contains("private-test"));
        assert_eq!(message.contains("输入法"), reply == "ime");
        assert_eq!(fs::read(&updater.config.executable).unwrap(), b"old");
        assert_eq!(
            fs::read(updater.partial(&bundle.release.worker)).unwrap(),
            reply.as_bytes()
        );
        assert!(!updater.sibling("staged").exists() && !updater.sibling("previous").exists());
        assert!(!updater.state_path().exists() && updater.load_state().unwrap().pending.is_none());
        assert_eq!(fs::read(old.join("old.data")).unwrap(), b"keep");
        assert_eq!(fs::read(pending_file).unwrap(), b"next");
        assert!(
            !root.join("staged").exists() && !root.join(&bundle.release.worker.sha256).exists()
        );
        assert!(updater.gate.exclusive().is_ok());
    }
}

#[test]
fn only_success_replaces_the_file_and_repair_never_stages_a_worker() {
    for data in ["good", "old"] {
        let dir = TempDir::new().unwrap();
        let (updater, bundle) = files(dir.path(), data.as_bytes());
        let _activated = updater.activate(&bundle).unwrap();
        assert_eq!(
            fs::read(&updater.config.executable).unwrap(),
            data.as_bytes()
        );
        assert_eq!(
            updater.load_state().unwrap().pending.is_some(),
            data == "good"
        );
        let previous = updater.sibling("previous");
        if data == "good" {
            assert_eq!(fs::read(previous).unwrap(), b"old");
        } else {
            assert!(!previous.exists());
        }
    }
}

#[test]
fn observed_at_or_after_deadline_never_passes_even_with_a_success_code() {
    let now = Instant::now();
    let delta = Duration::from_millis(1);
    assert_eq!(
        activation::timely(Ok(Some(0)), now, now + delta).unwrap(),
        Some(0)
    );
    for late in [now, now + delta] {
        for status in [None, Some(0), Some(1)] {
            assert!(activation::timely(Ok(status), late, now).is_err());
        }
    }
    assert!(activation::timely::<()>(Err(io::Error::other("test")), now, now + delta).is_err());
}
