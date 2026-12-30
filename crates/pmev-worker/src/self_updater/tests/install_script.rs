use super::*;
use std::os::unix::fs::PermissionsExt;
use std::process::Output;

struct Home {
    dir: tempfile::TempDir,
}

impl Home {
    fn new() -> Self {
        let home = Self {
            dir: tempfile::tempdir().unwrap(),
        };
        home.executable(
            "stub/systemctl",
            "#!/bin/sh\necho \"$*\" >>\"$HOME/systemctl.log\"\n",
        );
        home
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.dir.path().join(relative)
    }

    fn executable(&self, relative: &str, text: &str) -> PathBuf {
        let path = self.path(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, text).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    /// 一运行就留下痕迹的候选程序，用来证明未通过校验的内容没有被执行。
    fn candidate(&self, version: &str) -> (String, String) {
        let path = self.executable(
            &format!("candidate-{version}"),
            &format!(
                "#!/bin/sh\ntouch \"$HOME/ran\"\necho 'pmev-worker {version} self-check ok'\n"
            ),
        );
        let hash = hash_file(&path).unwrap();
        (path.to_str().unwrap().to_owned(), hash)
    }

    /// 结果不受测试机本身的内核和策略影响。
    fn run(&self, args: &[&str]) -> Output {
        self.run_checked(&[args, &["--skip-capability-check"]].concat())
    }

    fn run_checked(&self, args: &[&str]) -> Output {
        let script = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../deploy/scripts/install_home_worker.sh");
        // 用副本运行，顺带去掉 Windows 检出可能带来的回车。
        let text = fs::read_to_string(script).unwrap().replace("\r\n", "\n");
        let copy = self.path("install.sh");
        fs::write(&copy, text).unwrap();
        std::process::Command::new("bash")
            .arg(copy)
            .args(args)
            .env_clear()
            .env("HOME", self.dir.path())
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", self.path("stub").display()),
            )
            .output()
            .unwrap()
    }

    fn program(&self) -> PathBuf {
        self.path(".local/share/pmev-worker/bin/pmev-worker")
    }

    fn assert_no_staging(&self) {
        let app = self.path(".local/share/pmev-worker");
        for entry in fs::read_dir(app).into_iter().flatten() {
            let name = entry.unwrap().file_name();
            assert!(!name.to_string_lossy().starts_with(".staging"), "{name:?}");
        }
    }
}

fn is_root() -> bool {
    let output = std::process::Command::new("id").arg("-u").output().unwrap();
    output.stdout == b"0\n"
}

#[test]
fn installs_upgrades_and_uninstalls() {
    let home = Home::new();
    let (first, first_hash) = home.candidate("1.0.0");
    let output = home.run(&["--file", &first, "--sha256", &first_hash]);
    if is_root() {
        assert!(!output.status.success() && !home.program().exists());
        return;
    }
    assert!(output.status.success(), "{output:?}");
    assert_eq!(hash_file(&home.program()).unwrap(), first_hash);
    let link = home.path(".local/bin/pmev-worker");
    assert_eq!(fs::read_link(&link).unwrap(), home.program());
    let unit = home.path(".config/systemd/user/pmev-worker.service");
    let shipped =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/systemd/pmev-worker.service");
    assert_eq!(
        fs::read_to_string(&unit).unwrap(),
        fs::read_to_string(shipped).unwrap().replace("\r\n", "\n")
    );
    // 首次安装还没登记，不能直接启动。
    let log = fs::read_to_string(home.path("systemctl.log")).unwrap();
    assert!(log.contains("--user enable pmev-worker.service"), "{log}");
    assert!(
        !log.contains("--user start") && !log.contains("--now"),
        "{log}"
    );

    let (second, second_hash) = home.candidate("1.1.0");
    let gate = ActivityGate::new(&home.path(".local/state/pmev-worker")).unwrap();
    let task = gate.begin_task().unwrap().unwrap();
    let args = ["--file", &second, "--sha256", &second_hash, "--no-service"];
    assert!(!home.run(&args).status.success());
    assert_eq!(hash_file(&home.program()).unwrap(), first_hash);
    home.assert_no_staging();
    drop(task);
    let output = home.run(&args);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(hash_file(&home.program()).unwrap(), second_hash);
    home.assert_no_staging();

    let secret = home.path(".config/pmev-worker/credential");
    fs::create_dir_all(secret.parent().unwrap()).unwrap();
    fs::write(&secret, "x").unwrap();
    assert!(home.run(&["--uninstall"]).status.success());
    assert!(!home.program().exists() && !unit.exists() && fs::read_link(&link).is_err());
    assert!(secret.exists());
    assert!(home.run(&["--uninstall", "--purge"]).status.success());
    assert!(!secret.exists() && !home.path(".local/state/pmev-worker").exists());
}

#[test]
fn pilot_proxy_is_private_persists_across_upgrades_and_purges() {
    if is_root() {
        return;
    }
    let home = Home::new();
    let (file, hash) = home.candidate("0.4.0");
    let args = ["--file", &file, "--sha256", &hash];
    let with_proxy = |proxy: &str| home.run(&[&args[..], &["--proxy", proxy]].concat());
    let dropin = home.path(".config/systemd/user/pmev-worker.service.d/proxy.conf");
    for invalid in [
        "http://localhost:8000\nEnvironment=EXTRA=1",
        "http://a\\",
        "",
    ] {
        assert!(!with_proxy(invalid).status.success());
        assert!(!dropin.exists() && !home.program().exists());
    }
    let proxy = "http://127.0.0.1:7890";
    let output = with_proxy(proxy);
    assert!(output.status.success(), "{output:?}");
    assert!(!String::from_utf8_lossy(&output.stdout).contains(proxy));
    assert!(!String::from_utf8_lossy(&output.stderr).contains(proxy));
    let settings = fs::read_to_string(&dropin).unwrap();
    assert!(settings.contains(&format!("Environment=HTTPS_PROXY={proxy}\n")));
    assert!(settings.contains(&format!("Environment=HTTP_PROXY={proxy}\n")));
    assert!(settings.contains("NO_PROXY=127.0.0.1,localhost,proofmesh.goldbach.tech"));
    assert_eq!(
        fs::metadata(&dropin).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(home.run(&args).status.success());
    assert_eq!(fs::read_to_string(&dropin).unwrap(), settings);
    assert!(home.run(&["--uninstall"]).status.success() && dropin.exists());
    assert!(home.run(&["--uninstall", "--purge"]).status.success());
    assert!(!dropin.exists());
}

#[test]
fn components_are_installed_where_the_worker_looks() {
    if is_root() {
        return;
    }
    let home = Home::new();
    let part = |content: &str| {
        let path = home.executable(&format!("part-{content}"), content);
        let hash = hash_file(&path).unwrap();
        format!("kproof-export,4.36.0,{hash},{}", path.display())
    };
    let install = |version: &str, component: &str| {
        let (file, hash) = home.candidate(version);
        let args = ["--file", &file, "--sha256", &hash, "--component", component];
        home.run(&args)
    };
    let installed = || {
        let component = installed_component(&home.program(), "kproof-export");
        component.unwrap().map(|component| {
            assert_eq!(component.lean_version.as_deref(), Some("4.36.0"));
            assert_eq!(hash_file(&component.program).unwrap(), component.sha256);
            let mode = fs::metadata(&component.program).unwrap().permissions();
            assert_eq!(mode.mode() & 0o777, 0o755);
            fs::read_to_string(component.program).unwrap()
        })
    };
    let output = install("1.0.0", &part("one"));
    assert!(output.status.success(), "{output:?}");
    assert_eq!(installed().as_deref(), Some("one"));

    // 附件有任何问题，已装好的一套都不动。
    let good = part("two");
    let wrong_hash = good.replacen(&good[21..23], "zz", 1);
    let other_hash = part("one").replace("part-one", "part-two");
    let escaping = good.replace("kproof-export", "../x");
    for bad in [
        &wrong_hash,
        &other_hash,
        &escaping,
        "kproof-export",
        "a,b,c,d",
    ] {
        let output = install("1.1.0", bad);
        assert!(!output.status.success(), "{bad}");
        assert_eq!(installed().as_deref(), Some("one"), "{bad}");
        home.assert_no_staging();
    }
    assert!(install("1.1.0", &good).status.success());
    assert_eq!(installed().as_deref(), Some("two"));
    let sets = fs::read_dir(components_dir(&home.program())).unwrap();
    assert_eq!(sets.count(), 1);
}

/// 假 curl 每次只写一段，用来核对续传、断点保留和哈希不符时的处理。
#[test]
fn interrupted_downloads_are_kept_for_the_next_run() {
    if is_root() {
        return;
    }
    let home = Home::new();
    let (file, hash) = home.candidate("1.0.0");
    home.executable(
        "stub/curl",
        &format!(
            "#!/bin/bash\nwhile (($#)); do [[ $1 == --output ]] && out=$2; shift; done\n\
             echo x >>\"$HOME/curl.log\"\nif [[ -s $out ]]; then\n\
             tail -c +21 '{file}' >>\"$out\"\nelse\nhead -c 20 '{file}' >\"$out\"; exit 18\nfi\n"
        ),
    );
    let args = ["--url", "https://example.invalid/w", "--sha256", &hash];
    let output = home.run(&args);
    assert!(!output.status.success() && !home.program().exists());
    let part = components_dir(&home.program()).join(format!("downloads/{hash}.part"));
    assert_eq!(fs::metadata(&part).unwrap().len(), 20);
    assert_eq!(fs::metadata(&part).unwrap().permissions().mode() & 0o111, 0);
    let output = home.run(&args);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(hash_file(&home.program()).unwrap(), hash);

    fs::write(&part, "corrupt").unwrap();
    assert!(!home.run(&args).status.success());
    assert!(!part.exists());
    assert_eq!(hash_file(&home.program()).unwrap(), hash);
}

#[test]
fn missing_capabilities_are_explained_and_block_installation() {
    if is_root() {
        return;
    }
    let home = Home::new();
    let (file, hash) = home.candidate("1.0.0");
    let args = ["--file", &file, "--sha256", &hash];
    home.executable("stub/unshare", "#!/bin/sh\nexit 1\n");
    for (release, too_old) in [("5.13.9", true), ("4.19.0", true), ("5.14.0-x", false)] {
        home.executable(
            "stub/uname",
            &format!(
                "#!/bin/sh\n[ \"$1\" = -r ] && echo {release} && exit\nexec /usr/bin/uname \"$@\"\n"
            ),
        );
        let output = home.run_checked(&args);
        let text = String::from_utf8(output.stderr).unwrap();
        assert!(!output.status.success(), "{text}");
        assert_eq!(text.contains("5.14 或更高"), too_old, "{text}");
        assert!(text.contains("user namespace"), "{text}");
        assert!(!home.path("ran").exists() && !home.program().exists());
    }
    let output = home.run(&args);
    assert!(output.status.success(), "{output:?}");
    assert!(home.program().exists());
}

#[test]
fn refuses_unverified_or_unsuitable_programs() {
    let home = Home::new();
    let (file, hash) = home.candidate("1.0.0");
    let wrong = "0".repeat(64);
    let rejected: &[&[&str]] = &[
        &[],
        &["--file", &file],
        &["--file", &file, "--sha256", "abc"],
        &["--file", &file, "--sha256", &wrong],
        &["--file", "/nonexistent", "--sha256", &hash],
        &["--url", "http://127.0.0.1/x", "--sha256", &hash],
        &["--url", "file:///etc/hostname", "--sha256", &hash],
        &[
            "--file",
            &file,
            "--url",
            "https://127.0.0.1/x",
            "--sha256",
            &hash,
        ],
        &["--file", &file, "--sha256", &hash, "--purge"],
        &["--sha256"],
        &["--frobnicate"],
    ];
    for args in rejected {
        let output = home.run(args);
        assert!(!output.status.success(), "{args:?}");
        assert!(!home.path("ran").exists(), "{args:?}");
        assert!(!home.program().exists(), "{args:?}");
        home.assert_no_staging();
    }

    // 哈希正确但版本不符、自检失败或输出异常，也不能安装。
    let args = ["--file", &file, "--sha256", &hash, "--version", "9.9.9"];
    assert!(!home.run(&args).status.success());
    for body in ["exit 1", "echo hello"] {
        let bad = home.executable("bad", &format!("#!/bin/sh\n{body}\n"));
        let hash = hash_file(&bad).unwrap();
        let output = home.run(&["--file", bad.to_str().unwrap(), "--sha256", &hash]);
        assert!(!output.status.success(), "{body}");
    }
    assert!(!home.program().exists());
    home.assert_no_staging();
}
