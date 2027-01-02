use std::io::{BufRead, BufReader};
use std::sync::OnceLock;

use ed25519_dalek::{Signer, SigningKey};
use serde_json::json;
use tempfile::TempDir;

use super::signed::*;
use super::*;
use server::Server;

mod server;
#[cfg(windows)]
mod windows_offline;

const TARGET: &str = "test-target";
const DAY: u64 = 24 * 60 * 60 * 1000;
const TRAILER: &[u8] = b"\nPMEV-FIXTURE:";

// ---------------------------------------------------------------- 候选程序

/// 候选程序。Linux 的调试版测试程序含调试信息，体积接近制品上限，所以 Unix 上用脚本。
#[cfg(unix)]
fn fixture(version: &str, mode: &str) -> Vec<u8> {
    let line = self_check_line(&Version::parse(version).unwrap());
    let body = match mode {
        "ok" => format!("echo '{line}'"),
        "silent" => String::new(),
        "fail" => format!("echo '{line}'\nexit 3"),
        "hang" => "exec sleep 120".into(),
        other => panic!("unknown fixture mode {other}"),
    };
    format!("#!/bin/sh\n{body}\n").into_bytes()
}

#[cfg(not(unix))]
fn fixture(version: &str, mode: &str) -> Vec<u8> {
    self_copy(version, mode)
}

/// 测试程序自身的副本，尾部附加版本和行为；PE 与 ELF 都忽略尾部数据。
fn self_copy(version: &str, mode: &str) -> Vec<u8> {
    static SELF: OnceLock<Vec<u8>> = OnceLock::new();
    let mut bytes = SELF
        .get_or_init(|| fs::read(std::env::current_exe().unwrap()).unwrap())
        .clone();
    bytes.extend_from_slice(TRAILER);
    bytes.extend_from_slice(format!("{version:>16}:{mode:>8}").as_bytes());
    bytes
}

fn fixture_args() -> Vec<OsString> {
    [
        "--exact",
        "self_updater::tests::fixture_entry",
        "--nocapture",
        "--test-threads=1",
    ]
    .map(OsString::from)
    .to_vec()
}

/// 正常测试时没有尾部标记，直接返回；作为候选程序运行时按标记行事。
#[test]
fn fixture_entry() {
    let bytes = fs::read(std::env::current_exe().unwrap()).unwrap();
    let tail = &bytes[bytes.len() - (TRAILER.len() + 25)..];
    let Some(tag) = tail.strip_prefix(TRAILER) else {
        return;
    };
    let tag = std::str::from_utf8(tag).unwrap();
    let (version, mode) = tag.split_once(':').unwrap();
    let version = Version::parse(version.trim()).unwrap();
    match mode.trim() {
        "ok" => {
            println!("\n{}", self_check_line(&version));
            std::process::exit(0);
        }
        "silent" => std::process::exit(0),
        "fail" => {
            println!("\n{}", self_check_line(&version));
            std::process::exit(3);
        }
        "hang" => {
            println!("\nholding");
            std::thread::sleep(Duration::from_secs(120));
        }
        other => panic!("unknown fixture mode {other}"),
    }
}

// ---------------------------------------------------------------- 签名工具

/// 密钥只在测试进程内随机生成。
fn new_key() -> SigningKey {
    let mut seed = [0; 32];
    getrandom::fill(&mut seed).unwrap();
    SigningKey::from_bytes(&seed)
}

fn public(key: &SigningKey) -> String {
    hex::encode(key.verifying_key().to_bytes())
}

fn seal(domain: &[u8], payload: String, keys: &[&SigningKey]) -> Envelope {
    let message = [domain, payload.as_bytes()].concat();
    let signatures = keys
        .iter()
        .map(|key| KeySignature {
            key: public(key),
            sig: hex::encode(key.sign(&message).to_bytes()),
        })
        .collect();
    Envelope {
        payload,
        signatures,
    }
}

fn root_json(
    version: u64,
    roots: &[&SigningKey],
    threshold: usize,
    release: &SigningKey,
) -> String {
    json!({
        "schema": ROOT_SCHEMA,
        "version": version,
        "expires_at_ms": now_ms().unwrap() + 365 * DAY,
        "root_keys": roots.iter().map(|key| public(key)).collect::<Vec<_>>(),
        "root_threshold": threshold,
        "release_keys": [public(release)],
        "release_threshold": 1,
    })
    .to_string()
}

struct Lab {
    dir: TempDir,
    server: Server,
    root_key: SigningKey,
    release_key: SigningKey,
    root: String,
    running: &'static str,
}

impl Lab {
    /// 安装好的程序是任意字节 `old`，运行版本 1.0.0。
    fn new() -> Self {
        let (root_key, release_key) = (new_key(), new_key());
        let root = root_json(1, &[&root_key], 1, &release_key);
        let lab = Self {
            dir: TempDir::new().unwrap(),
            server: Server::start(),
            root_key,
            release_key,
            root,
            running: "1.0.0",
        };
        fs::create_dir(lab.dir.path().join("bin")).unwrap();
        fs::write(lab.exe(), b"old").unwrap();
        lab
    }

    fn exe(&self) -> PathBuf {
        self.dir
            .path()
            .join("bin")
            .join(format!("pmev-worker{}", std::env::consts::EXE_SUFFIX))
    }

    fn updater(&self) -> Updater {
        let config = UpdaterConfig {
            feed_url: format!("{}/feed", self.server.base),
            state_dir: self.dir.path().join("state"),
            executable: self.exe(),
            running_version: Version::parse(self.running).unwrap(),
            target: TARGET.into(),
            allow_loopback_http: true,
        };
        let mut updater = Updater::new(config, &self.root).unwrap();
        updater.self_check_args = fixture_args();
        // 测试制品是 libtest 的副本，只替代进程调用，沿用真实响应校验。
        #[cfg(windows)]
        {
            updater.check_process = Some(|_, args, mut stdout, _| {
                use std::os::windows::process::ExitStatusExt;
                if args != [std::ffi::OsStr::new("windows-job-check")] {
                    return None;
                }
                stdout.write_all(b"PMEV_WINDOWS_JOB_OK_V1\n").unwrap();
                Some(Ok(std::process::ExitStatus::from_raw(0)))
            });
        }
        updater.retry_delay = Duration::from_millis(1);
        updater.disk_margin = 0;
        updater
    }

    fn manifest(&self, sequence: u64, version: &str, artifact: &[u8]) -> serde_json::Value {
        let now = now_ms().unwrap();
        json!({
            "schema": MANIFEST_SCHEMA,
            "product": PRODUCT,
            "sequence": sequence,
            "version": version,
            "issued_at_ms": now - 1000,
            "expires_at_ms": now + 7 * DAY,
            "artifacts": [
                {"target": "other-target", "files": [{"role": "worker", "url": "https://example.invalid/other", "size": 1, "sha256": "00".repeat(32)}]},
                {"target": TARGET, "files": [self.file("worker", "/artifact", artifact)]},
            ],
        })
    }

    fn file(&self, role: &str, path: &str, content: &[u8]) -> serde_json::Value {
        json!({
            "role": role,
            "url": format!("{}{path}", self.server.base),
            "size": content.len(),
            "sha256": hex::encode(Sha256::digest(content)),
        })
    }

    /// 发布 worker 和配套的 `kproof-export`。
    fn publish_bundle(&self, sequence: u64, version: &str, worker: Vec<u8>, export: &[u8]) {
        let mut payload = self.manifest(sequence, version, &worker);
        let mut file = self.file("kproof-export", "/export", export);
        file["lean_version"] = json!("4.36.0");
        payload["artifacts"][1]["files"]
            .as_array_mut()
            .unwrap()
            .insert(0, file);
        self.serve(payload);
        self.server.put("/artifact", worker);
        self.server.put("/export", export.to_vec());
    }

    /// 当前程序配套的导出程序的内容。
    fn export(&self) -> Option<Vec<u8>> {
        let component = installed_component(&self.exe(), "kproof-export").unwrap()?;
        assert_eq!(component.lean_version.as_deref(), Some("4.36.0"));
        let bytes = fs::read(&component.program).unwrap();
        assert_eq!(component.sha256, hex::encode(Sha256::digest(&bytes)));
        // 目录要整个开放给沙箱，不能有别的文件。
        let dir = component.program.parent().unwrap();
        assert_eq!(fs::read_dir(dir).unwrap().count(), 1);
        Some(bytes)
    }

    /// 附件目录下的条目数，不含下载目录。
    fn component_sets(&self) -> usize {
        let entries = fs::read_dir(components_dir(&self.exe()));
        let entries = entries.into_iter().flatten().flatten();
        entries.filter(|e| e.file_name() != "downloads").count()
    }

    fn serve_signed(&self, roots: Vec<Envelope>, payload: serde_json::Value, keys: &[&SigningKey]) {
        let manifest = seal(MANIFEST_DOMAIN, payload.to_string(), keys);
        let feed = json!({"roots": roots, "manifest": manifest});
        self.server.put("/feed", feed.to_string().into_bytes());
    }

    fn serve(&self, payload: serde_json::Value) {
        self.serve_signed(vec![], payload, &[&self.release_key]);
    }

    fn publish(&self, sequence: u64, version: &str, artifact: Vec<u8>) {
        self.serve(self.manifest(sequence, version, &artifact));
        self.server.put("/artifact", artifact);
    }

    fn check_payload(&self, edit: impl FnOnce(&mut serde_json::Value)) -> Result<Check> {
        let mut payload = self.manifest(1, "1.1.0", b"artifact");
        edit(&mut payload);
        self.serve(payload);
        self.updater().check()
    }

    fn siblings(&self) -> Vec<String> {
        let mut names: Vec<_> = fs::read_dir(self.dir.path().join("bin"))
            .unwrap()
            .map(|entry| entry.unwrap())
            .filter(|entry| entry.file_type().unwrap().is_file())
            .map(|entry| entry.file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    fn only_exe(&self) -> Vec<String> {
        vec![self.exe().file_name().unwrap().to_str().unwrap().to_owned()]
    }
}

fn available(check: Result<Check>) -> Release {
    match check {
        Ok(Check::Available(release)) => release,
        other => panic!("expected an available release, got {other:?}"),
    }
}

fn install(updater: &Updater) -> Result<Activated> {
    let release = available(updater.check());
    updater.activate(&fetched(updater, &release)?)
}

fn fetched(updater: &Updater, release: &Release) -> Result<VerifiedBundle> {
    updater.download(release, &|| false)
}

/// 已下载、尚未安装的 worker。
fn downloaded(updater: &Updater, release: &Release) -> Vec<u8> {
    fetched(updater, release).unwrap();
    fs::read(updater.partial(&release.worker)).unwrap()
}

macro_rules! assert_err {
    ($result:expr, $pattern:pat) => {
        match $result {
            Err($pattern) => {}
            other => panic!("expected {}, got {other:?}", stringify!($pattern)),
        }
    };
}

// 保留 self_updater::tests 下的测试全名，候选程序也按全名启动 fixture_entry。
include!("manifest.rs");
include!("rotation.rs");
include!("transport.rs");
include!("activation.rs");
include!("components.rs");
include!("download.rs");

/// 安装脚本单独下载时没有仓库可读，因此内嵌一份服务单元；两份必须一致。
#[test]
fn install_script_embeds_the_service_unit() {
    let deploy = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy");
    let read = |path: &str| {
        let text = fs::read_to_string(deploy.join(path)).unwrap();
        text.replace("\r\n", "\n")
    };
    let unit = read("systemd/pmev-worker.service");
    let script = read("scripts/install_home_worker.sh");
    assert!(script.contains(&format!("<<'UNIT'\n{unit}UNIT\n")));
    assert!(unit.lines().any(|line| line == "LimitCORE=1"));
    assert!(unit.lines().any(|line| line == "CoredumpFilter=0x0"));
}

/// 用临时 HOME 和假的 systemctl 跑真实脚本，不接触系统服务。
#[cfg(target_os = "linux")]
mod install_script;
