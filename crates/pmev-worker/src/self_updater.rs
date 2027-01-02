//! 签名自升级：Ed25519 发布清单 + SHA-256 锁定，不经过 Docker。
//!
//! 信任链：编译时内置的信任根 → 逐版轮转的信任根 → 发布公钥 → 清单 → 制品哈希。
//! 每一版信任根都要同时由上一版和自己的根密钥签名，因此发布密钥泄露后可以用离线根密钥换掉。
//!
//! 调用顺序：
//! 1. `start` 启动时调用 [`Updater::on_startup`]；返回 [`Startup::RolledBack`] 时立即退出，由 systemd 拉起旧版。
//! 2. 第一次心跳成功后调用 [`Updater::confirm_startup`]。启动失败可直接调用 [`Updater::rollback`]。
//! 3. 每个任务在执行期间持有 [`ActivityGate::begin_task`] 返回的守卫。
//! 4. 定期 [`Updater::check`] → [`Updater::download`] → [`Updater::activate`]；成功后退出进程以换用新版。
//!
//! 候选程序必须支持 `self-check` 子命令：打印 [`self_check_line`] 并以 0 退出，且不得调用本模块。
//! Windows 换版还需候选程序单独通过 `windows-job-check`。两个命令都不读取用户配置。
//!
//! 一次发布可以带附件（例如 `kproof-export`）。附件装在程序旁边的
//! `pmev-worker.components/<worker 的 SHA-256>/<角色>/`，worker 用 [`installed_component`] 按
//! 自己的哈希查找。所以换掉或换回 worker 这一个文件，附件就随之一起切换，不会混用两个版本。
//!
//! 下载到同目录的 `downloads/`，中断后可以续传。文件在哈希核对通过之前没有执行权限。
//! 所有方法都是阻塞的，在异步运行时里要放进 `spawn_blocking`。

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use semver::Version;
use serde::{Deserialize, Serialize};

mod activation;
mod components;
mod download;
mod files;
mod locks;
mod release;
mod signed;
#[cfg(windows)]
mod windows_check;

pub use components::installed_component;
use files::sync_parent;
use locks::{try_exclusive, FileLock};
pub use locks::{ActivityGate, TaskGuard};
use signed::{check_url, malformed, DocError, Envelope, TrustRoot, PRODUCT};

/// 发布构建时用环境变量 `PMEV_UPDATE_ROOT_JSON` 写入的信任根（只含公钥）。
/// 没有设置时自升级不可用，不会退化成不验签。
pub const EMBEDDED_ROOT_JSON: Option<&str> = option_env!("PMEV_UPDATE_ROOT_JSON");

/// 新版本最多允许启动这么多次而未确认，再启动就回滚。
pub const MAX_PROBATION_STARTS: u32 = 3;

const MAX_STATE_BYTES: u64 = 1024 * 1024;
const MAX_REJECTED: usize = 32;
/// 下载和备份之外还要给磁盘留的空间。
const DISK_MARGIN: u64 = 256 * 1024 * 1024;
const SELF_CHECK_TIMEOUT: Duration = Duration::from_secs(30);

type Result<T> = std::result::Result<T, UpdateError>;

#[derive(Debug, thiserror::Error)]
pub enum UpdateError {
    #[error("this build has no embedded update root; self-update is disabled")]
    NoTrustRoot,
    #[error("update URL is not allowed: {0}")]
    InsecureUrl(&'static str),
    #[error("update request failed: {0}")]
    Http(String),
    #[error("update server returned HTTP {0}")]
    HttpStatus(u16),
    #[error("too many redirects")]
    TooManyRedirects,
    #[error("response exceeds {0} bytes")]
    TooLarge(u64),
    #[error("malformed {what}: {why}")]
    Malformed { what: &'static str, why: String },
    #[error("{0} does not carry enough valid signatures")]
    BadSignature(&'static str),
    #[error("root chain jumps from version {have} to {got}")]
    RootGap { have: u64, got: u64 },
    #[error("update root has expired")]
    RootExpired,
    #[error("release manifest has expired")]
    Expired,
    #[error("release manifest is dated in the future; check the system clock")]
    NotYetValid,
    #[error("release manifest is older than one already seen")]
    Replayed,
    #[error("refusing to downgrade from {running} to {offered}")]
    Downgrade { running: Version, offered: Version },
    #[error("release manifest uses the retired format v1; it has to be published again")]
    RetiredFormat,
    #[error("release has no artifact for {0}")]
    NoArtifact(String),
    #[error("artifact size does not match the manifest")]
    SizeMismatch,
    #[error("artifact SHA-256 does not match the manifest")]
    HashMismatch,
    #[error("not enough disk space for the update: {need} bytes needed, {free} available")]
    DiskFull { need: u64, free: u64 },
    #[error("download cancelled")]
    Cancelled,
    #[error("a task is running; update postponed")]
    Busy,
    #[error("another update operation is in progress")]
    UpdateInProgress,
    #[error("an update is already installed and waiting for restart or confirmation")]
    RestartPending,
    #[error("candidate failed its self-check: {0}")]
    SelfCheckFailed(String),
    #[error("no unconfirmed update to roll back")]
    NothingToRollBack,
    #[error("previous executable is missing or altered; cannot roll back")]
    BackupDamaged,
    #[error("{context}: {source}")]
    Io {
        context: &'static str,
        source: io::Error,
    },
}

impl From<DocError> for UpdateError {
    fn from(error: DocError) -> Self {
        match error {
            DocError::Malformed { what, why } => Self::Malformed { what, why },
            DocError::BadSignature(what) => Self::BadSignature(what),
            DocError::RootGap { have, got } => Self::RootGap { have, got },
            DocError::RootExpired => Self::RootExpired,
            DocError::Expired => Self::Expired,
            DocError::NotYetValid => Self::NotYetValid,
            DocError::RetiredFormat => Self::RetiredFormat,
            DocError::NoArtifact(target) => Self::NoArtifact(target),
            DocError::TooLarge(limit) => Self::TooLarge(limit),
            DocError::InsecureUrl(why) => Self::InsecureUrl(why),
        }
    }
}

fn io_err(context: &'static str) -> impl FnOnce(io::Error) -> UpdateError {
    move |source| UpdateError::Io { context, source }
}

// ---------------------------------------------------------------- 本地状态

#[derive(Debug, Default, Serialize, Deserialize)]
struct State {
    /// 内置根之后的轮转记录，读取时重新验签。
    root_chain: Vec<Envelope>,
    sequence: u64,
    manifest_sha256: String,
    /// 见过的最晚签发时间；本机时钟被拨回时用它判断过期。
    clock_floor_ms: u64,
    /// 启动失败并已回滚的制品，不再安装。
    rejected: Vec<String>,
    pending: Option<Pending>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Pending {
    from_version: Version,
    to_version: Version,
    from_sha256: String,
    to_sha256: String,
    starts: u32,
}

impl State {
    fn reject(&mut self, sha256: &str) {
        if !self.rejected.iter().any(|known| known == sha256) {
            if self.rejected.len() >= MAX_REJECTED {
                self.rejected.remove(0);
            }
            self.rejected.push(sha256.to_owned());
        }
    }
}

// ---------------------------------------------------------------- 升级器

#[derive(Debug, Clone)]
pub struct UpdaterConfig {
    pub feed_url: String,
    pub state_dir: PathBuf,
    /// 要替换的程序，必须是解析过符号链接的真实路径。
    pub executable: PathBuf,
    pub running_version: Version,
    pub target: String,
    /// 只放行 `http://127.0.0.0/8` 和 `http://[::1]`，供测试使用。
    pub allow_loopback_http: bool,
}

impl UpdaterConfig {
    /// 必须在进程启动时调用：程序被替换后 Linux 的 `current_exe` 会指向已删除的文件。
    pub fn for_current_exe(feed_url: String, state_dir: PathBuf) -> Result<Self> {
        let executable = std::env::current_exe()
            .and_then(fs::canonicalize)
            .map_err(io_err("locate current executable"))?;
        let running_version =
            Version::parse(env!("CARGO_PKG_VERSION")).map_err(|e| malformed("build version", e))?;
        let target =
            current_target().ok_or_else(|| UpdateError::NoArtifact("this platform".into()))?;
        Ok(Self {
            feed_url,
            state_dir,
            executable,
            running_version,
            target: target.to_owned(),
            allow_loopback_http: false,
        })
    }
}

/// 当前构建对应的发布目标名；未列出的平台不提供自升级。
pub fn current_target() -> Option<&'static str> {
    let musl = cfg!(target_env = "musl");
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") if musl => Some("x86_64-unknown-linux-musl"),
        ("linux", "x86_64") => Some("x86_64-unknown-linux-gnu"),
        ("linux", "aarch64") if musl => Some("aarch64-unknown-linux-musl"),
        ("linux", "aarch64") => Some("aarch64-unknown-linux-gnu"),
        ("windows", "x86_64") => Some("x86_64-pc-windows-msvc"),
        ("windows", "aarch64") => Some("aarch64-pc-windows-msvc"),
        ("macos", "x86_64") => Some("x86_64-apple-darwin"),
        ("macos", "aarch64") => Some("aarch64-apple-darwin"),
        _ => None,
    }
}

/// `self-check` 子命令成功时必须单独打印的一行。
pub fn self_check_line(version: &Version) -> String {
    format!("{PRODUCT} {version} self-check ok")
}

/// 已通过验签、可以下载的版本。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    version: Version,
    sequence: u64,
    expires_at_ms: u64,
    worker: ReleaseFile,
    components: Vec<ReleaseFile>,
    /// 正在运行的就是这个版本，只是附件缺失或损坏。
    repair: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ReleaseFile {
    role: String,
    url: String,
    size: u64,
    sha256: String,
    lean_version: Option<String>,
}

/// 与当前 worker 一起发布的附件。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Component {
    /// 独占一个目录，可以把整个目录开放给沙箱只读。
    pub program: PathBuf,
    /// 使用前要按它核对文件内容。
    pub sha256: String,
    pub lean_version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Check {
    UpToDate,
    /// 新版本，或当前版本缺了附件需要补装。
    Available(Release),
    /// 该版本曾在本机启动失败并回滚，等待下一个版本。
    PreviouslyFailed(Version),
    RestartPending,
}

/// 全部文件都已下载，大小和 SHA-256 已核对。文件仍在下载目录里，[`Updater::activate`] 会再核对一次。
#[derive(Debug)]
pub struct VerifiedBundle {
    release: Release,
}

/// 新程序已就位。持有期间不会有新任务开始，调用方应尽快退出进程。
#[derive(Debug)]
#[must_use = "restart the process to run the new version"]
pub struct Activated {
    pub version: Version,
    /// 改名成功后目录同步的结果。即使同步失败，也必须持锁退出，交给下次启动核对。
    durability: Result<()>,
    _activity: FileLock,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Startup {
    Normal,
    /// 新版本试运行中，健康后要调用 [`Updater::confirm_startup`]。
    Probation {
        version: Version,
        starts: u32,
    },
    /// 已换回旧程序，当前进程必须退出并由守护服务重新拉起。
    RolledBack {
        failed: Version,
        restored: Version,
    },
}

pub struct Updater {
    config: UpdaterConfig,
    root: TrustRoot,
    agent: ureq::Agent,
    gate: ActivityGate,
    self_check_args: Vec<OsString>,
    self_check_timeout: Duration,
    #[cfg(all(test, windows))]
    check_process: Option<windows_check::TestProcess>,
    sync_executable_dir: fn(&Path) -> Result<()>,
    retry_delay: Duration,
    disk_margin: u64,
}

impl Updater {
    pub fn with_embedded_root(config: UpdaterConfig) -> Result<Self> {
        Self::new(config, EMBEDDED_ROOT_JSON.ok_or(UpdateError::NoTrustRoot)?)
    }

    pub fn new(config: UpdaterConfig, root_json: &str) -> Result<Self> {
        let root = TrustRoot::parse(root_json)?;
        let gate = ActivityGate::new(&config.state_dir)?;
        // rustls 弃用 ring 是因为它没有后量子算法；aws-lc-rs 会给家用机构建引入 CMake/NASM。
        // 制品的真实性由 Ed25519 清单保证，不依赖 TLS。
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let tls = ureq::tls::TlsConfig::builder()
            .unversioned_rustls_crypto_provider(Arc::new(provider))
            .build();
        // 重定向由 fetch 逐跳检查，不交给 HTTP 库。
        let mut builder = ureq::Agent::config_builder()
            .tls_config(tls)
            .https_only(!config.allow_loopback_http)
            .http_status_as_error(false)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .timeout_connect(Some(Duration::from_secs(15)))
            .user_agent(concat!("pmev-worker/", env!("CARGO_PKG_VERSION")));
        if config.allow_loopback_http {
            builder = builder.proxy(None);
        }
        let updater = Self {
            agent: builder.build().new_agent(),
            config,
            root,
            gate,
            self_check_args: vec!["self-check".into()],
            self_check_timeout: SELF_CHECK_TIMEOUT,
            #[cfg(all(test, windows))]
            check_process: None,
            sync_executable_dir: sync_parent,
            retry_delay: Duration::from_secs(1),
            disk_margin: DISK_MARGIN,
        };
        check_url(&updater.config.feed_url, updater.config.allow_loopback_http)?;
        Ok(updater)
    }

    fn lock_operation(&self) -> Result<FileLock> {
        try_exclusive(
            &self.config.state_dir.join("update.lock"),
            UpdateError::UpdateInProgress,
        )
    }

    fn state_path(&self) -> PathBuf {
        self.config.state_dir.join("update-state.json")
    }

    fn load_state(&self) -> Result<State> {
        let file = match File::open(self.state_path()) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(State::default()),
            Err(e) => return Err(io_err("open update state")(e)),
        };
        let bytes = read_limited(file, MAX_STATE_BYTES, "read update state")?;
        serde_json::from_slice(&bytes).map_err(|e| malformed("update state", e).into())
    }

    fn save_state(&self, state: &State) -> Result<()> {
        let bytes = serde_json::to_vec(state).map_err(|e| malformed("update state", e))?;
        let temporary = self.config.state_dir.join("update-state.json.tmp");
        let mut file = File::create(&temporary).map_err(io_err("create update state"))?;
        file.write_all(&bytes)
            .and_then(|()| file.sync_all())
            .map_err(io_err("write update state"))?;
        drop(file);
        fs::rename(&temporary, self.state_path()).map_err(io_err("replace update state"))?;
        sync_parent(&temporary)
    }
}

fn now_ms() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| u64::try_from(elapsed.as_millis()).ok())
        .ok_or(UpdateError::NotYetValid)
}

fn read_limited(reader: impl Read, limit: u64, context: &'static str) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader
        .take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(io_err(context))?;
    if bytes.len() as u64 > limit {
        return Err(UpdateError::TooLarge(limit));
    }
    Ok(bytes)
}

#[cfg(test)]
use {
    components::{components_dir, MAX_RECORD_BYTES, RECORD_FILE},
    download::MAX_STALLS,
    files::{create_private_dir, hash_file},
    sha2::{Digest, Sha256},
    std::process::{Command, Stdio},
};

#[cfg(test)]
mod tests;
