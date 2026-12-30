//! 配置、目录约定和访问令牌。
//!
//! 令牌只来自环境变量 [`TOKEN_ENV`] 或仅本人可读的文件，命令行不接受令牌。

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use pmev_contract::edge_v2::{NatType, MAX_CLAIM_TOOLCHAINS};
use pmev_contract::pm_v1::{is_valid_identifier, is_valid_lean_toolchain};
use serde::Deserialize;
use url::{Host, Url};

pub const TOKEN_ENV: &str = "PMEV_WORKER_TOKEN";
const MAX_TOKEN_BYTES: usize = 512;
const MAX_CONFIG_BYTES: u64 = 256 * 1024;
const MAX_TRUST_ROOT_URL_BYTES: usize = 2_048;

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("{context}: {source}")]
    Io { context: String, source: io::Error },
    #[error("invalid config: {0}")]
    Invalid(String),
    #[error("no access token: set {TOKEN_ENV} or run `pmev-worker enroll`")]
    NoToken,
    #[error("access token is malformed")]
    BadToken,
    #[error("token file {0} is readable by other users, or its permissions cannot be checked")]
    TokenExposed(PathBuf),
}

fn io_error(context: impl Into<String>) -> impl FnOnce(io::Error) -> ConfigError {
    let context = context.into();
    move |source| ConfigError::Io { context, source }
}

fn invalid(message: impl Into<String>) -> ConfigError {
    ConfigError::Invalid(message.into())
}

/// 个人访问令牌。`Debug` 不显示内容，也没有实现 `Display`。
#[derive(Clone)]
pub struct Token(String);

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Token(..)")
    }
}

impl Token {
    pub fn parse(raw: &str) -> Result<Self, ConfigError> {
        let raw = raw.trim();
        if raw.is_empty()
            || raw.len() > MAX_TOKEN_BYTES
            || !raw.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(ConfigError::BadToken);
        }
        Ok(Self(raw.to_owned()))
    }

    /// 只用于计算 worker_id 和构造 `Authorization` 头。
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// 环境变量优先。文件必须是仅本人可读的普通文件。
    pub fn load(from_env: Option<String>, file: &Path) -> Result<Self, ConfigError> {
        if let Some(raw) = from_env {
            return Self::parse(&raw);
        }
        let opened = match open_no_follow(file) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(ConfigError::NoToken)
            }
            other => other.map_err(io_error("open token file"))?,
        };
        if !is_owner_only(&opened, file).map_err(io_error("inspect token file"))? {
            return Err(ConfigError::TokenExposed(file.to_owned()));
        }
        let mut raw = String::new();
        opened
            .take(MAX_TOKEN_BYTES as u64 + 8)
            .read_to_string(&mut raw)
            .map_err(io_error("read token file"))?;
        Self::parse(&raw)
    }

    /// 供 `enroll` 使用：以仅本人可读的权限新建文件，再替换旧文件。
    pub fn save(&self, file: &Path) -> Result<(), ConfigError> {
        if let Some(parent) = file.parent() {
            create_private_dir(parent).map_err(io_error("create config directory"))?;
        }
        let staged = file.with_extension("new");
        match fs::remove_file(&staged) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => {
                return Err(io_error("remove stale token file")(error))
            }
            _ => {}
        }
        write_owner_only(&staged, self.0.as_bytes()).map_err(io_error("write token file"))?;
        fs::rename(&staged, file).map_err(io_error("replace token file"))
    }
}

#[cfg(unix)]
fn open_no_follow(path: &Path) -> io::Result<File> {
    use rustix::fs::OFlags;
    use std::os::unix::fs::OpenOptionsExt;
    let flags = OFlags::NOFOLLOW | OFlags::NONBLOCK;
    File::options()
        .read(true)
        .custom_flags(flags.bits() as i32)
        .open(path)
}

#[cfg(not(unix))]
fn open_no_follow(path: &Path) -> io::Result<File> {
    if fs::symlink_metadata(path)?.is_file() {
        File::open(path)
    } else {
        Err(io::Error::other("not a regular file"))
    }
}

#[cfg(unix)]
fn is_owner_only(file: &File, _path: &Path) -> io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    let meta = file.metadata()?;
    Ok(meta.is_file()
        && meta.mode() & 0o077 == 0
        && meta.uid() == rustix::process::geteuid().as_raw())
}

#[cfg(windows)]
fn is_owner_only(_file: &File, path: &Path) -> io::Result<bool> {
    pmev_sandbox::windows_job::owner_only(path)
}

/// 没有办法证明文件仅本人可读，一律拒绝。
#[cfg(not(any(unix, windows)))]
fn is_owner_only(_file: &File, _path: &Path) -> io::Result<bool> {
    Ok(false)
}

#[cfg(unix)]
fn write_owner_only(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

#[cfg(windows)]
use pmev_sandbox::windows_job::write_owner_only;

#[cfg(not(any(unix, windows)))]
fn write_owner_only(_path: &Path, _bytes: &[u8]) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "token files are not supported on this platform; use the environment variable",
    ))
}

pub fn create_private_dir(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(path)
}

// ---------------------------------------------------------------- 目录

/// 安装脚本的任务锁和 `--purge` 依赖这里的默认位置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dirs {
    pub config: PathBuf,
    pub state: PathBuf,
    pub cache: PathBuf,
}

impl Dirs {
    pub fn from_env(var: impl Fn(&str) -> Option<PathBuf>) -> Option<Self> {
        let absolute = |name| var(name).filter(|path| path.is_absolute());
        if cfg!(windows) {
            let base = absolute("LOCALAPPDATA")?.join("pmev-worker");
            return Some(Self {
                config: base.join("config"),
                state: base.join("state"),
                cache: base.join("cache"),
            });
        }
        let home = absolute("HOME")?;
        Some(Self {
            config: home.join(".config/pmev-worker"),
            state: home.join(".local/state/pmev-worker"),
            cache: home.join(".cache/pmev-worker"),
        })
    }
}

// ---------------------------------------------------------------- 配置文件

/// 包签名的初始信任根（只含公钥）。
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackTrustRoot {
    pub version: u64,
    /// Ed25519 公钥，每个 64 位十六进制。
    pub base_keys: Vec<String>,
    pub base_threshold: u8,
    /// 不能签发基座命名空间的在线密钥。
    #[serde(default)]
    pub extension_keys: Vec<String>,
    pub extension_threshold: u8,
    /// 在内置的基座命名空间之外另行保留的模块名首个分量。
    #[serde(default)]
    pub reserved_namespaces: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct YieldPolicy {
    /// 主人正在使用机器时不领新任务。已经开始的任务会跑完。
    pub when_active: bool,
    /// 键鼠空闲多久算离开。
    pub idle_secs: u64,
    /// 使用电池且电量低于此值时停止，0 表示不检查电量。
    pub min_battery_percent: u8,
    /// 使用电池供电时不领新任务。
    pub pause_on_battery: bool,
}

impl Default for YieldPolicy {
    fn default() -> Self {
        Self {
            when_active: true,
            idle_secs: 120,
            min_battery_percent: 40,
            pause_on_battery: true,
        }
    }
}

/// 是否在沙箱里加载 olean 地址锁，见 `preload.rs`。只在 Linux 上有作用。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MmapLockMode {
    /// 只在 39 位及更小的地址空间启用。
    #[default]
    Auto,
    On,
    Off,
}

/// 自行构建的 `kproof-export` 程序，会取代随发布安装的那一个。正常安装不需要填写：
/// 发布清单已签名给出哈希，升级时与 worker 一起切换。两者都没有就只接草稿任务。
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KproofExport {
    /// 请放在专用目录里：Windows 上会给所在目录加一条沙箱只读权限。
    pub program: PathBuf,
    pub sha256: String,
    /// 构建它的 Lean 版本，例如 `4.36.0`。olean 格式随版本变化。
    pub lean_version: String,
}

/// 机主主动开启的 P2P 依赖分发配置（D37）。
///
/// 默认关闭（`enabled: false`），中心不能远程开启。开启后，本机与其他同样开启的
/// 成员节点直连互传，对方会看到本机的公网 IP。`Debug` 隐藏绑定的 IP 地址。
#[derive(Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct P2pConfig {
    /// 默认关闭（D37 §1）。
    pub enabled: bool,
    /// 可选的 UDP 监听地址，例如 `"0.0.0.0:41234"` 或 `"[::]:41234"`。
    pub bind: Option<String>,
    /// 本机 NAT 类型；缺省视为 `Symmetric`（只下载不上传）。
    pub nat_type: Option<NatType>,
    /// 实测物理上行带宽（kbps），0 表示未知（只下载不上传）。
    pub uplink_kbps: u32,
    /// 自设上传速率上限（字节/秒），内部封顶 2 MB/s，0 表示只下载。
    pub max_upload_bytes_per_sec: Option<u64>,
}

impl P2pConfig {
    /// 解析已通过配置校验的 UDP 监听地址。
    #[cfg(any(test, feature = "p2p"))]
    pub fn parsed_bind(&self) -> Option<SocketAddr> {
        self.bind.as_deref().and_then(|raw| raw.parse().ok())
    }
}

impl fmt::Debug for P2pConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("P2pConfig")
            .field("enabled", &self.enabled)
            .field("bind_configured", &self.bind.is_some())
            .field("nat_type", &self.nat_type)
            .field("uplink_kbps", &self.uplink_kbps)
            .field("max_upload_bytes_per_sec", &self.max_upload_bytes_per_sec)
            .finish()
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// 中心的边缘端口，HTTPS；回环地址可用 HTTP。
    pub server_url: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default = "default_region")]
    pub isp_region_tag: String,
    /// 工具链名到安装目录。Windows 上会给目录加一条沙箱只读权限，请指定专用副本。
    #[serde(default)]
    pub toolchains: BTreeMap<String, PathBuf>,
    #[serde(default)]
    pub kproof_export: Option<KproofExport>,
    /// 同时执行的任务数。
    #[serde(default = "default_slots")]
    pub slots: u16,
    /// 每个任务的 Lean 线程数，缺省将可用 CPU 线程的一半分给各槽，每槽 1 至 8 线程。
    #[serde(default)]
    pub lean_threads: Option<u16>,
    /// 全部任务合计的内存上限，不能突破当前空闲量与主机硬上限。
    /// Linux 有效内存不超过 8 GiB 时默认 2816 MiB，优先接轻量任务。
    #[serde(default)]
    pub max_memory_mb: Option<u32>,
    #[serde(default = "default_cache_gb")]
    pub cache_max_gb: u32,
    /// Optional share of the existing cache ceiling, in MiB.
    #[serde(default)]
    pub cold_cache_mib: u32,
    #[serde(default)]
    pub constrained_unpack: bool,
    /// Optional HTTPS directory for signed public one-hop S11 updates.
    #[serde(default)]
    pub delta_origin: Option<String>,
    /// 缓存再大也给磁盘留出的空间。
    #[serde(default = "default_reserve_gb")]
    pub disk_reserve_gb: u32,
    #[serde(default, rename = "yield")]
    pub yield_policy: YieldPolicy,
    #[serde(default)]
    pub p2p: P2pConfig,
    #[serde(default)]
    pub mmap_lock: MmapLockMode,
    /// 可选的草案（`lean4:l1-draft`）自动 T1 `module` 内存优化（默认关闭，绝不影响正式档 `lean4:l1`）。
    #[serde(default)]
    pub draft_auto_module: bool,
    #[serde(default)]
    pub pack_trust_root: Option<PackTrustRoot>,
    /// 信任根轮转文档（`v<N>.pmroot`）的基地址；须为 HTTPS（或本机回环 HTTP）。
    #[serde(default)]
    pub trust_root_base_url: Option<String>,
    #[serde(default)]
    pub update_feed_url: Option<String>,
    #[serde(default = "default_update_hours")]
    pub update_interval_hours: u32,
}

fn default_region() -> String {
    "unknown".into()
}
fn default_slots() -> u16 {
    1
}
fn default_cache_gb() -> u32 {
    30
}
fn default_reserve_gb() -> u32 {
    10
}
fn default_update_hours() -> u32 {
    6
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let file = File::open(path).map_err(io_error(format!("open config {}", path.display())))?;
        let mut bytes = Vec::new();
        file.take(MAX_CONFIG_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(io_error("read config"))?;
        if bytes.len() as u64 > MAX_CONFIG_BYTES {
            return Err(invalid("file is too large"));
        }
        Self::parse(&bytes)
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, ConfigError> {
        // serde 的报错会引用未知字段名和值；有人可能把令牌误写进来，所以只给位置。
        let config: Self = serde_json::from_slice(bytes).map_err(|error| {
            invalid(format!(
                "unknown field, wrong type or bad JSON at line {} column {}",
                error.line(),
                error.column()
            ))
        })?;
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<(), ConfigError> {
        let require = |ok: bool, message: &str| if ok { Ok(()) } else { Err(invalid(message)) };
        require((1..=64).contains(&self.slots), "slots must be 1 to 64")?;
        require(self.lean_threads != Some(0), "lean_threads must not be 0")?;
        require(
            self.max_memory_mb.is_none_or(|mb| mb >= 256),
            "max_memory_mb must be at least 256",
        )?;
        require(self.cache_max_gb >= 1, "cache_max_gb must be at least 1")?;
        require(
            self.update_interval_hours >= 1,
            "update_interval_hours must be at least 1",
        )?;
        require(
            self.yield_policy.min_battery_percent <= 100,
            "min_battery_percent must be at most 100",
        )?;
        require(
            self.isp_region_tag.len() <= 64 && is_valid_identifier(&self.isp_region_tag),
            "invalid isp_region_tag",
        )?;
        require(
            self.display_name.as_ref().is_none_or(|name| {
                (1..=64).contains(&name.len()) && !name.chars().any(char::is_control)
            }),
            "invalid display_name",
        )?;
        require(
            self.toolchains
                .iter()
                .all(|(name, path)| is_valid_lean_toolchain(name) && path.is_absolute()),
            "toolchains must map leanprover/lean4:vX.Y.Z to absolute paths",
        )?;
        // 领单时要逐个报给中心，协议有上限。
        require(
            self.toolchains.len() <= MAX_CLAIM_TOOLCHAINS,
            "too many toolchains",
        )?;
        require(
            self.trust_root_base_url
                .as_deref()
                .is_none_or(is_valid_trust_root_base_url),
            "trust_root_base_url must be an https (or loopback http) URL without credentials, query, fragment or control characters",
        )?;
        require(
            self.p2p
                .bind
                .as_deref()
                .is_none_or(|addr| addr.parse::<SocketAddr>().is_ok()),
            "p2p.bind must be a valid socket address such as 0.0.0.0:41234",
        )?;
        require(
            self.kproof_export.as_ref().is_none_or(|export| {
                export.program.is_absolute()
                    && export.sha256.len() == 64
                    && export.sha256.bytes().all(|byte| byte.is_ascii_hexdigit())
                    && is_valid_lean_toolchain(&format!(
                        "leanprover/lean4:v{}",
                        export.lean_version
                    ))
            }),
            "kproof_export needs an absolute program path, its SHA-256 and a Lean version",
        )
    }
}

/// 校验信任根轮转文档的基地址：只接受 HTTPS 或字面回环 HTTP，禁止凭据、查询串、片段和控制字符。
fn is_valid_trust_root_base_url(value: &str) -> bool {
    if value.is_empty()
        || value.len() > MAX_TRUST_ROOT_URL_BYTES
        || !value.bytes().all(|b| b.is_ascii_graphic())
        || value.contains('\\')
    {
        return false;
    }
    let Ok(url) = Url::parse(value) else {
        return false;
    };
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return false;
    }
    let loopback = match url.host() {
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        _ => false,
    };
    url.scheme() == "https" || (url.scheme() == "http" && loopback)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(extra: &str) -> Result<Config, ConfigError> {
        Config::parse(format!(r#"{{"server_url":"https://example.org"{extra}}}"#).as_bytes())
    }

    #[test]
    fn defaults_favour_the_owner_of_the_machine() {
        let config = parse("").unwrap();
        assert_eq!(config.slots, 1);
        assert_eq!(config.cold_cache_mib, 0);
        assert!(!config.constrained_unpack);
        assert!(config.delta_origin.is_none());
        assert!(config.yield_policy.when_active && config.yield_policy.pause_on_battery);
        assert!(config.max_memory_mb.is_none() && config.update_feed_url.is_none());
        assert_eq!(config.mmap_lock, MmapLockMode::Auto);
        assert!(!config.p2p.enabled);
        assert!(config.p2p.bind.is_none());
        assert!(config.p2p.nat_type.is_none());
        assert_eq!(config.p2p.uplink_kbps, 0);
        assert!(config.p2p.max_upload_bytes_per_sec.is_none());
        let on = parse(r#","mmap_lock":"on""#).unwrap();
        assert_eq!(on.mmap_lock, MmapLockMode::On);
    }

    #[test]
    fn p2p_config_validates_bind_and_redacts_ip_in_debug() {
        let cfg = parse(
            r#","p2p":{"enabled":true,"bind":"93.184.216.34:41234","nat_type":"public_v4","uplink_kbps":100000,"max_upload_bytes_per_sec":1500000}"#,
        )
        .unwrap();
        assert!(cfg.p2p.enabled);
        assert_eq!(
            cfg.p2p.parsed_bind(),
            Some("93.184.216.34:41234".parse().unwrap())
        );
        assert_eq!(cfg.p2p.nat_type, Some(NatType::PublicV4));
        assert_eq!(cfg.p2p.uplink_kbps, 100_000);
        assert_eq!(cfg.p2p.max_upload_bytes_per_sec, Some(1_500_000));

        let rendered = format!("{:?}", cfg.p2p);
        assert!(!rendered.contains("93.184.216.34"), "{rendered}");
        assert!(!rendered.contains("41234"), "{rendered}");
        assert!(rendered.contains("bind_configured: true"), "{rendered}");

        // IPv6 bind and download-only config parse cleanly.
        let v6 = parse(r#","p2p":{"enabled":true,"bind":"[::]:0","max_upload_bytes_per_sec":0}"#)
            .unwrap();
        assert_eq!(v6.p2p.parsed_bind(), Some("[::]:0".parse().unwrap()));
        assert_eq!(v6.p2p.max_upload_bytes_per_sec, Some(0));

        // Invalid bind or unknown fields rejected cleanly.
        for bad in [
            r#","p2p":{"enabled":true,"bind":"not-a-socket"}"#,
            r#","p2p":{"enabled":true,"bind":"0.0.0.0"}"#,
            r#","p2p":{"enabled":true,"bind":" 0.0.0.0:41234"}"#,
            r#","p2p":{"enabled":true,"nat_type":"invalid"}"#,
            r#","p2p":{"enabled":true,"unknown_field":1}"#,
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn rejects_bad_values_without_quoting_them() {
        for bad in [
            r#","slots":0"#,
            r#","slots":65"#,
            r#","lean_threads":0"#,
            r#","max_memory_mb":1"#,
            r#","cache_max_gb":0"#,
            r#","yield":{"min_battery_percent":101}"#,
            r#","isp_region_tag":"a b""#,
            r#","toolchains":{"leanprover/lean4:v4.36.0":"relative"}"#,
            r#","toolchains":{"../x":"/abs"}"#,
            r#","kproof_export":{"program":"relative","sha256":"","lean_version":"4.36.0"}"#,
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
        let error = parse(r#","pmt_secretvalue":"pmt_other""#)
            .unwrap_err()
            .to_string();
        assert!(!error.contains("pmt_"), "{error}");
    }

    #[test]
    fn trust_root_base_url_accepts_only_clean_https_or_loopback_http() {
        for good in [
            "https://releases.example.org/trust-roots",
            "https://releases.example.org/trust-roots/",
            "http://127.0.0.1:8792/roots",
            "http://[::1]:8792/roots",
        ] {
            let config = parse(&format!(r#","trust_root_base_url":"{good}""#)).unwrap();
            assert_eq!(config.trust_root_base_url.as_deref(), Some(good));
        }
        for bad in [
            "http://releases.example.org/roots",
            "http://localhost:8792/roots",
            "ftp://releases.example.org/roots",
            "https://user:pmt_secret@releases.example.org/roots",
            "https://releases.example.org/roots?token=pmt_secret",
            "https://releases.example.org/roots#frag",
            "https://releases.example.org/roots\\x",
            "https://releases.example.org/roots with space",
            "",
            "/relative/path",
        ] {
            let encoded = serde_json::to_string(bad).unwrap();
            let err = parse(&format!(r#","trust_root_base_url":{encoded}"#))
                .unwrap_err()
                .to_string();
            assert!(!err.contains("pmt_secret"), "{bad}: {err}");
        }
    }

    #[test]
    fn token_is_checked_and_never_shown() {
        let token = Token::parse(" pmt_abcdef \n").unwrap();
        assert_eq!(token.expose(), "pmt_abcdef");
        assert!(!format!("{token:?}").contains("abcdef"));
        for bad in ["", "  ", "a b", "a\nb", "\u{e9}", &"x".repeat(513)] {
            assert!(Token::parse(bad).is_err(), "{bad:?}");
        }
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("token");
        let env = Token::load(Some("pmt_env".into()), &file).unwrap();
        assert_eq!(env.expose(), "pmt_env");
        assert!(matches!(
            Token::load(None, &file),
            Err(ConfigError::NoToken)
        ));
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn a_token_file_others_can_read_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("token");
        fs::write(&file, "pmt_exposed").unwrap();
        // `*S-1-1-0` 是 Everyone。
        #[cfg(windows)]
        assert!(std::process::Command::new("icacls")
            .arg(&file)
            .args(["/grant", "*S-1-1-0:R"])
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap()
            .success());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();
        }
        let error = Token::load(None, &file).unwrap_err();
        assert!(matches!(error, ConfigError::TokenExposed(_)), "{error}");
        assert!(!error.to_string().contains("pmt_"));
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn token_file_round_trips_and_links_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("config/token");
        for value in ["pmt_first", "pmt_second"] {
            Token::parse(value).unwrap().save(&file).unwrap();
            assert_eq!(Token::load(None, &file).unwrap().expose(), value);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&file).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
            let link = dir.path().join("link");
            std::os::unix::fs::symlink(&file, &link).unwrap();
            assert!(Token::load(None, &link).is_err());
        }
    }

    #[test]
    fn directories_need_an_absolute_home() {
        assert!(Dirs::from_env(|_| None).is_none());
        assert!(Dirs::from_env(|_| Some("relative".into())).is_none());
        let home = if cfg!(windows) { "C:\\u" } else { "/home/u" };
        let dirs = Dirs::from_env(|_| Some(home.into())).unwrap();
        assert!(dirs.cache.starts_with(home) && dirs.cache != dirs.state);
    }
}
