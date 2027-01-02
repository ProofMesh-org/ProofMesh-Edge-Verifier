//! 配置、目录约定和访问令牌。
//!
//! 令牌只来自环境变量 [`TOKEN_ENV`] 或仅本人可读的文件，命令行不接受令牌。

mod parse;
mod token;

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io;
#[cfg(any(test, feature = "p2p"))]
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use pmev_contract::edge_v2::NatType;
use serde::Deserialize;

pub const TOKEN_ENV: &str = "PMEV_WORKER_TOKEN";

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("{context}: {source}")]
    Io { context: String, source: io::Error },
    #[error("invalid config: {0}")]
    Invalid(String),
    #[error("no access token: run `pmev-worker login`, use enroll or set {TOKEN_ENV}")]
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

/// 个人访问令牌。`Debug` 不显示内容，也没有实现 `Display`。
#[derive(Clone)]
pub struct Token(String);

// ---------------------------------------------------------------- 目录

pub fn create_private_dir(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(path)
}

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
#[derive(Debug, Clone, Deserialize, serde::Serialize)]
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
