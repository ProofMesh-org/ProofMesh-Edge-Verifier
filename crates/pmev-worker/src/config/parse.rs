use super::{io_error, Config, ConfigError};
use pmev_contract::edge_v2::MAX_CLAIM_TOOLCHAINS;
use pmev_contract::pm_v1::{is_valid_identifier, is_valid_lean_toolchain};
use std::fs::File;
use std::io::Read;
use std::net::SocketAddr;
use std::path::Path;
use url::{Host, Url};

const MAX_CONFIG_BYTES: u64 = 256 * 1024;
const MAX_TRUST_ROOT_URL_BYTES: usize = 2_048;

fn invalid(message: impl Into<String>) -> ConfigError {
    ConfigError::Invalid(message.into())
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
