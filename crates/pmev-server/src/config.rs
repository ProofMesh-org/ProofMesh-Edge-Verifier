//! Server configuration from environment variables. Names follow the previous
//! verifier, so an existing deployment keeps its `PM_VERIFY_*` file.
//!
//! Errors name the variable and never quote its value.

use crate::central_setup::{self, CentralConfig};
use crate::edge_api::EdgeConfig;
use pmev_contract::lane::LeanLane;
use pmev_contract::pm_v1::{is_valid_identifier, is_valid_secret, is_valid_worker_id};
use std::collections::BTreeSet;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

/// A credential. It is neither printable nor serializable by accident.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    pub fn new(value: impl Into<String>) -> Option<Self> {
        let value = value.into();
        is_valid_secret(&value).then_some(Self(value))
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(String);

impl ConfigError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

pub(crate) fn err<T>(message: impl Into<String>) -> Result<T, ConfigError> {
    Err(ConfigError(message.into()))
}

/// Key that signs new receipts, plus retired keys that may still verify old ones.
#[derive(Debug, Clone)]
pub struct ReceiptKeys {
    pub active: Secret,
    pub kid: Option<String>,
    /// Retired keys with the key id their receipts carry.
    pub retired: Vec<(Secret, Option<String>)>,
}

/// One Host-facing lane. Lanes share the process and the database, nothing else.
#[derive(Debug, Clone)]
pub struct LaneConfig {
    /// Stable key of the lane in the store, for example `L1` or `AXIOMS`.
    pub id: String,
    pub lane: LeanLane,
    pub capability: String,
    pub environment: String,
    pub bind: SocketAddr,
    pub submit_token: Secret,
    pub receipt_keys: ReceiptKeys,
    /// Worker name the Host expects in receipts. Required outside L1.
    pub canonical_worker_id: Option<String>,
    pub plans: Option<PlansConfig>,
    /// Opt-in wall time for large, standalone formal L1 submissions.
    pub large_leaf_timeout_secs: u32,
}

#[derive(Debug, Clone)]
pub struct PlansConfig {
    pub directory: PathBuf,
    /// Required owner of plan files. Defaults to the owner of the directory.
    pub owner_uid: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct CallbackConfig {
    /// Origin of the service, without a trailing slash.
    pub origin: String,
    pub token: Secret,
}

#[derive(Debug, Clone)]
pub struct AdminConfig {
    pub bind: SocketAddr,
    pub token: Secret,
}

/// Bounds of one listener. Edge listeners use their own values.
#[derive(Debug, Clone, Copy)]
pub struct ConnectionLimits {
    pub max_connections: usize,
    pub header_timeout: Duration,
    pub body_timeout: Duration,
    /// Whole life of a connection, including the answer.
    pub connection_timeout: Duration,
    /// How long running requests may take after shutdown began.
    pub drain_timeout: Duration,
    pub keep_alive: bool,
}

impl Default for ConnectionLimits {
    fn default() -> Self {
        Self {
            max_connections: 256,
            header_timeout: Duration::from_secs(5),
            // The Host gives up after 15 seconds.
            body_timeout: Duration::from_secs(12),
            connection_timeout: Duration::from_secs(40),
            drain_timeout: Duration::from_secs(20),
            keep_alive: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub state_dir: PathBuf,
    pub lanes: Vec<LaneConfig>,
    /// A separate listener and signing domain, never part of the Host lane pool.
    pub dag: Option<LaneConfig>,
    pub callback: Option<CallbackConfig>,
    /// Direct Points service origin and its separate service credential.
    pub points: Option<CallbackConfig>,
    pub admin: Option<AdminConfig>,
    pub edge: Option<EdgeConfig>,
    /// Without it no formal job can be signed as passed.
    pub central: Option<CentralConfig>,
    pub limits: ConnectionLimits,
    /// Delete jobs this long after they settled. `None` keeps them.
    pub retention: Option<Duration>,
    /// Off during a trial run next to the previous verifier: notices are stored, but
    /// the Host is not told to demote anyone.
    pub deliver_quarantine: bool,
    /// How long a formal job is retried after a fault, counted from its enqueueing.
    /// Then it ends with a signed fault. Jobs nobody started are not affected.
    pub job_limit: Duration,
    /// Delay new formal work after comparable trusted resource failures.
    pub resource_backoff: Duration,
}

const DEFAULT_BIND: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), 8791);

impl ServerConfig {
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::load(&|name| match std::env::var(name) {
            Ok(value) => Ok(Some(value)),
            Err(std::env::VarError::NotPresent) => Ok(None),
            Err(std::env::VarError::NotUnicode(_)) => err(format!("{name} is not valid UTF-8")),
        })
    }

    /// `lookup` returns the raw value of a variable, or `None` when it is unset.
    pub fn load(
        lookup: &dyn Fn(&str) -> Result<Option<String>, ConfigError>,
    ) -> Result<Self, ConfigError> {
        let env = Env { lookup };
        let allow_non_loopback = env.flag("PM_VERIFY_ALLOW_NON_LOOPBACK")?;
        let state_dir = existing_directory("PM_VERIFY_STATE", &env.required("PM_VERIFY_STATE")?)?;

        let mut lanes = vec![primary_lane(&env)?];
        for name in env.list("PM_VERIFY_LANES")? {
            lanes.push(extra_lane(&env, &name)?);
        }

        let callback = match (
            env.optional("PM_VERIFY_HOST_URL")?,
            env.secret_opt("PM_VERIFY_HOST_CALLBACK_TOKEN")?,
        ) {
            (None, None) => None,
            (Some(url), Some(token)) => Some(CallbackConfig {
                origin: validate_origin("PM_VERIFY_HOST_URL", &url)?,
                token,
            }),
            _ => {
                return err(
                    "PM_VERIFY_HOST_URL and PM_VERIFY_HOST_CALLBACK_TOKEN must be set together",
                )
            }
        };

        let points = match (
            env.optional("PM_VERIFY_POINTS_URL")?,
            env.secret_opt("PM_VERIFY_POINTS_TOKEN")?,
        ) {
            (Some(url), Some(token)) => Some(CallbackConfig {
                origin: validate_origin("PM_VERIFY_POINTS_URL", &url)?,
                token,
            }),
            _ => None,
        };

        let admin = match (
            env.address("PM_VERIFY_ADMIN_BIND")?,
            env.secret_opt("PM_VERIFY_ADMIN_TOKEN")?,
        ) {
            (None, None) => None,
            (Some(bind), Some(token)) => {
                if !bind.ip().is_loopback() {
                    return err("PM_VERIFY_ADMIN_BIND must be a loopback address");
                }
                Some(AdminConfig { bind, token })
            }
            _ => return err("PM_VERIFY_ADMIN_BIND and PM_VERIFY_ADMIN_TOKEN must be set together"),
        };

        let mut limits = ConnectionLimits::default();
        limits.max_connections = env.number(
            "PM_VERIFY_MAX_CONNECTIONS",
            1..=16_384,
            limits.max_connections as u64,
        )? as usize;

        // The Host treats an unknown request as lost, so nothing expires by default.
        let retention = match env.number("PM_VERIFY_RETENTION_SECS", 0..=315_360_000, 0)? {
            0 => None,
            seconds if seconds < 86_400 => {
                return err("PM_VERIFY_RETENTION_SECS must be 0 or at least 86400")
            }
            seconds => Some(Duration::from_secs(seconds)),
        };
        let deliver_quarantine = !env.flag("PM_VERIFY_HOLD_QUARANTINE_NOTICES")?;
        let job_limit = env.number("PM_VERIFY_JOB_LIMIT_SECS", 3_600..=2_592_000, 86_400)?;

        let edge = EdgeConfig::load(&env)?;
        if edge.is_some() && callback.is_none() {
            // Access tokens of nodes are confirmed by the Host.
            return err("PM_VERIFY_EDGE_BIND requires PM_VERIFY_HOST_URL");
        }
        let central = match (env.optional("PM_VERIFY_CENTRAL_REVIEW")?, &edge) {
            (None, _) => None,
            (Some(_), None) => return err("PM_VERIFY_CENTRAL_REVIEW requires PM_VERIFY_EDGE_BIND"),
            (Some(file), Some(edge)) => Some(
                central_setup::read_config(Path::new(&file), edge).map_err(|reason| {
                    ConfigError::new(format!("PM_VERIFY_CENTRAL_REVIEW {reason}"))
                })?,
            ),
        };

        let dag = if env.flag("PM_VERIFY_DAG_ENABLED")? {
            Some(lane_from(
                &env,
                "PM_VERIFY_DAG_",
                pmev_scheduler::dag_l2::DAG_CAPABILITY.into(),
                None,
            )?)
        } else {
            None
        };
        let config = Self {
            state_dir,
            lanes,
            dag,
            callback,
            points,
            admin,
            edge,
            central,
            limits,
            retention,
            deliver_quarantine,
            job_limit: Duration::from_secs(job_limit),
            resource_backoff: Duration::from_secs(env.number(
                "PM_VERIFY_RESOURCE_BACKOFF_SECS",
                0..=86_400,
                900,
            )?),
        };
        config.check_isolation(allow_non_loopback)?;
        config.check_dag()?;
        Ok(config)
    }

    pub(crate) fn check_dag(&self) -> Result<(), ConfigError> {
        let Some(lane) = &self.dag else {
            return Ok(());
        };
        if lane.lane != LeanLane::DagL2
            || lane.id != LeanLane::DagL2.name()
            || lane.capability != pmev_scheduler::dag_l2::DAG_CAPABILITY
            || lane.canonical_worker_id.is_none()
        {
            return err("invalid PM_VERIFY_DAG_* lane");
        }
        if self.callback.is_none()
            || !self.edge.as_ref().is_some_and(|edge| {
                edge.pack_trust.is_some() && edge.environments.contains_key(&lane.environment)
            })
        {
            return err("PM_VERIFY_DAG_ENABLED needs authenticated edge service and a trusted edge environment");
        }
        if !self
            .central
            .as_ref()
            .is_some_and(|envs| envs.contains_key(&lane.environment))
        {
            return err("PM_VERIFY_DAG_ENVIRONMENT must be present in PM_VERIFY_CENTRAL_REVIEW");
        }
        Ok(())
    }

    /// The Host requires separate addresses, workers and secrets per lane.
    fn check_isolation(&self, allow_non_loopback: bool) -> Result<(), ConfigError> {
        let mut ids = BTreeSet::new();
        let mut workers = BTreeSet::new();
        let mut addresses = BTreeSet::new();
        let mut secrets: Vec<(&str, &Secret)> = Vec::new();
        for lane in self.lanes.iter().chain(&self.dag) {
            if !ids.insert(lane.id.as_str()) {
                return err(format!("lane {} is configured twice", lane.id));
            }
            if !allow_non_loopback && !lane.bind.ip().is_loopback() {
                return err(format!(
                    "lane {} binds a non-loopback address; set PM_VERIFY_ALLOW_NON_LOOPBACK=1 to allow it",
                    lane.id
                ));
            }
            if lane.bind.port() != 0 && !addresses.insert(lane.bind) {
                return err(format!(
                    "lane {} reuses the address of another lane",
                    lane.id
                ));
            }
            if let Some(worker) = &lane.canonical_worker_id {
                if !workers.insert(worker.as_str()) {
                    return err(format!(
                        "lane {} reuses the worker id of another lane",
                        lane.id
                    ));
                }
            }
            secrets.push((lane.id.as_str(), &lane.submit_token));
            secrets.push((lane.id.as_str(), &lane.receipt_keys.active));
            secrets.extend(
                lane.receipt_keys
                    .retired
                    .iter()
                    .map(|(key, _)| (lane.id.as_str(), key)),
            );
        }
        if let Some(callback) = &self.callback {
            secrets.push(("host callback", &callback.token));
        }
        if let Some(points) = &self.points {
            secrets.push(("Points", &points.token));
        }
        if let Some(admin) = &self.admin {
            if admin.bind.port() != 0 && !addresses.insert(admin.bind) {
                return err("PM_VERIFY_ADMIN_BIND reuses the address of a lane");
            }
            secrets.push(("admin", &admin.token));
        }
        if let Some(edge) = &self.edge {
            if !allow_non_loopback && !edge.bind.ip().is_loopback() {
                return err(
                    "PM_VERIFY_EDGE_BIND is not a loopback address; set PM_VERIFY_ALLOW_NON_LOOPBACK=1 to allow it",
                );
            }
            if edge.bind.port() != 0 && !addresses.insert(edge.bind) {
                return err("PM_VERIFY_EDGE_BIND reuses the address of another listener");
            }
        }
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for (owner, secret) in secrets {
            let reused_in_storage = self
                .edge
                .as_ref()
                .and_then(|e| e.r2.as_ref())
                .is_some_and(|r2| r2.signer.uses_credential(secret));
            if reused_in_storage || !seen.insert(secret.expose()) {
                return err(format!(
                    "a secret of {owner} is used for more than one purpose"
                ));
            }
        }
        Ok(())
    }
}

fn primary_lane(env: &Env<'_>) -> Result<LaneConfig, ConfigError> {
    let capability = env
        .optional("PM_VERIFY_CAPABILITY")?
        .unwrap_or_else(|| "lean4:l1".to_owned());
    let mut lane = lane_from(env, "PM_VERIFY_", capability, Some(DEFAULT_BIND))?;
    if let Some(raw) = env.optional("PM_VERIFY_PLANS")? {
        if !cfg!(unix) {
            // Windows has no O_NOFOLLOW | O_NONBLOCK open in the standard library.
            return err("PM_VERIFY_PLANS is only supported on Unix; use /v1/enqueue-lean");
        }
        if !lane.lane.is_l1_family() {
            return err("PM_VERIFY_PLANS is only allowed for an L1 lane");
        }
        let owner_uid = match env.optional("PM_VERIFY_PLANS_UID")? {
            None => None,
            Some(raw) => match raw.parse() {
                Ok(uid) => Some(uid),
                Err(_) => return err("PM_VERIFY_PLANS_UID must be a numeric user id"),
            },
        };
        lane.plans = Some(PlansConfig {
            directory: existing_directory("PM_VERIFY_PLANS", &raw)?,
            owner_uid,
        });
    }
    Ok(lane)
}

fn extra_lane(env: &Env<'_>, name: &str) -> Result<LaneConfig, ConfigError> {
    let capability = match name {
        "L1" => "lean4:l1",
        "L1_GLUE" => "lean4:l1-glue",
        "AXIOMS" => "lean4:axioms",
        "L2" => "lean4:l2",
        "BUILD_L1" | "BUILD_L2" => "lean4:module-build",
        "CERTIFICATE" => "lean4:certificate",
        _ => return err("PM_VERIFY_LANES contains an unknown lane name"),
    };
    let lane = lane_from(
        env,
        &format!("PM_VERIFY_{name}_"),
        capability.to_owned(),
        None,
    )?;
    if lane.id != name {
        return err(format!(
            "PM_VERIFY_{name}_ENVIRONMENT belongs to lane {}",
            lane.id
        ));
    }
    Ok(lane)
}

fn lane_from(
    env: &Env<'_>,
    prefix: &str,
    capability: String,
    default_bind: Option<SocketAddr>,
) -> Result<LaneConfig, ConfigError> {
    let var = |suffix: &str| format!("{prefix}{suffix}");
    let environment = env.required(&var("ENVIRONMENT"))?;
    if !is_valid_identifier(&environment) {
        return err(format!("{} is not a valid identifier", var("ENVIRONMENT")));
    }
    let lane = match LeanLane::from_scope(&capability, &environment) {
        // Drafts share the L1 lane; DAG jobs have an interface of their own.
        Some(LeanLane::DagL2) if prefix == "PM_VERIFY_DAG_" => LeanLane::DagL2,
        Some(lane) if !lane.is_draft() && !lane.is_dag() => lane,
        _ => return err(format!("{prefix}* does not describe a supported lane")),
    };
    let id = if capability == "lean4:l1-glue" {
        "L1_GLUE"
    } else {
        lane.name()
    };
    let bind = match env.address(&var("BIND"))?.or(default_bind) {
        Some(bind) => bind,
        None => return err(format!("{} is required", var("BIND"))),
    };
    let kid = env.optional(&var("RECEIPT_KEY_ID"))?;
    if !kid.as_deref().is_none_or(is_valid_identifier) {
        return err(format!(
            "{} is not a valid identifier",
            var("RECEIPT_KEY_ID")
        ));
    }
    let retired = retired_keys(
        env,
        &var("RECEIPT_FALLBACK_KEYS"),
        &var("RECEIPT_FALLBACK_KEY_IDS"),
    )?;
    let canonical_worker_id = env.optional(&var("WORKER_ID"))?;
    match canonical_worker_id.as_deref() {
        // `*` is Host syntax and never the name of a worker.
        Some(worker) if worker == "*" || !is_valid_worker_id(worker) => {
            return err(format!("{} is not a valid worker id", var("WORKER_ID")))
        }
        None if !lane.is_l1_family() => {
            return err(format!("{} is required for lane {id}", var("WORKER_ID")))
        }
        _ => {}
    }
    Ok(LaneConfig {
        id: id.to_owned(),
        lane,
        capability,
        environment,
        bind,
        submit_token: env.secret(&var("SUBMIT_TOKEN"))?,
        receipt_keys: ReceiptKeys {
            active: env.secret(&var("RECEIPT_KEY"))?,
            kid,
            retired,
        },
        canonical_worker_id,
        plans: None,
        large_leaf_timeout_secs: env.number(&var("LARGE_LEAF_TIMEOUT_SECS"), 180..=1_200, 180)?
            as u32,
    })
}

/// Retired keys use the Host's comma-separated format. Their key ids go into a second
/// list of the same length, with `-` for a key that had none.
fn retired_keys(
    env: &Env<'_>,
    keys: &str,
    ids: &str,
) -> Result<Vec<(Secret, Option<String>)>, ConfigError> {
    let secrets = env.list(keys)?;
    let mut kids = env.list(ids)?;
    if kids.is_empty() {
        kids = vec!["-".to_owned(); secrets.len()];
    }
    if kids.len() != secrets.len() {
        return err(format!("{ids} must have one entry per key in {keys}"));
    }
    let mut retired = Vec::new();
    for (raw, kid) in secrets.into_iter().zip(kids) {
        let Some(key) = Secret::new(raw) else {
            return err(format!("{keys} contains an invalid key"));
        };
        let kid = (kid != "-").then_some(kid);
        if !kid.as_deref().is_none_or(is_valid_identifier) {
            return err(format!("{ids} contains an invalid key id"));
        }
        retired.push((key, kid));
    }
    Ok(retired)
}

/// Typed access to variables, shared with the other listeners of this crate.
pub(crate) struct Env<'a> {
    pub(crate) lookup: &'a dyn Fn(&str) -> Result<Option<String>, ConfigError>,
}

impl Env<'_> {
    pub(crate) fn optional(&self, name: &str) -> Result<Option<String>, ConfigError> {
        Ok((self.lookup)(name)?
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty()))
    }

    pub(crate) fn required(&self, name: &str) -> Result<String, ConfigError> {
        match self.optional(name)? {
            Some(value) => Ok(value),
            None => err(format!("{name} is required")),
        }
    }

    pub(crate) fn secret_opt(&self, name: &str) -> Result<Option<Secret>, ConfigError> {
        match self.optional(name)? {
            None => Ok(None),
            Some(value) => match Secret::new(value) {
                Some(secret) => Ok(Some(secret)),
                None => err(format!(
                    "{name} must be at least 32 printable ASCII characters and not a member token"
                )),
            },
        }
    }

    pub(crate) fn secret(&self, name: &str) -> Result<Secret, ConfigError> {
        match self.secret_opt(name)? {
            Some(secret) => Ok(secret),
            None => err(format!("{name} is required")),
        }
    }

    pub(crate) fn address(&self, name: &str) -> Result<Option<SocketAddr>, ConfigError> {
        match self.optional(name)? {
            None => Ok(None),
            Some(value) => match value.parse() {
                Ok(address) => Ok(Some(address)),
                Err(_) => err(format!("{name} must be an IP address with a port")),
            },
        }
    }

    pub(crate) fn flag(&self, name: &str) -> Result<bool, ConfigError> {
        match self.optional(name)?.as_deref() {
            None | Some("0") => Ok(false),
            Some("1") => Ok(true),
            _ => err(format!("{name} must be 0 or 1")),
        }
    }

    pub(crate) fn number(
        &self,
        name: &str,
        range: std::ops::RangeInclusive<u64>,
        default: u64,
    ) -> Result<u64, ConfigError> {
        match self.optional(name)? {
            None => Ok(default),
            Some(value) => match value.parse() {
                Ok(number) if range.contains(&number) => Ok(number),
                _ => err(format!(
                    "{name} must be between {} and {}",
                    range.start(),
                    range.end()
                )),
            },
        }
    }

    /// Comma-separated, without empty entries.
    pub(crate) fn list(&self, name: &str) -> Result<Vec<String>, ConfigError> {
        let Some(raw) = self.optional(name)? else {
            return Ok(Vec::new());
        };
        let entries: Vec<String> = raw.split(',').map(|part| part.trim().to_owned()).collect();
        if entries.iter().any(String::is_empty) {
            return err(format!("{name} must not contain empty entries"));
        }
        Ok(entries)
    }
}

pub(crate) fn existing_directory(name: &str, raw: &str) -> Result<PathBuf, ConfigError> {
    let path = Path::new(raw);
    if !path.is_absolute() || path.components().any(|part| part == Component::ParentDir) {
        return err(format!("{name} must be an absolute path without `..`"));
    }
    // The directory itself must not be a symbolic link; its parents may be.
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => Ok(path.to_owned()),
        _ => err(format!("{name} must be an existing directory")),
    }
}

/// HTTPS anywhere, or plain HTTP to a literal loopback address. No credentials,
/// path, query or fragment.
pub(crate) fn validate_origin(name: &str, raw: &str) -> Result<String, ConfigError> {
    let invalid = || {
        ConfigError(format!(
            "{name} must be an https:// origin, or http:// on a loopback address"
        ))
    };
    let url = reqwest::Url::parse(raw).map_err(|_| invalid())?;
    let loopback = match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(_)) => false,
        None => return Err(invalid()),
    };
    if !(url.scheme() == "https" || (url.scheme() == "http" && loopback))
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(invalid());
    }
    Ok(url.origin().ascii_serialization())
}

/// HTTPS anywhere, or plain HTTP to literal loopback (`127.0.0.1` or `[::1]`).
/// May include a path prefix, but no credentials, query or fragment.
pub(crate) fn validate_artifact_base_url(name: &str, raw: &str) -> Result<String, ConfigError> {
    let invalid = || {
        ConfigError(format!(
            "{name} must be an https:// URL, or http:// on 127.0.0.1/[::1], without credentials or query"
        ))
    };
    let url = reqwest::Url::parse(raw).map_err(|_| invalid())?;
    let loopback = match url.host() {
        Some(url::Host::Ipv4(ip)) => ip == Ipv4Addr::LOCALHOST,
        Some(url::Host::Ipv6(ip)) => ip == Ipv6Addr::LOCALHOST,
        Some(url::Host::Domain(_)) => false,
        None => return Err(invalid()),
    };
    if !(url.scheme() == "https" || (url.scheme() == "http" && loopback))
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(invalid());
    }
    let normalized = url.as_str().trim_end_matches('/').to_owned();
    if normalized.len() > 2_000 || !normalized.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(invalid());
    }
    Ok(normalized)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    const SUBMIT: &str = "submit-token-0123456789abcdef-0001";
    const RECEIPT: &str = "receipt-key-0123456789abcdef-00001";
    const AX_SUBMIT: &str = "ax-submit-token-0123456789abcdef-1";
    const AX_RECEIPT: &str = "ax-receipt-key-0123456789abcdef-01";
    const OTHER: &str = "other-secret-0123456789abcdef-0001";

    fn base(dir: &Path) -> BTreeMap<String, String> {
        [
            ("PM_VERIFY_STATE", dir.to_str().unwrap()),
            ("PM_VERIFY_ENVIRONMENT", "env-v1"),
            ("PM_VERIFY_SUBMIT_TOKEN", SUBMIT),
            ("PM_VERIFY_RECEIPT_KEY", RECEIPT),
        ]
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .into()
    }

    fn with_axioms(dir: &Path) -> BTreeMap<String, String> {
        let mut vars = base(dir);
        for (key, value) in [
            ("PM_VERIFY_LANES", "AXIOMS"),
            ("PM_VERIFY_AXIOMS_ENVIRONMENT", "env-ax"),
            ("PM_VERIFY_AXIOMS_BIND", "127.0.0.1:8793"),
            ("PM_VERIFY_AXIOMS_SUBMIT_TOKEN", AX_SUBMIT),
            ("PM_VERIFY_AXIOMS_RECEIPT_KEY", AX_RECEIPT),
            ("PM_VERIFY_AXIOMS_WORKER_ID", "axioms-worker"),
        ] {
            vars.insert(key.into(), value.into());
        }
        vars
    }

    fn load(vars: &BTreeMap<String, String>) -> Result<ServerConfig, ConfigError> {
        ServerConfig::load(&|name| Ok(vars.get(name).cloned()))
    }

    fn rejects(vars: &BTreeMap<String, String>, needle: &str) {
        let error = load(vars).expect_err(needle).to_string();
        assert!(error.contains(needle), "{error}");
        for value in vars.values().filter(|v| v.len() >= 32) {
            assert!(!error.contains(value.as_str()), "error quotes a value");
        }
    }

    #[test]
    fn dag_requires_explicit_enablement_and_isolated_review_configuration() {
        let dir = tempfile::tempdir().unwrap();
        let (mut vars, trust_file) = edge_fixture(&dir);
        for (key, value) in [
            ("PM_VERIFY_DAG_ENVIRONMENT", "env-v1"),
            ("PM_VERIFY_DAG_BIND", "127.0.0.1:8793"),
            ("PM_VERIFY_DAG_SUBMIT_TOKEN", AX_SUBMIT),
            ("PM_VERIFY_DAG_RECEIPT_KEY", AX_RECEIPT),
            ("PM_VERIFY_DAG_WORKER_ID", "dag-center"),
        ] {
            vars.insert(key.into(), value.into());
        }
        assert!(load(&vars).unwrap().dag.is_none());
        vars.insert("PM_VERIFY_DAG_ENABLED".into(), "yes".into());
        rejects(&vars, "0 or 1");
        vars.insert("PM_VERIFY_DAG_ENABLED".into(), "1".into());
        rejects(&vars, "trusted edge environment");
        vars.insert(
            "PM_VERIFY_EDGE_PACK_TRUST_ROOT".into(),
            trust_file.display().to_string(),
        );
        rejects(&vars, "PM_VERIFY_CENTRAL_REVIEW");

        let central = dir.path().join("central.json");
        vars.insert(
            "PM_VERIFY_CENTRAL_REVIEW".into(),
            central.display().to_string(),
        );
        std::fs::write(&central, "{}").unwrap();
        rejects(&vars, "PM_VERIFY_DAG_ENVIRONMENT");
        let program =
            serde_json::json!({"program": dir.path().join("fake"), "sha256": "ab".repeat(32)});
        std::fs::write(
            &central,
            serde_json::json!({"env-v1": {
                "lean": dir.path().join("lean"),
                "native": {"bin/lean": "ab".repeat(32)},
                "exporter": program,
                "replay": program,
                "library": [{"dir":dir.path().join("lib"),"manifests":[]}],
                "preload":["Init"]
            }})
            .to_string(),
        )
        .unwrap();
        let config = load(&vars).unwrap();
        assert_eq!(config.lanes.len(), 1);
        assert_eq!(config.dag.as_ref().unwrap().lane, LeanLane::DagL2);
        for (key, value, reason) in [
            ("PM_VERIFY_CAPABILITY", "lean4:dag-l2", "supported lane"),
            ("PM_VERIFY_CAPABILITY", "lean4:dag-module", "supported lane"),
            ("PM_VERIFY_LANES", "DAG_L2", "unknown lane"),
            ("PM_VERIFY_DAG_BIND", "127.0.0.1:8791", "reuses the address"),
            (
                "PM_VERIFY_DAG_SUBMIT_TOKEN",
                SUBMIT,
                "more than one purpose",
            ),
            (
                "PM_VERIFY_DAG_RECEIPT_KEY",
                RECEIPT,
                "more than one purpose",
            ),
            ("PM_VERIFY_DAG_WORKER_ID", "", "required"),
        ] {
            let mut bad = vars.clone();
            bad.insert(key.into(), value.into());
            rejects(&bad, reason);
        }

        // Well-shaped but non-existent compiler files must fail before the DAG listener starts.
        let (_tx, shutdown) = tokio::sync::watch::channel(false);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        assert!(matches!(
            runtime.block_on(crate::app::start(config, shutdown)),
            Err(crate::app::StartError::Dag(_))
        ));
    }

    #[test]
    fn defaults_to_a_loopback_l1_lane() {
        let dir = tempfile::tempdir().unwrap();
        let config = load(&base(dir.path())).unwrap();
        assert_eq!(config.lanes.len(), 1);
        assert_eq!(config.lanes[0].id, "L1");
        assert_eq!(config.lanes[0].bind, "127.0.0.1:8791".parse().unwrap());
        assert!(config.admin.is_none() && config.callback.is_none());
        assert!(config.retention.is_none(), "verdicts are kept");
        assert!(config.deliver_quarantine);
    }

    #[test]
    fn points_requires_both_settings_and_a_dedicated_secret() {
        let dir = tempfile::tempdir().unwrap();
        let mut vars = base(dir.path());
        assert!(load(&vars).unwrap().points.is_none());
        let url = "PM_VERIFY_POINTS_URL";
        let token = "PM_VERIFY_POINTS_TOKEN";
        vars.insert(token.into(), OTHER.into());
        assert!(load(&vars).unwrap().points.is_none());
        vars.remove(token);
        vars.insert(url.into(), "http://127.0.0.1:8765/".into());
        assert!(load(&vars).unwrap().points.is_none());
        vars.insert(token.into(), OTHER.into());
        let points = load(&vars).unwrap().points.unwrap();
        assert_eq!(points.origin, "http://127.0.0.1:8765");
        assert!(!format!("{points:?}").contains(OTHER));
        vars.insert(token.into(), SUBMIT.into());
        rejects(&vars, "more than one purpose");
        vars.insert(url.into(), "http://remote.example".into());
        rejects(&vars, url);
    }

    #[test]
    fn resource_backoff_is_bounded_and_can_be_bypassed() {
        let dir = tempfile::tempdir().unwrap();
        let mut vars = base(dir.path());
        let key = "PM_VERIFY_RESOURCE_BACKOFF_SECS";
        assert_eq!(load(&vars).unwrap().resource_backoff.as_secs(), 900);
        for seconds in [0, 17, 86_400] {
            vars.insert(key.into(), seconds.to_string());
            assert_eq!(load(&vars).unwrap().resource_backoff.as_secs(), seconds);
        }
        vars.insert(key.into(), "86401".into());
        rejects(&vars, key);
    }

    #[test]
    fn debug_output_hides_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let mut vars = with_axioms(dir.path());
        vars.insert("PM_VERIFY_RECEIPT_FALLBACK_KEYS".into(), OTHER.into());
        let text = format!("{:?}", load(&vars).unwrap());
        for secret in [SUBMIT, RECEIPT, AX_SUBMIT, AX_RECEIPT, OTHER] {
            assert!(!text.contains(secret));
        }
    }

    #[test]
    fn extra_lanes_are_fully_separate() {
        let dir = tempfile::tempdir().unwrap();
        let vars = with_axioms(dir.path());
        let config = load(&vars).unwrap();
        assert_eq!(config.lanes[1].id, "AXIOMS");
        assert_eq!(config.lanes[1].capability, "lean4:axioms");

        for (key, value, needle) in [
            (
                "PM_VERIFY_AXIOMS_SUBMIT_TOKEN",
                SUBMIT,
                "more than one purpose",
            ),
            (
                "PM_VERIFY_AXIOMS_RECEIPT_KEY",
                RECEIPT,
                "more than one purpose",
            ),
            (
                "PM_VERIFY_AXIOMS_BIND",
                "127.0.0.1:8791",
                "reuses the address",
            ),
            ("PM_VERIFY_AXIOMS_BIND", "0.0.0.0:8793", "non-loopback"),
            ("PM_VERIFY_AXIOMS_WORKER_ID", "*", "valid worker id"),
            ("PM_VERIFY_AXIOMS_WORKER_ID", "", "is required"),
            ("PM_VERIFY_LANES", "AXIOMS,AXIOMS", "configured twice"),
            ("PM_VERIFY_LANES", "AXIOMS,", "empty entries"),
            ("PM_VERIFY_LANES", "L1_MATHLIB", "unknown lane"),
        ] {
            let mut bad = vars.clone();
            bad.insert(key.into(), value.into());
            rejects(&bad, needle);
        }
    }

    #[test]
    fn build_lanes_are_told_apart_by_environment() {
        let dir = tempfile::tempdir().unwrap();
        let mut vars = with_axioms(dir.path());
        vars.insert("PM_VERIFY_LANES".into(), "BUILD_L1".into());
        for (suffix, value) in [
            ("ENVIRONMENT", "env:build-l1"),
            ("BIND", "127.0.0.1:8794"),
            ("SUBMIT_TOKEN", AX_SUBMIT),
            ("RECEIPT_KEY", AX_RECEIPT),
            ("WORKER_ID", "build-worker"),
        ] {
            vars.insert(format!("PM_VERIFY_BUILD_L1_{suffix}"), value.into());
        }
        assert_eq!(load(&vars).unwrap().lanes[1].id, "BUILD_L1");
        vars.insert(
            "PM_VERIFY_BUILD_L1_ENVIRONMENT".into(),
            "env:build-l2".into(),
        );
        rejects(&vars, "belongs to lane BUILD_L2");
    }

    #[test]
    fn rejects_unsafe_values() {
        let dir = tempfile::tempdir().unwrap();
        for (key, value, needle) in [
            ("PM_VERIFY_SUBMIT_TOKEN", "short", "PM_VERIFY_SUBMIT_TOKEN"),
            (
                "PM_VERIFY_SUBMIT_TOKEN",
                "pmt_0123456789abcdef0123456789abcdef",
                "PM_VERIFY_SUBMIT_TOKEN",
            ),
            ("PM_VERIFY_RECEIPT_KEY", SUBMIT, "more than one purpose"),
            ("PM_VERIFY_BIND", "0.0.0.0:8791", "non-loopback"),
            ("PM_VERIFY_BIND", "localhost", "PM_VERIFY_BIND"),
            ("PM_VERIFY_STATE", "relative/dir", "absolute path"),
            ("PM_VERIFY_CAPABILITY", "lean4:l1-draft", "supported lane"),
            ("PM_VERIFY_CAPABILITY", "python", "supported lane"),
            ("PM_VERIFY_MAX_CONNECTIONS", "0", "between"),
            ("PM_VERIFY_RETENTION_SECS", "3600", "at least 86400"),
            ("PM_VERIFY_ALLOW_NON_LOOPBACK", "yes", "0 or 1"),
            ("PM_VERIFY_HOST_URL", "https://host.example", "set together"),
            ("PM_VERIFY_ADMIN_BIND", "127.0.0.1:9100", "set together"),
        ] {
            let mut vars = base(dir.path());
            vars.insert(key.into(), value.into());
            rejects(&vars, needle);
        }
    }

    #[test]
    fn admin_listener_is_never_public() {
        let dir = tempfile::tempdir().unwrap();
        let mut vars = base(dir.path());
        vars.insert("PM_VERIFY_ALLOW_NON_LOOPBACK".into(), "1".into());
        vars.insert("PM_VERIFY_ADMIN_TOKEN".into(), OTHER.into());
        vars.insert("PM_VERIFY_ADMIN_BIND".into(), "0.0.0.0:9100".into());
        rejects(&vars, "loopback");
    }

    #[test]
    fn callback_origin_is_https_or_loopback() {
        for good in [
            "https://host.example",
            "https://host.example/",
            "http://127.0.0.1:8080",
            "http://[::1]:8080",
        ] {
            assert!(validate_origin("X", good).is_ok(), "{good}");
        }
        for bad in [
            "http://host.example",
            "http://localhost:8080",
            "http://10.0.0.1",
            "https://user:pw@host.example",
            "https://host.example/path",
            "https://host.example/?q=1",
            "https://host.example/#f",
            "ftp://127.0.0.1",
            "not a url",
        ] {
            assert!(validate_origin("X", bad).is_err(), "{bad}");
        }
    }

    fn edge_fixture(dir: &tempfile::TempDir) -> (BTreeMap<String, String>, std::path::PathBuf) {
        let envs_file = dir.path().join("environments.json");
        let pack = serde_json::json!({
            "pack_id": "base",
            "bao_root": "ab".repeat(32),
            "size": 1024,
            "r2_url": "https://packs.example.org/base.lcas",
            "manifest_url": "https://packs.example.org/base.ltoc",
            "manifest_size": 512,
            "outboard_url": "https://packs.example.org/base.obao",
            "p2p_peers": [],
        });
        std::fs::write(
            &envs_file,
            serde_json::json!({
                "env-v1": { "toolchain": "leanprover/lean4:v4.36.0", "base_packs": [pack] }
            })
            .to_string(),
        )
        .unwrap();
        let trust_file = dir.path().join("trust.json");
        let key_hex = hex::encode(
            ed25519_dalek::SigningKey::from_bytes(&[7; 32])
                .verifying_key()
                .to_bytes(),
        );
        std::fs::write(
            &trust_file,
            serde_json::json!({
                "version": 1,
                "base_keys": [key_hex],
                "base_threshold": 1,
                "extension_threshold": 1,
            })
            .to_string(),
        )
        .unwrap();

        let mut edge_vars = base(dir.path());
        edge_vars.insert("PM_VERIFY_HOST_URL".into(), "http://127.0.0.1:8787".into());
        edge_vars.insert("PM_VERIFY_HOST_CALLBACK_TOKEN".into(), OTHER.into());
        edge_vars.insert("PM_VERIFY_EDGE_BIND".into(), "127.0.0.1:8792".into());
        edge_vars.insert(
            "PM_VERIFY_EDGE_ENVIRONMENTS".into(),
            envs_file.to_str().unwrap().into(),
        );
        (edge_vars, trust_file)
    }

    #[test]
    fn private_storage_requires_an_edge_listener_and_independent_credentials() {
        let dir = tempfile::tempdir().unwrap();
        let mut host_only = base(dir.path());
        host_only.insert("PM_VERIFY_R2_UPLOADS_ENABLED".into(), "1".into());
        rejects(&host_only, "PM_VERIFY_EDGE_BIND");
        let (mut vars, _) = edge_fixture(&dir);
        for (name, value) in [
            ("ENDPOINT", "http://127.0.0.1:9000"),
            ("BUCKET", "pilot"),
            ("UPLOADS_ENABLED", "1"),
            ("ACCESS_KEY_ID", &"a".repeat(32)),
            ("SECRET_ACCESS_KEY", &"b".repeat(64)),
        ] {
            vars.insert(format!("PM_VERIFY_R2_{name}"), value.to_owned());
        }
        assert!(load(&vars).unwrap().edge.unwrap().r2.is_some());
        for name in ["ACCESS_KEY_ID", "SECRET_ACCESS_KEY"] {
            for secret in [SUBMIT, RECEIPT, OTHER] {
                let mut reused = vars.clone();
                reused.insert(format!("PM_VERIFY_R2_{name}"), secret.into());
                rejects(&reused, "more than one purpose");
            }
        }
        let mut public = vars.clone();
        public.insert("PM_VERIFY_ALLOW_NON_LOOPBACK".into(), "1".into());
        public.insert("PM_VERIFY_EDGE_BIND".into(), "0.0.0.0:8792".into());
        rejects(&public, "loopback edge listener");

        // 947-byte prefix, one slash and a 76-byte staging key fit exactly.
        vars.insert("PM_VERIFY_R2_CERT_PREFIX".into(), "z".repeat(947));
        assert!(load(&vars).is_ok());
        vars.insert("PM_VERIFY_R2_CERT_PREFIX".into(), "z".repeat(948));
        rejects(&vars, "PM_VERIFY_R2_CERT_PREFIX");
    }

    #[test]
    fn trust_root_rotation_env_vars_require_pack_trust_and_validate() {
        let dir = tempfile::tempdir().unwrap();
        let (mut edge_vars, trust_file) = edge_fixture(&dir);
        // Without PM_VERIFY_EDGE_PACK_TRUST_ROOT both new vars must be refused.
        let mut missing_root = edge_vars.clone();
        missing_root.insert(
            "PM_VERIFY_EDGE_TRUST_ROOT_BASE_URL".into(),
            "https://packs.example.org/roots".into(),
        );
        rejects(&missing_root, "PM_VERIFY_EDGE_PACK_TRUST_ROOT");

        let mut missing_root_min = edge_vars.clone();
        missing_root_min.insert("PM_VERIFY_EDGE_MIN_TRUST_ROOT_VERSION".into(), "2".into());
        rejects(&missing_root_min, "PM_VERIFY_EDGE_PACK_TRUST_ROOT");

        // With pack trust root configured: valid HTTPS and loopback HTTP succeed.
        edge_vars.insert(
            "PM_VERIFY_EDGE_PACK_TRUST_ROOT".into(),
            trust_file.to_str().unwrap().into(),
        );
        let mut valid = edge_vars.clone();
        valid.insert(
            "PM_VERIFY_EDGE_TRUST_ROOT_BASE_URL".into(),
            "https://packs.example.org/roots/".into(),
        );
        valid.insert("PM_VERIFY_EDGE_MIN_TRUST_ROOT_VERSION".into(), "3".into());
        let loaded = load(&valid).unwrap();
        let edge = loaded.edge.unwrap();
        assert_eq!(
            edge.trust_root_base_url.as_deref(),
            Some("https://packs.example.org/roots")
        );
        assert_eq!(edge.min_trust_root_version, Some(3));

        let mut loopback = edge_vars.clone();
        loopback.insert(
            "PM_VERIFY_EDGE_TRUST_ROOT_BASE_URL".into(),
            "http://127.0.0.1:9000/roots".into(),
        );
        assert_eq!(
            load(&loopback)
                .unwrap()
                .edge
                .unwrap()
                .trust_root_base_url
                .as_deref(),
            Some("http://127.0.0.1:9000/roots")
        );

        // Invalid values are refused.
        for (key, value, needle) in [
            (
                "PM_VERIFY_EDGE_TRUST_ROOT_BASE_URL",
                "http://packs.example.org/roots",
                "PM_VERIFY_EDGE_TRUST_ROOT_BASE_URL",
            ),
            (
                "PM_VERIFY_EDGE_TRUST_ROOT_BASE_URL",
                "https://user:pw@packs.example.org/roots",
                "PM_VERIFY_EDGE_TRUST_ROOT_BASE_URL",
            ),
            (
                "PM_VERIFY_EDGE_TRUST_ROOT_BASE_URL",
                "https://packs.example.org/roots?token=secret",
                "PM_VERIFY_EDGE_TRUST_ROOT_BASE_URL",
            ),
            (
                "PM_VERIFY_EDGE_MIN_TRUST_ROOT_VERSION",
                "0",
                "PM_VERIFY_EDGE_MIN_TRUST_ROOT_VERSION",
            ),
            (
                "PM_VERIFY_EDGE_MIN_TRUST_ROOT_VERSION",
                "abc",
                "PM_VERIFY_EDGE_MIN_TRUST_ROOT_VERSION",
            ),
            (
                "PM_VERIFY_EDGE_MAX_UNSTARTED_SECS",
                "59",
                "PM_VERIFY_EDGE_MAX_UNSTARTED_SECS",
            ),
            (
                "PM_VERIFY_EDGE_MAX_UNSTARTED_SECS",
                "7201",
                "PM_VERIFY_EDGE_MAX_UNSTARTED_SECS",
            ),
        ] {
            let mut bad = edge_vars.clone();
            bad.insert(key.into(), value.into());
            rejects(&bad, needle);
        }

        let default_cfg = load(&edge_vars).unwrap();
        assert_eq!(
            default_cfg.edge.as_ref().unwrap().max_unstarted,
            Duration::from_secs(600)
        );
        let mut extended = edge_vars.clone();
        extended.insert("PM_VERIFY_EDGE_MAX_UNSTARTED_SECS".into(), "1800".into());
        let extended_cfg = load(&extended).unwrap();
        assert_eq!(
            extended_cfg.edge.as_ref().unwrap().max_unstarted,
            Duration::from_secs(1800)
        );
    }

    #[test]
    fn edge_module_indexes_validation_and_loading() {
        let dir = tempfile::tempdir().unwrap();
        let envs_file = dir.path().join("environments.json");
        let base_pack = serde_json::json!({
            "pack_id": "base-0000",
            "bao_root": "a".repeat(64),
            "size": 4096,
            "r2_url": "https://packs.example.org/base-0000.lcas",
            "manifest_url": "https://packs.example.org/base-0000.ltoc",
            "manifest_size": 512,
            "outboard_url": "https://packs.example.org/base-0000.obao",
            "p2p_peers": [],
        });
        let ext_pack = serde_json::json!({
            "pack_id": "ext-bsd-0000",
            "bao_root": "b".repeat(64),
            "size": 8192,
            "r2_url": "https://packs.example.org/ext-bsd-0000.lcas",
            "manifest_url": "https://packs.example.org/ext-bsd-0000.ltoc",
            "manifest_size": 512,
            "outboard_url": "https://packs.example.org/ext-bsd-0000.obao",
            "p2p_peers": [],
        });
        std::fs::write(
            &envs_file,
            serde_json::json!({
                "env-v1": {
                    "toolchain": "leanprover/lean4:v4.36.0",
                    "base_packs": [base_pack],
                    "extension_packs": [ext_pack],
                }
            })
            .to_string(),
        )
        .unwrap();

        let trust_file = dir.path().join("trust.json");
        let key_hex = hex::encode(
            ed25519_dalek::SigningKey::from_bytes(&[9; 32])
                .verifying_key()
                .to_bytes(),
        );
        std::fs::write(
            &trust_file,
            serde_json::json!({
                "version": 1,
                "base_keys": [key_hex],
                "base_threshold": 1,
                "extension_threshold": 1,
            })
            .to_string(),
        )
        .unwrap();

        let idx_dir = dir.path().join("indexes");
        std::fs::create_dir_all(&idx_dir).unwrap();
        let idx_file = idx_dir.join("ext-bsd-0000.index.json");
        let valid_doc = serde_json::json!({
            "schema": "pmev-module-index-v1",
            "environment_id": "env-v1",
            "pack_id": "ext-bsd-0000",
            "toolchain": "leanprover/lean4:v4.36.0",
            "epoch": 2,
            "bao_root_hash": "b".repeat(64),
            "lcas_len": 8192,
            "r2_object_url": "https://packs.example.org/ext-bsd-0000.lcas",
            "modules": [{
                "module_key": "c".repeat(64),
                "module_name": "Conjectures.Bsd.Demo",
                "layout": "plain",
                "packfile_offset": 0,
                "public_olean_bytes": 4096,
                "source_bytes": 42,
                "median_compile_ms": 0,
                "median_peak_rss_mb": 0,
                "expected_file_digests": { ".olean": "d".repeat(64) },
                "depends_on": ["Mathlib"],
            }],
        });
        std::fs::write(&idx_file, valid_doc.to_string()).unwrap();
        // Non-JSON files in directory are ignored.
        std::fs::write(idx_dir.join("README.txt"), "ignored").unwrap();

        let mut edge_vars = base(dir.path());
        edge_vars.insert("PM_VERIFY_HOST_URL".into(), "http://127.0.0.1:8787".into());
        edge_vars.insert("PM_VERIFY_HOST_CALLBACK_TOKEN".into(), OTHER.into());
        edge_vars.insert("PM_VERIFY_EDGE_BIND".into(), "127.0.0.1:8792".into());
        edge_vars.insert(
            "PM_VERIFY_EDGE_ENVIRONMENTS".into(),
            envs_file.to_str().unwrap().into(),
        );

        // Refused without PM_VERIFY_EDGE_PACK_TRUST_ROOT.
        let mut without_trust = edge_vars.clone();
        without_trust.insert(
            "PM_VERIFY_EDGE_MODULE_INDEXES".into(),
            idx_dir.to_str().unwrap().into(),
        );
        rejects(&without_trust, "PM_VERIFY_EDGE_PACK_TRUST_ROOT");

        edge_vars.insert(
            "PM_VERIFY_EDGE_PACK_TRUST_ROOT".into(),
            trust_file.to_str().unwrap().into(),
        );

        // Loads directory cleanly.
        let mut with_dir = edge_vars.clone();
        with_dir.insert(
            "PM_VERIFY_EDGE_MODULE_INDEXES".into(),
            idx_dir.to_str().unwrap().into(),
        );
        let loaded = load(&with_dir).unwrap();
        let edge = loaded.edge.unwrap();
        assert_eq!(edge.module_indexes.len(), 1);
        assert_eq!(edge.module_indexes[0].pack_id, "ext-bsd-0000");
        assert_eq!(
            edge.module_indexes[0].modules[0].depends_on,
            vec!["Mathlib"]
        );

        // Loads explicit file cleanly.
        let mut with_file = edge_vars.clone();
        with_file.insert(
            "PM_VERIFY_EDGE_MODULE_INDEXES".into(),
            idx_file.to_str().unwrap().into(),
        );
        assert_eq!(
            load(&with_file).unwrap().edge.unwrap().module_indexes.len(),
            1
        );

        // Duplicate pack index is refused.
        let mut duplicate = edge_vars.clone();
        duplicate.insert(
            "PM_VERIFY_EDGE_MODULE_INDEXES".into(),
            format!(
                "{},{}",
                idx_file.to_str().unwrap(),
                idx_file.to_str().unwrap()
            ),
        );
        rejects(&duplicate, "duplicate module index");

        // Mismatched bao_root_hash is refused.
        let bad_bao = dir.path().join("bad-bao.index.json");
        let mut tampered = valid_doc.clone();
        tampered["bao_root_hash"] = serde_json::json!("e".repeat(64));
        std::fs::write(&bad_bao, tampered.to_string()).unwrap();
        let mut with_bad = edge_vars.clone();
        with_bad.insert(
            "PM_VERIFY_EDGE_MODULE_INDEXES".into(),
            bad_bao.to_str().unwrap().into(),
        );
        rejects(&with_bad, "metadata does not match");

        // Unknown pack_id is refused.
        let unknown_pack = dir.path().join("unknown-pack.index.json");
        let mut unknown = valid_doc;
        unknown["pack_id"] = serde_json::json!("ext-missing-0000");
        std::fs::write(&unknown_pack, unknown.to_string()).unwrap();
        let mut with_unknown = edge_vars;
        with_unknown.insert(
            "PM_VERIFY_EDGE_MODULE_INDEXES".into(),
            unknown_pack.to_str().unwrap().into(),
        );
        rejects(&with_unknown, "not configured in environment");
    }

    #[cfg(windows)]
    #[test]
    fn plans_are_refused_on_windows() {
        let dir = tempfile::tempdir().unwrap();
        let mut vars = base(dir.path());
        vars.insert(
            "PM_VERIFY_PLANS".into(),
            dir.path().to_str().unwrap().into(),
        );
        rejects(&vars, "only supported on Unix");
    }
}
