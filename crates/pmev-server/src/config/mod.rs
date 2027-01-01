//! Server configuration from environment variables. Names follow the previous
//! verifier, so an existing deployment keeps its `PM_VERIFY_*` file.
//!
//! Errors name the variable and never quote its value.

mod env;
mod lanes;

pub(crate) use env::{existing_directory, validate_artifact_base_url, validate_origin, Env};
use lanes::{extra_lane, lane_from, primary_lane};

use crate::central_setup::{self, CentralConfig};
use crate::edge_api::EdgeConfig;
use pmev_contract::lane::LeanLane;
use pmev_contract::pm_v1::is_valid_secret;
use std::collections::BTreeSet;
use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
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
    /// Absent by default. All lanes of a store must use the same stable ID.
    pub admit_pool_id: Option<String>,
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

        let mut edge = EdgeConfig::load(&env)?;
        if let Some(listener) = &mut edge {
            listener.formal_callback = callback.clone();
            if listener.formal_compute && !listener.draft_probation {
                return err(
                    "PM_VERIFY_EDGE_FORMAL_COMPUTE requires PM_VERIFY_EDGE_DRAFT_PROBATION",
                );
            }
        }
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
        let admit_pool_id = env.optional("PMEV_ADMIT_POOL_ID")?;
        if admit_pool_id
            .as_deref()
            .is_some_and(|id| !pmev_contract::pm_v1::is_valid_identifier(id))
        {
            return err("PMEV_ADMIT_POOL_ID must be a valid identifier");
        }
        let config = Self {
            state_dir,
            admit_pool_id,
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

#[cfg(test)]
mod tests;
