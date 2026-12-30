use crate::config::{
    err, existing_directory, validate_origin, ConfigError, ConnectionLimits, Env, Secret,
};
use pmev_contract::pm_v1::is_valid_worker_id;
use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct ShadowConfig {
    pub state_dir: PathBuf,
    pub lanes: Vec<ShadowLane>,
    pub limits: ConnectionLimits,
    /// How long to wait for both verdicts of a job.
    pub follow: Duration,
    /// Delay before the first look at a mirrored job. It doubles up to a minute.
    pub first_poll: Duration,
    /// Submissions waiting for the new verifier, per lane.
    pub queue_len: usize,
    pub queue_bytes: usize,
}

/// One Host-facing port. The Host uses a separate URL per lane.
#[derive(Debug, Clone)]
pub struct ShadowLane {
    pub name: String,
    pub bind: SocketAddr,
    /// Origin of the previous verifier.
    pub primary: String,
    /// Origin of the same lane in the new verifier.
    pub candidate: String,
    /// What the Host sends, and what the previous verifier expects.
    pub submit_token: Secret,
    pub candidate_token: Secret,
    pub primary_keys: Vec<Secret>,
    pub candidate_keys: Vec<Secret>,
    /// Worker the Host will require in receipts of the new verifier, if it is fixed.
    pub worker_id: Option<String>,
}

impl ShadowConfig {
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::load(&|name| match std::env::var(name) {
            Ok(value) => Ok(Some(value)),
            Err(std::env::VarError::NotPresent) => Ok(None),
            Err(std::env::VarError::NotUnicode(_)) => err(format!("{name} is not valid UTF-8")),
        })
    }

    pub fn load(
        lookup: &dyn Fn(&str) -> Result<Option<String>, ConfigError>,
    ) -> Result<Self, ConfigError> {
        let env = Env { lookup };
        let allow_non_loopback = env.flag("PM_SHADOW_ALLOW_NON_LOOPBACK")?;
        let state_dir = existing_directory("PM_SHADOW_STATE", &env.required("PM_SHADOW_STATE")?)?;
        let follow = env.number("PM_SHADOW_FOLLOW_SECS", 60..=2_592_000, 86_400)?;
        let mut lanes = Vec::new();
        let (mut names, mut addresses) = (BTreeSet::new(), BTreeSet::new());
        for name in env.list("PM_SHADOW_LANES")? {
            let plain = |c: char| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_';
            if name.len() > 32 || !name.chars().all(plain) || !names.insert(name.clone()) {
                return err("PM_SHADOW_LANES must be distinct names of A-Z, 0-9 and _");
            }
            let lane = shadow_lane(&env, name)?;
            if !allow_non_loopback && !lane.bind.ip().is_loopback() {
                return err(format!(
                    "PM_SHADOW_{}_BIND is not a loopback address; set PM_SHADOW_ALLOW_NON_LOOPBACK=1 to allow it",
                    lane.name
                ));
            }
            if lane.bind.port() != 0 && !addresses.insert(lane.bind) {
                return err(format!("PM_SHADOW_{}_BIND is used twice", lane.name));
            }
            lanes.push(lane);
        }
        if lanes.is_empty() {
            return err("PM_SHADOW_LANES is required");
        }
        Ok(Self {
            state_dir,
            lanes,
            limits: ConnectionLimits::default(),
            follow: Duration::from_secs(follow),
            first_poll: Duration::from_secs(2),
            queue_len: 1024,
            queue_bytes: 64 * 1024 * 1024,
        })
    }
}

fn shadow_lane(env: &Env<'_>, name: String) -> Result<ShadowLane, ConfigError> {
    let var = |suffix: &str| format!("PM_SHADOW_{name}_{suffix}");
    let origin = |suffix: &str| {
        let var = var(suffix);
        validate_origin(&var, &env.required(&var)?)
    };
    let keys = |suffix: &str| {
        let var = var(suffix);
        let keys: Option<Vec<Secret>> = env.list(&var)?.into_iter().map(Secret::new).collect();
        match keys {
            Some(keys) if !keys.is_empty() => Ok(keys),
            _ => err(format!("{var} must list at least one valid key")),
        }
    };
    let (primary, candidate) = (origin("PRIMARY_URL")?, origin("CANDIDATE_URL")?);
    if primary == candidate {
        return err(format!("lane {name} compares a verifier with itself"));
    }
    let worker_id = env.optional(&var("WORKER_ID"))?;
    if !worker_id.as_deref().is_none_or(is_valid_worker_id) {
        return err(format!("{} is not a valid worker id", var("WORKER_ID")));
    }
    Ok(ShadowLane {
        bind: match env.address(&var("BIND"))? {
            Some(bind) => bind,
            None => return err(format!("{} is required", var("BIND"))),
        },
        primary,
        candidate,
        submit_token: env.secret(&var("SUBMIT_TOKEN"))?,
        candidate_token: env.secret(&var("CANDIDATE_TOKEN"))?,
        primary_keys: keys("PRIMARY_RECEIPT_KEYS")?,
        candidate_keys: keys("CANDIDATE_RECEIPT_KEYS")?,
        worker_id,
        name,
    })
}
