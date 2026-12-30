use super::{
    err, existing_directory, ConfigError, Env, LaneConfig, PlansConfig, ReceiptKeys, Secret,
};
use pmev_contract::lane::LeanLane;
use pmev_contract::pm_v1::{is_valid_identifier, is_valid_worker_id};
use std::net::{Ipv4Addr, SocketAddr};

const DEFAULT_BIND: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), 8791);

pub(super) fn primary_lane(env: &Env<'_>) -> Result<LaneConfig, ConfigError> {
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

pub(super) fn extra_lane(env: &Env<'_>, name: &str) -> Result<LaneConfig, ConfigError> {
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

pub(super) fn lane_from(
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
