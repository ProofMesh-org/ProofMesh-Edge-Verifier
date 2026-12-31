//! Edge listener settings, environments and offline module index configuration.

use super::{
    heartbeat_answer, packs, EdgeEnvironment, ModuleIndexCatalog, PrivateR2, StrategyBIndexDoc,
    UploadTimeouts, BODY_WAIT,
};
use crate::config::{validate_artifact_base_url, ConfigError, ConnectionLimits, Env};
use crate::scheduling::Advice;
use pmev_cas::packfile::TrustStore;
use pmev_contract::edge_v2::{EdgeMessage, PackRef, MAX_PREWARM_PACKS};
use pmev_contract::kproof_meta::MAX_KPROOF_BYTES;
use pmev_contract::pm_v1::is_valid_lean_toolchain;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

const MAX_ENVIRONMENT_FILE_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct EdgeConfig {
    pub bind: SocketAddr,
    /// Candidate computation only. Never upgrades a member to trusted verifier.
    pub formal_compute: bool,
    /// Opt-in because an otherwise empty pool can reveal an exam by timing.
    pub idle_formal_probation: bool,
    /// Exact Host-configured device for independent pilot reruns.
    pub formal_reviewer_worker: Option<String>,
    /// Keep the original callback available to recover already frozen decisions.
    pub formal_callback: Option<crate::config::CallbackConfig>,
    /// Independent, centrally checked L1 draft admission. Never grants a Host role.
    pub draft_probation: bool,
    /// Stable account cohorts. Only used while draft probation is enabled.
    pub draft_probation_percent: u8,
    /// Absent by default. Does not alter the Host submission contract.
    pub r2: Option<PrivateR2>,
    /// By environment id of the Host. Lanes of other environments are not served.
    pub environments: BTreeMap<String, EdgeEnvironment>,
    /// Reverse proxies whose `X-Forwarded-For` is believed.
    pub trusted_proxies: Vec<IpAddr>,
    /// Lower case ids of the members that run machines of the center itself. Their
    /// reports count without a second member. The role at the Host never says this.
    pub central_members: BTreeSet<String>,
    /// How long a confirmed identity may be reused where freshness is not critical.
    pub auth_ttl: Duration,
    pub source_per_minute: u32,
    pub worker_per_minute: u32,
    pub max_connections: usize,
    pub upload_timeouts: UploadTimeouts,
    /// A lease whose upload in chunks gets no new chunk for this long is lost.
    pub upload_stall: Duration,
    /// Longest time an unstarted lease may be renewed while fetching dependencies.
    pub max_unstarted: Duration,
    /// Largest certificate taken, unpacked. The final review needs about 1 GB of memory
    /// for one of 58 MB, see decision D42.
    pub max_kproof_bytes: u64,
    /// Keys that sign pack manifests. Without them the sizes in packs are unknown.
    pub pack_trust: Option<TrustStore>,
    /// Base URL where signed `v<N>.pmroot` rotation documents are published (O1 / D42).
    pub trust_root_base_url: Option<String>,
    /// Minimum pack trust root version announced to nodes (O1 / D42).
    pub min_trust_root_version: Option<u64>,
    /// Pre-validated offline `pmev-module-index-v1` documents to load into the
    /// Strategy-B catalog and import into the store once their `.ltoc` manifests
    /// are signature-verified by [`PackIndex`](super::PackIndex) (D38).
    pub module_indexes: Arc<Vec<StrategyBIndexDoc>>,
}

impl EdgeConfig {
    /// Use the authenticated account, not a replaceable machine id. Increasing
    /// the percentage keeps every earlier cohort enrolled on every replica.
    pub(crate) fn draft_probation_for(&self, member_id: &str) -> bool {
        if !self.draft_probation || self.draft_probation_percent == 0 {
            return false;
        }
        if self.draft_probation_percent == 100 {
            return true;
        }
        let digest = Sha256::new()
            .chain_update(b"pmev-draft-cohort-v1\n")
            .chain_update(member_id.to_ascii_lowercase())
            .finalize();
        let bucket = u16::from_be_bytes([digest[0], digest[1]]) % 100;
        bucket < u16::from(self.draft_probation_percent)
    }

    /// `None` when `PM_VERIFY_EDGE_BIND` is unset: there is no edge listener then.
    pub(crate) fn load(env: &Env<'_>) -> Result<Option<Self>, ConfigError> {
        let Some(bind) = env.address("PM_VERIFY_EDGE_BIND")? else {
            if env.flag("PM_VERIFY_R2_UPLOADS_ENABLED")?
                || !env.list("PM_VERIFY_R2_PACK_IDS")?.is_empty()
            {
                return Err(ConfigError::new(
                    "private R2 delivery requires PM_VERIFY_EDGE_BIND",
                ));
            }
            return Ok(None);
        };
        let file = env.required("PM_VERIFY_EDGE_ENVIRONMENTS")?;
        let formal_reviewer_worker = env.optional("PM_VERIFY_FORMAL_REVIEWER_WORKER")?;
        if formal_reviewer_worker
            .as_deref()
            .is_some_and(|worker| !pmev_contract::edge_v2::is_valid_edge_worker_id(worker))
        {
            return Err(ConfigError::new(
                "PM_VERIFY_FORMAL_REVIEWER_WORKER must be a PMEV device id",
            ));
        }
        let trusted_proxies = env
            .list("PM_VERIFY_EDGE_TRUSTED_PROXIES")?
            .iter()
            .map(|entry| entry.parse().map(|ip: IpAddr| ip.to_canonical()))
            .collect::<Result<_, _>>()
            .map_err(|_| {
                ConfigError::new("PM_VERIFY_EDGE_TRUSTED_PROXIES must list IP addresses")
            })?;
        let central_members = env
            .list("PM_VERIFY_EDGE_CENTRAL_MEMBERS")?
            .iter()
            .map(|member| member.to_ascii_lowercase())
            .collect();
        let pack_trust = env
            .optional("PM_VERIFY_EDGE_PACK_TRUST_ROOT")?
            .map(|file| packs::read_trust_root(Path::new(&file)))
            .transpose()
            .map_err(|reason| {
                ConfigError::new(format!("PM_VERIFY_EDGE_PACK_TRUST_ROOT {reason}"))
            })?;
        let trust_root_base_url = env
            .optional("PM_VERIFY_EDGE_TRUST_ROOT_BASE_URL")?
            .map(|raw| {
                if pack_trust.is_none() {
                    return Err(ConfigError::new(
                        "PM_VERIFY_EDGE_TRUST_ROOT_BASE_URL requires PM_VERIFY_EDGE_PACK_TRUST_ROOT",
                    ));
                }
                validate_artifact_base_url("PM_VERIFY_EDGE_TRUST_ROOT_BASE_URL", &raw)
            })
            .transpose()?;
        let min_trust_root_version = match env.optional("PM_VERIFY_EDGE_MIN_TRUST_ROOT_VERSION")? {
            None => None,
            Some(raw) => {
                if pack_trust.is_none() {
                    return Err(ConfigError::new(
                        "PM_VERIFY_EDGE_MIN_TRUST_ROOT_VERSION requires PM_VERIFY_EDGE_PACK_TRUST_ROOT",
                    ));
                }
                match raw.parse::<u64>() {
                    Ok(version) if version >= 1 => Some(version),
                    _ => {
                        return Err(ConfigError::new(
                            "PM_VERIFY_EDGE_MIN_TRUST_ROOT_VERSION must be an integer >= 1",
                        ))
                    }
                }
            }
        };
        let environments = read_environments(Path::new(&file))
            .map_err(|reason| ConfigError::new(format!("PM_VERIFY_EDGE_ENVIRONMENTS {reason}")))?;
        let module_index_paths = env.list("PM_VERIFY_EDGE_MODULE_INDEXES")?;
        let module_indexes = if module_index_paths.is_empty() {
            Arc::new(Vec::new())
        } else {
            if pack_trust.is_none() {
                return Err(ConfigError::new(
                    "PM_VERIFY_EDGE_MODULE_INDEXES requires PM_VERIFY_EDGE_PACK_TRUST_ROOT",
                ));
            }
            Arc::new(
                read_module_indexes(&module_index_paths, &environments).map_err(|reason| {
                    ConfigError::new(format!("PM_VERIFY_EDGE_MODULE_INDEXES {reason}"))
                })?,
            )
        };
        let number = |name, range, default| env.number(name, range, default);
        let max_unstarted = Duration::from_secs(number(
            "PM_VERIFY_EDGE_MAX_UNSTARTED_SECS",
            60..=7_200,
            600,
        )?);
        let r2 = PrivateR2::load(env, &environments, pack_trust.is_some(), max_unstarted)?;
        if r2
            .as_ref()
            .is_some_and(|storage| storage.signer.is_loopback())
            && !bind.ip().is_loopback()
        {
            return Err(ConfigError::new(
                "a local R2 test endpoint requires a loopback edge listener",
            ));
        }
        Ok(Some(Self {
            bind,
            formal_compute: env.flag("PM_VERIFY_EDGE_FORMAL_COMPUTE")?,
            idle_formal_probation: env.flag("PM_VERIFY_EDGE_IDLE_FORMAL_PROBATION")?,
            formal_reviewer_worker,
            formal_callback: None,
            draft_probation: env.flag("PM_VERIFY_EDGE_DRAFT_PROBATION")?,
            draft_probation_percent: number("PM_VERIFY_EDGE_DRAFT_PROBATION_PERCENT", 0..=100, 100)?
                as u8,
            r2,
            environments,
            trusted_proxies,
            central_members,
            auth_ttl: Duration::from_secs(number("PM_VERIFY_EDGE_AUTH_TTL_SECS", 0..=300, 60)?),
            source_per_minute: number("PM_VERIFY_EDGE_SOURCE_PER_MINUTE", 1..=1_000_000, 600)?
                as u32,
            worker_per_minute: number("PM_VERIFY_EDGE_WORKER_PER_MINUTE", 1..=100_000, 120)? as u32,
            max_connections: number("PM_VERIFY_EDGE_MAX_CONNECTIONS", 1..=65_536, 16_384)? as usize,
            upload_timeouts: UploadTimeouts {
                idle: Duration::from_secs(20),
                total: Duration::from_secs(300),
            },
            upload_stall: Duration::from_secs(number(
                "PM_VERIFY_EDGE_UPLOAD_STALL_SECS",
                10..=3_600,
                300,
            )?),
            max_unstarted,
            max_kproof_bytes: number(
                "PM_VERIFY_EDGE_MAX_KPROOF_MIB",
                1..=MAX_KPROOF_BYTES >> 20,
                64,
            )? << 20,
            pack_trust,
            trust_root_base_url,
            min_trust_root_version,
            module_indexes,
        }))
    }

    /// The connection must outlive long polls and uploads; nodes keep it open.
    pub fn connection_limits(&self) -> ConnectionLimits {
        ConnectionLimits {
            max_connections: self.max_connections,
            header_timeout: Duration::from_secs(30),
            body_timeout: BODY_WAIT,
            connection_timeout: Duration::from_secs(60 * 60),
            drain_timeout: Duration::from_secs(20),
            keep_alive: true,
        }
    }
}

fn read_environments(path: &Path) -> Result<BTreeMap<String, EdgeEnvironment>, &'static str> {
    let size = std::fs::metadata(path).map_err(|_| "cannot be read")?.len();
    if size > MAX_ENVIRONMENT_FILE_BYTES {
        return Err("is too large");
    }
    let text = std::fs::read(path).map_err(|_| "cannot be read")?;
    let environments: BTreeMap<String, EdgeEnvironment> =
        serde_json::from_slice(&text).map_err(|_| "is not valid JSON of the expected shape")?;
    for (id, environment) in &environments {
        let base = &environment.base_packs;
        let all_packs: Vec<PackRef> = base
            .iter()
            .chain(&environment.extension_packs)
            .cloned()
            .collect();
        let ids: HashSet<&str> = all_packs.iter().map(|pack| pack.pack_id.as_str()).collect();
        if !pmev_contract::pm_v1::is_valid_identifier(id)
            || !is_valid_lean_toolchain(&environment.toolchain)
            || base.is_empty()
            || all_packs.len() > pmev_contract::edge_v2::MAX_PACKS
            || ids.len() != all_packs.len()
            || all_packs.chunks(MAX_PREWARM_PACKS).any(|packs| {
                heartbeat_answer(false, false, Advice::default(), packs, None, None)
                    .encode()
                    .is_err()
            })
        {
            return Err("contains an invalid environment");
        }
    }
    Ok(environments)
}

fn read_module_indexes(
    entries: &[String],
    environments: &BTreeMap<String, EdgeEnvironment>,
) -> Result<Vec<StrategyBIndexDoc>, String> {
    let mut files: Vec<PathBuf> = Vec::new();
    for raw in entries {
        let path = Path::new(raw);
        let meta = std::fs::symlink_metadata(path)
            .map_err(|_| "contains a path that cannot be read".to_owned())?;
        if meta.file_type().is_symlink() {
            return Err("refuses symlink paths".to_owned());
        }
        if meta.is_dir() {
            let mut dir_files: Vec<PathBuf> = Vec::new();
            let read_dir = std::fs::read_dir(path)
                .map_err(|_| "contains a directory that cannot be read".to_owned())?;
            for entry in read_dir {
                let entry = entry
                    .map_err(|_| "contains a directory entry that cannot be read".to_owned())?;
                let child = entry.path();
                if child.extension().and_then(|ext| ext.to_str()) != Some("json") {
                    continue;
                }
                let child_meta = std::fs::symlink_metadata(&child)
                    .map_err(|_| "contains an unreadable index file".to_owned())?;
                if child_meta.file_type().is_symlink() || !child_meta.is_file() {
                    return Err("refuses non-regular or symlink index files".to_owned());
                }
                dir_files.push(child);
            }
            dir_files.sort();
            files.extend(dir_files);
        } else if meta.is_file() {
            files.push(path.to_path_buf());
        } else {
            return Err("contains a non-regular file".to_owned());
        }
        if files.len() > pmev_contract::edge_v2::MAX_PACKS {
            return Err("lists more module index files than allowed".to_owned());
        }
    }

    let mut docs = Vec::with_capacity(files.len());
    let mut seen_packs: BTreeSet<(String, String)> = BTreeSet::new();
    let mut catalog = ModuleIndexCatalog::new();
    for file in files {
        let doc = ModuleIndexCatalog::load_index_file(&file)
            .map_err(|err| format!("contains an invalid module index ({err})"))?;
        let Some(env) = environments.get(&doc.environment_id) else {
            return Err(format!(
                "references unknown environment `{}`",
                doc.environment_id
            ));
        };
        if doc.toolchain != env.toolchain {
            return Err(format!(
                "toolchain mismatch for pack `{}` in environment `{}`",
                doc.pack_id, doc.environment_id
            ));
        }
        let Some(pack) = env
            .base_packs
            .iter()
            .chain(&env.extension_packs)
            .find(|p| p.pack_id == doc.pack_id)
        else {
            return Err(format!(
                "pack `{}` is not configured in environment `{}`",
                doc.pack_id, doc.environment_id
            ));
        };
        if doc.bao_root_hash != pack.bao_root || doc.lcas_len != pack.size {
            return Err(format!(
                "pack `{}` metadata does not match environment `{}`",
                doc.pack_id, doc.environment_id
            ));
        }
        if !seen_packs.insert((doc.environment_id.clone(), doc.pack_id.clone())) {
            return Err(format!(
                "duplicate module index for pack `{}` in environment `{}`",
                doc.pack_id, doc.environment_id
            ));
        }
        catalog
            .register_doc(&doc)
            .map_err(|err| format!("has conflicting module entries ({err})"))?;
        docs.push(doc);
    }
    Ok(docs)
}
