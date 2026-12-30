//! Edge listener: the server side of `pmev-edge-v2`.
//!
//! Everything a node reports is a claim. A pass of a formal job waits in
//! `verifying_central` for the central review, and a failure needs a second member.
//! This module never signs a pass.
//!
//! Canary jobs take the same path as real ones: same handlers, same store calls, same
//! answers. Known differences are listed at [`EdgeHooks::checkers`].

mod assign;
mod auth;
pub(crate) mod canary;
mod chunks;
pub(crate) mod dispatch;
mod extensions;
mod handle;
mod limits;
pub mod p2p_directory;
mod packs;
mod private_r2;
mod r2_upload;
pub(crate) mod settle;
pub mod strategy_b;
mod upload;
mod vault;

pub use assign::EdgeEnvironment;
pub use canary::{CanaryDesk, Checkers};
pub use p2p_directory::P2pDirectory;
pub use packs::PackIndex;
pub use private_r2::PrivateR2;
pub use strategy_b::{ModuleIndexCatalog, StrategyBIndexDoc};
pub use upload::UploadTimeouts;
pub use vault::Vault;

use crate::config::{validate_artifact_base_url, ConfigError, ConnectionLimits, Env, LaneConfig};
use crate::http_util::{read_body, stopped, ApiError, BlockingGate};
use crate::internal_api::StatusWaiters;
use crate::metrics::{FormalLimit, Metrics};
use crate::now_ms;
use crate::scheduling::{
    fault_rate_exceeded, Advice, ResourceReportEffect, Scheduler, FAULT_WINDOW_MS,
};
use assign::{build_assignment_with_dependencies, memory_cap_mb, Refusal, MIN_MEMORY_CAP_MB};
use auth::{AccessToken, AuthError, HostAuth, Identity};
use axum::body::Body;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{from_fn_with_state, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;
use chunks::{Chunks, Sender};
use dispatch::{Demand, Dispatcher, Offer};
use handle::Handles;
use hyper::body::Body as _;
use limits::{client_address, p2p_source_ip, source_key, RateLimiter};
use pmev_arbiter::guard_v2::{guard, GuardInput};
use pmev_arbiter::receipt_signer::SignerError;
use pmev_cas::fetch_policy::ArtifactFetchPolicy;
use pmev_cas::packfile::{TrustRootLedgerError, TrustStore};
use pmev_cas::r2_fetcher::{FetchConfig, HttpFetcher};
use pmev_contract::edge_v2::{
    CapacityReport, ClaimRequest, DeclineReason, DeclineRequest, EdgeCodecError, EdgeErrorBody,
    EdgeErrorCode, EdgeMessage, EdgeResult, HeartbeatRequest, HeartbeatResponse,
    KproofChunkRequest, KproofChunkResponse, LeaseRef, MemoryClass, OomReport, PackRef,
    RenewRequest, RenewResponse, StartRequest, StartResponse, SubmitResultRequest,
    SubmitResultResponse, TrustState, ACCEPT_CAPACITY_REPORT_VALUE, ACCEPT_KPROOF_ENCODINGS_VALUE,
    EDGE_PROTOCOL_VERSION, HEADER_ACCEPT_CAPACITY_REPORT, HEADER_ACCEPT_KPROOF_ENCODING,
    HEADER_CAPACITY_REPORT, HEADER_KPROOF_UPLOAD, HEADER_MEMORY_CLASS, HEADER_PRIVATE_PACKS,
    HEARTBEAT_INTERVAL_SECS, KPROOF_UPLOAD_R2_PUT_V1, LEGACY_MAX_PREWARM_PACKS,
    MAX_CAPACITY_REPORT_BYTES, MAX_PREWARM_PACKS, PATH_CLAIM, PATH_DECLINE, PATH_HEARTBEAT,
    PATH_KPROOF_CHUNK, PATH_KPROOF_UPLOAD_COMPLETE, PATH_KPROOF_UPLOAD_TICKET, PATH_RENEW,
    PATH_START, PATH_SUBMIT_RESULT, PRIVATE_PACKS_R2_GET_V1, RENEW_INTERVAL_SECS,
};
use pmev_contract::kproof_meta::{inspect_kproof_header, KPROOF_HEADER_BYTES, MAX_KPROOF_BYTES};
use pmev_contract::lane::LeanLane;
use pmev_contract::pm_v1::{
    is_valid_lean_toolchain, sanitize_detail, FailureClass, LeanPayload, DRAFT_CAPABILITY,
};
use pmev_contract::tier::MemoryTier;
use pmev_store::{
    ClaimFilter, LeaseLookup, LeaseState, ResourceDecision, Store, StoreError, Submission,
    SubmitOutcome, SubmitReply, WorkerProfile, WorkerReport,
};
use settle::Settler;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};
use tokio::sync::{watch, Notify, Semaphore};
use tokio::time::{timeout, Instant};
use upload::{PartSpec, StoredPart, Upload, UploadError};
use vault::VaultHold;

/// Time from a claim to `start` or the first renewal.
const CLAIM_TTL_MS: u64 = 120_000;
const RUN_TTL_MS: u64 = 120_000;
/// A formal failure counts when this many members report it.
const FAILURE_CONFIRMATIONS: u32 = 2;
/// Nodes see this epoch and attempt for every lease. The real numbers would show that a
/// job was given out before, which canaries never were.
const EDGE_EPOCH: u64 = 1;
const EDGE_ATTEMPT: u32 = 1;
/// A member with this many invalid certificates within the window gets no formal jobs
/// until the oldest one is over.
const MAX_INVALID_CERTIFICATES: u32 = 3;
const INVALID_CERTIFICATE_WINDOW_MS: u64 = 60 * 60 * 1000;
/// Anti-forged-certificate-flood cap: baseline limit of unverified `.kproof` certificates
/// simultaneously awaiting central review per untrusted member. Trusted central machines
/// are never capped.
const BASE_MAX_PENDING_CERTS: u32 = 4;
/// Adaptive ceiling for proven clean multi-slot donor members (e.g., 32–44 core community
/// servers). Prevents Little's Law (`L = lambda * W`) throttling while keeping brand-new,
/// small, suspect, or cooldown members pinned at `BASE_MAX_PENDING_CERTS`.
const ADAPTIVE_MAX_PENDING_CERTS: u32 = 16;
/// 24-hour cleanliness and verified-work window for adaptive donor cap expansion.
const ADAPTIVE_DONOR_WINDOW_MS: u64 = 24 * 60 * 60 * 1000;
/// Minimum centrally-verified accepted formal certificates in the last 24h required
/// before an untrusted member may expand past `BASE_MAX_PENDING_CERTS` (blocks Sybils).
const ADAPTIVE_MIN_VERIFIED_ACCEPTED: u32 = 10;
/// Minimum reported worker concurrency slots before adaptive expansion engages.
const ADAPTIVE_MIN_SLOTS: u32 = 4;

/// Dynamic in-flight unverified certificate cap for an untrusted member.
///
/// Defaults to [`BASE_MAX_PENDING_CERTS`] (4) for all members. Expands up to
/// `(slots * 2).clamp(4, 16)` ONLY when ALL four anti-Sybil conditions hold:
///   1. Zero rejected certificates in the last 24h (`invalid_24h == 0`, instant
///      first-offense circuit-breaker drops back to 4 on the very first forged cert);
///   2. At least 10 centrally-verified accepted formal certificates in the last 24h
///      (`has_min_verified_24h == true`, blocks brand-new Sybil accounts);
///   3. Member is NOT in slow-lane or cooldown (`!in_slow_or_cooldown`);
///   4. Reported concurrency slots >= 4 (`slots >= 4`).
fn pending_certificates_cap(
    slots: u32,
    invalid_24h: u32,
    has_min_verified_24h: bool,
    in_slow_or_cooldown: bool,
) -> u32 {
    if invalid_24h == 0
        && has_min_verified_24h
        && !in_slow_or_cooldown
        && slots >= ADAPTIVE_MIN_SLOTS
    {
        slots
            .saturating_mul(2)
            .clamp(BASE_MAX_PENDING_CERTS, ADAPTIVE_MAX_PENDING_CERTS)
    } else {
        BASE_MAX_PENDING_CERTS
    }
}
/// R1 Byzantine pending-timeout blackhole cap: an untrusted member with this many
/// wall-clock-elapsed formal `timeout` reports still awaiting trusted center adjudication
/// pauses formal claims until the center confirms or disproves at least one.
const MAX_UNCONFIRMED_TIMEOUTS: u32 = 3;
/// Leases one node may hold at once.
const MAX_ACTIVE_LEASES: u16 = 16;
/// A role checked this recently is good enough to hand out a job.
const DISPATCH_IDENTITY_AGE: Duration = Duration::from_secs(2);
const BODY_WAIT: Duration = Duration::from_secs(15);
/// Buffered JSON bodies together, in KiB.
const BODY_BUDGET_KIB: usize = 64 * 1024;
const SLOT_WAIT: Duration = Duration::from_secs(2);
const MAX_UPLOADS: usize = 16;
/// A member with many nodes must not take all of them.
const MAX_MEMBER_UPLOADS: usize = 4;
/// Announced sizes of all unfinished uploads in chunks together.
/// Bounded to 1.5 GiB (6 concurrent max-size 256 MiB formal proofs or 400+ typical proofs)
/// so chunked uploads cannot over-subscribe a shared 6 GiB center tmpfs alongside
/// Vault (512 MiB), Custody (1 GiB), header snapshots, and SQLite/payloads.
const CHUNKED_UPLOAD_BYTES: u64 = 1_536 * 1024 * 1024;
/// Slowest uplink that is given the time for a certificate, see decision D36.
const UPLOAD_BYTES_PER_SEC: u64 = 128 * 1024;
/// Before a job is offered again after the store failed on it.
const TROUBLE_PAUSE_MS: u64 = 5_000;
/// Vault & dead-chunk sweep interval. Running every 5 minutes (down from 60 minutes)
/// closes the 59-minute unbounded Vault burst overshoot window so `MAX_VAULT_BYTES`
/// (512 MiB) actively protects a shared 6 GiB tmpfs during submission spikes.
const SWEEP_INTERVAL: Duration = Duration::from_secs(5 * 60);
/// Frequent eviction of stale in-memory P2P peer IPs (Audit MEDIUM #7).
const P2P_EVICT_INTERVAL: Duration = Duration::from_secs(60);
const PACK_RETRY: Duration = Duration::from_secs(300);
const MAX_ENVIRONMENT_FILE_BYTES: u64 = 8 * 1024 * 1024;
const TRACKED_KEYS: usize = 65_536;

// ------------------------------------------------------------ configuration

#[derive(Debug, Clone)]
pub struct EdgeConfig {
    pub bind: SocketAddr,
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
    /// are signature-verified by [`PackIndex`] (D38).
    pub module_indexes: Arc<Vec<StrategyBIndexDoc>>,
}

impl EdgeConfig {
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

// ------------------------------------------------------------------- hooks

/// The central review of certificates. It finds its work with
/// `Store::pending_verifications`, reads the certificate from the [`Vault`] and is the
/// only one to complete a job as passed. It must skip canaries. Until one is attached, such jobs stay in
/// `verifying_central`.
pub trait FinalReview: Send + Sync {
    /// Something new is waiting. Must return at once.
    fn notify(&self);

    /// Called once, before any work arrives.
    fn know_center(&self, _center: Center) {}
}

type CanRun = dyn Fn(&str, MemoryTier) -> bool + Send + Sync;

/// The machines of the center among the nodes, see decision D41.
pub struct Center {
    /// Ids of their members, in lower case.
    pub members: BTreeSet<String>,
    /// Whether one of them is there now that can run a job of this environment.
    pub can_run: Box<CanRun>,
}

type DagHook = Arc<std::sync::OnceLock<Arc<crate::dag_driver::DagDriver>>>;

#[derive(Default)]
pub struct EdgeHooks {
    /// Empty until startup has validated the independent DAG lane.
    pub dag_driver: Option<DagHook>,
    pub review: Option<Arc<dyn FinalReview>>,
    /// Optional targeted `/v1/status` long-poll wakeup registry.
    pub status_waiters: Option<Arc<StatusWaiters>>,
    /// Trusted central checkers by environment id. Canaries are confirmed with them
    /// before use, so environments without one get none.
    ///
    /// What a node could still notice: accomplices who saw the original job can compare
    /// the two sources, a new node is always tested early, and a node that is
    /// quarantined knows which result did it.
    pub checkers: Checkers,
    /// Optional Strategy-B verified module source & dependency catalog (D38).
    pub module_catalog: Option<Arc<ModuleIndexCatalog>>,
    /// Optional shared settler notification so enqueue-time guard rejections wake `Settler`.
    pub settle: Option<Arc<Notify>>,
}

// ------------------------------------------------------------------ errors

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct EdgeError {
    status: StatusCode,
    code: EdgeErrorCode,
    retry_after_secs: Option<u64>,
}

impl EdgeError {
    const fn new(status: StatusCode, code: EdgeErrorCode) -> Self {
        Self {
            status,
            code,
            retry_after_secs: None,
        }
    }
    const INVALID: Self = Self::new(StatusCode::BAD_REQUEST, EdgeErrorCode::InvalidRequest);
    const UNAUTHORIZED: Self = Self::new(StatusCode::UNAUTHORIZED, EdgeErrorCode::Unauthorized);
    const QUARANTINED: Self = Self::new(StatusCode::FORBIDDEN, EdgeErrorCode::WorkerQuarantined);
    const STALE: Self = Self::new(StatusCode::CONFLICT, EdgeErrorCode::StaleLease);
    const TOO_LARGE: Self = Self::new(
        StatusCode::PAYLOAD_TOO_LARGE,
        EdgeErrorCode::PayloadTooLarge,
    );
    const INCOMPLETE: Self = Self::new(StatusCode::CONFLICT, EdgeErrorCode::IncompleteUpload);
    const INTERNAL: Self = Self::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        EdgeErrorCode::InternalError,
    );

    const fn busy(retry_after_secs: u64) -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            code: EdgeErrorCode::ServerBusy,
            retry_after_secs: Some(retry_after_secs),
        }
    }
}

impl IntoResponse for EdgeError {
    fn into_response(self) -> Response {
        let body = serde_json::to_vec(&EdgeErrorBody { error: self.code }).unwrap_or_default();
        let mut response = answer(self.status, body);
        if let Some(secs) = self.retry_after_secs {
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(secs));
        }
        response
    }
}

impl From<ApiError> for EdgeError {
    fn from(error: ApiError) -> Self {
        match error {
            ApiError::BUSY | ApiError::TIMEOUT => Self::busy(2),
            ApiError::TOO_LARGE => Self::TOO_LARGE,
            ApiError::INVALID => Self::INVALID,
            _ => Self::INTERNAL,
        }
    }
}

/// Reading this job failed in a way that may pass or that an operator can repair. A busy or stopped store
/// says nothing about the job, and a damaged database ends all work.
fn is_trouble(error: &StoreError) -> bool {
    matches!(
        error,
        StoreError::Io(_) | StoreError::Sqlite(_) | StoreError::BadRecord(_) | StoreError::Panicked
    )
}

impl From<StoreError> for EdgeError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::StaleLease(_) => Self::STALE,
            StoreError::NotStarted => Self::new(StatusCode::CONFLICT, EdgeErrorCode::NotStarted),
            StoreError::AlreadyStarted => {
                Self::new(StatusCode::CONFLICT, EdgeErrorCode::AlreadyStarted)
            }
            StoreError::WorkerQuarantined => Self::QUARANTINED,
            StoreError::WorkerConflict => Self::UNAUTHORIZED,
            StoreError::Invalid(_) | StoreError::VerdictNotPermitted(_) => Self::INVALID,
            // Send a heartbeat with a profile first.
            StoreError::UnknownWorker => Self::busy(5),
            StoreError::Busy | StoreError::ReadTimeout | StoreError::Closed => Self::busy(2),
            // The operator is told once, elsewhere.
            StoreError::DatabaseCorrupt(_) => Self::busy(60),
            StoreError::Corrupt(_)
            | StoreError::BadRecord(_)
            | StoreError::Io(_)
            | StoreError::Sqlite(_) => {
                // Messages can contain paths or SQL.
                tracing::error!("store operation failed for the edge listener");
                Self::INTERNAL
            }
            _ => {
                tracing::error!("unexpected store error for the edge listener");
                Self::INTERNAL
            }
        }
    }
}

impl From<AuthError> for EdgeError {
    fn from(error: AuthError) -> Self {
        match error {
            AuthError::Denied => Self::UNAUTHORIZED,
            AuthError::Unavailable => Self::busy(5),
        }
    }
}

impl From<EdgeCodecError> for EdgeError {
    fn from(error: EdgeCodecError) -> Self {
        if error.is_kproof_too_large() {
            return Self::TOO_LARGE;
        }
        match error {
            EdgeCodecError::TooLarge { .. } => Self::TOO_LARGE,
            EdgeCodecError::UnsupportedVersion => Self::new(
                StatusCode::UPGRADE_REQUIRED,
                EdgeErrorCode::UnsupportedVersion,
            ),
            EdgeCodecError::Malformed { .. } | EdgeCodecError::Invalid(_) => Self::INVALID,
        }
    }
}

impl From<UploadError> for EdgeError {
    fn from(error: UploadError) -> Self {
        match error {
            UploadError::Invalid => Self::INVALID,
            UploadError::TooLarge => Self::TOO_LARGE,
            UploadError::Timeout => Self::busy(2),
            UploadError::Storage => Self::busy(30),
        }
    }
}

/// Assignments may exceed the limit of Host answers, so `http_util` does not fit.
fn answer(status: StatusCode, body: Vec<u8>) -> Response {
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn message<T: EdgeMessage>(message: &T) -> Result<Response, EdgeError> {
    match message.encode() {
        Ok(bytes) => Ok(answer(StatusCode::OK, bytes)),
        Err(_) => {
            tracing::error!("an edge answer violates the contract");
            Err(EdgeError::INTERNAL)
        }
    }
}

fn no_content() -> Response {
    StatusCode::NO_CONTENT.into_response()
}

// ------------------------------------------------------------------- state

struct EdgeLane {
    id: String,
    kind: LeanLane,
    capability: String,
    environment: String,
    drafts: bool,
    private_packs: bool,
}

struct Edge {
    extensions: extensions::Extensions,
    dag_driver: Option<DagHook>,
    config: EdgeConfig,
    lanes: Vec<EdgeLane>,
    store: Store,
    auth: HostAuth,
    sources: RateLimiter<IpAddr>,
    workers: RateLimiter<String>,
    reads: BlockingGate,
    writes: BlockingGate,
    /// Joining a large certificate keeps the disk and a core busy.
    joins: BlockingGate,
    bodies: Semaphore,
    uploads: Semaphore,
    /// Workers that send a large part, with their members.
    uploading: Mutex<HashMap<String, String>>,
    r2_uploads: Option<r2_upload::Uploads>,
    dispatcher: Arc<Dispatcher>,
    scheduler: Arc<Scheduler>,
    packs: Option<Arc<PackIndex>>,
    module_catalog: Option<Arc<ModuleIndexCatalog>>,
    p2p: Arc<P2pDirectory>,
    vault: Vault,
    chunks: Arc<Chunks>,
    staging: PathBuf,
    prewarm: Vec<PackRef>,
    review: Option<Arc<dyn FinalReview>>,
    settle: Arc<Notify>,
    judge: Arc<Notify>,
    handles: Handles,
    wake: Arc<Notify>,
    status_waiters: Option<Arc<StatusWaiters>>,
    metrics: Arc<Metrics>,
    shutdown: watch::Receiver<bool>,
}

type Shared = Arc<Edge>;
type Task = Pin<Box<dyn Future<Output = ()> + Send>>;

pub struct EdgeSetup<'a> {
    pub config: EdgeConfig,
    pub state_dir: &'a Path,
    pub lanes: &'a [LaneConfig],
    /// Validated origin of the Host, which confirms access tokens.
    pub host_origin: &'a str,
    pub store: Store,
    pub metrics: Arc<Metrics>,
    /// Fires after a job became available.
    pub wake: Arc<Notify>,
    pub hooks: EdgeHooks,
    pub shutdown: watch::Receiver<bool>,
}

pub struct EdgeService {
    pub router: Router,
    /// Signs what an earlier process left unsigned. Wait for it before running the
    /// tasks, serving the router or letting leases expire.
    pub recover: Task,
    /// Run these for as long as the router is served.
    pub tasks: Vec<Task>,
    pub vault: Vault,
    /// `None` without a pack trust root.
    pub packs: Option<Arc<PackIndex>>,
    pub scheduler: Arc<Scheduler>,
    pub canaries: Arc<CanaryDesk>,
    pub p2p: Arc<P2pDirectory>,
}

#[derive(Debug)]
pub enum EdgeSetupError {
    Io(std::io::Error),
    Signer(SignerError),
    TrustRoot(TrustRootLedgerError),
    ModuleIndex(String),
    HostClient,
    ObjectClient,
}

impl std::fmt::Display for EdgeSetupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "state directory: {error}"),
            Self::Signer(error) => write!(f, "receipt keys: {error}"),
            Self::TrustRoot(error) => write!(f, "pack trust root ledger: {error}"),
            Self::ModuleIndex(error) => write!(f, "module index catalog: {error}"),
            Self::HostClient => f.write_str("cannot set up the Host client"),
            Self::ObjectClient => f.write_str("cannot set up private object transport"),
        }
    }
}

impl std::error::Error for EdgeSetupError {}

/// Build the listener. Call it before serving; it removes leftovers of a crash.
pub fn build(setup: EdgeSetup<'_>) -> Result<EdgeService, EdgeSetupError> {
    let EdgeSetup {
        config,
        state_dir,
        lanes,
        host_origin,
        store,
        metrics,
        wake,
        hooks,
        shutdown,
    } = setup;
    let staging = state_dir.join("edge").join("incoming");
    upload::clean_directory(&staging).map_err(EdgeSetupError::Io)?;
    let chunks = state_dir.join("edge").join("chunks");
    let chunks = Chunks::open(chunks, CHUNKED_UPLOAD_BYTES, config.upload_stall, now_ms())
        .map(Arc::new)
        .map_err(EdgeSetupError::Io)?;
    let vault = Vault::open(certificate_dir(state_dir)).map_err(EdgeSetupError::Io)?;
    let handles =
        Handles::open(&state_dir.join("edge").join("handle.key")).map_err(EdgeSetupError::Io)?;
    let settler = Settler::new(store.clone(), state_dir, lanes)
        .map(|s| Arc::new(s.with_status_waiters(hooks.status_waiters.clone())))
        .map_err(EdgeSetupError::Signer)?;
    let mut served: Vec<EdgeLane> = Vec::new();
    let private_pack = |pack: &PackRef| {
        pmev_cas::r2_fetcher::is_presigned_pack(pack)
            || config.r2.as_ref().is_some_and(|r2| r2.is_private(pack))
    };
    for lane in lanes {
        if lane.lane.is_build() || !config.environments.contains_key(&lane.environment) {
            // The guard has no rules for module builds, and an unknown environment has
            // no packs.
            tracing::warn!(lane = %lane.id, "jobs of this lane are not offered to edge nodes");
            continue;
        }
        // Strategy B can add extension packs after scheduling. Filter the
        // environment before reserving any lease, including draft/canary work.
        let environment = &config.environments[&lane.environment];
        let private_packs = environment
            .base_packs
            .iter()
            .chain(&environment.extension_packs)
            .any(private_pack);
        served.push(EdgeLane {
            id: lane.id.clone(),
            kind: lane.lane,
            capability: lane.capability.clone(),
            environment: lane.environment.clone(),
            drafts: lane.lane.is_l1_family(),
            private_packs,
        });
    }
    // The Host waits for glue jobs, so they go first.
    served.sort_by_key(|lane| lane.capability != "lean4:l1-glue");
    for lane in &served {
        if let Some(environment) = config.environments.get(&lane.environment) {
            metrics.toolchain(&environment.toolchain);
        }
    }
    let central = config.central_members.len();
    metrics.set_r2_enabled(
        config.r2.as_ref().is_some_and(PrivateR2::serves_packs),
        config.r2.as_ref().is_some_and(|r2| r2.uploads),
    );
    metrics.central_members.add(central as u64);
    tracing::info!(
        central,
        "members whose nodes count as machines of the center"
    );
    let mut prewarm: Vec<PackRef> = Vec::new();
    for pack in config.environments.values().flat_map(|e| &e.base_packs) {
        // Presence on the network is not permission to fetch a private pack.
        // Older environment files may already carry a signed artifact URL,
        // even when this server is not set up to issue its own grants.
        if private_pack(pack) {
            continue;
        }
        if prewarm.len() < MAX_PREWARM_PACKS && !prewarm.iter().any(|p| p.pack_id == pack.pack_id) {
            prewarm.push(pack.clone());
        }
    }
    let judge = Arc::new(Notify::new());
    let p2p = Arc::new(P2pDirectory::new());
    let desk = Arc::new(
        CanaryDesk::new(
            store.clone(),
            &served,
            hooks.checkers,
            metrics.clone(),
            metrics.capacity_reports(),
            judge.clone(),
        )
        .with_p2p(p2p.clone()),
    );
    let packs = config
        .pack_trust
        .clone()
        .map(|trust| {
            PackIndex::with_rotation(
                trust,
                HttpFetcher::new(FetchConfig {
                    allow_loopback_http: config
                        .r2
                        .as_ref()
                        .is_some_and(|r2| r2.serves_packs() && r2.signer.is_loopback()),
                    ..FetchConfig::default()
                }),
                Some(state_dir.join("trust-roots")),
                config.trust_root_base_url.clone(),
                Some(metrics.clone()),
            )
            .map(|mut index| {
                index.set_r2(config.r2.clone().filter(PrivateR2::serves_packs));
                Arc::new(index)
            })
            .map_err(EdgeSetupError::TrustRoot)
        })
        .transpose()?;
    let module_indexes = config.module_indexes.clone();
    let module_catalog = match (hooks.module_catalog, module_indexes.is_empty()) {
        (Some(catalog), true) => Some(catalog),
        (Some(catalog), false) => {
            let mut merged = (*catalog).clone();
            for doc in module_indexes.iter() {
                merged
                    .register_doc(doc)
                    .map_err(|error| EdgeSetupError::ModuleIndex(error.to_string()))?;
            }
            Some(Arc::new(merged))
        }
        (None, true) => None,
        (None, false) => {
            let mut catalog = ModuleIndexCatalog::new();
            for doc in module_indexes.iter() {
                catalog
                    .register_doc(doc)
                    .map_err(|error| EdgeSetupError::ModuleIndex(error.to_string()))?;
            }
            Some(Arc::new(catalog))
        }
    };
    let environments = config.environments.clone();
    // Only files of a pack with a checked manifest can be asked about.
    let references = packs
        .is_some()
        .then(|| state_dir.join("edge").join("custody"));
    let scheduler =
        Arc::new(new_scheduler(&store, &environments, references).with_metrics(metrics.clone()));
    if let Some(review) = &hooks.review {
        let scheduler = scheduler.clone();
        review.know_center(Center {
            members: config.central_members.clone(),
            can_run: Box::new(move |environment, tier| scheduler.center_can_run(environment, tier)),
        });
    }
    let writes = BlockingGate::new(16, Duration::from_secs(5));
    let dispatcher = Arc::new(Dispatcher::new(
        store.clone(),
        writes.clone(),
        scheduler.clone(),
        desk.clone(),
        wake.clone(),
    ));
    let settle = hooks.settle.unwrap_or_else(|| Arc::new(Notify::new()));
    let edge = Arc::new(Edge {
        r2_uploads: r2_upload::Uploads::new(&config, state_dir)?,
        extensions: extensions::Extensions::new(state_dir, &config),
        dag_driver: hooks.dag_driver,
        lanes: served,
        auth: HostAuth::new(host_origin, config.auth_ttl)
            .map_err(|_| EdgeSetupError::HostClient)?,
        sources: RateLimiter::new(
            config.source_per_minute,
            config.source_per_minute / 4,
            TRACKED_KEYS,
        ),
        workers: RateLimiter::new(
            config.worker_per_minute,
            config.worker_per_minute / 2,
            TRACKED_KEYS,
        ),
        reads: BlockingGate::new(8, Duration::from_secs(5)),
        writes,
        joins: BlockingGate::new(2, Duration::from_secs(30)),
        bodies: Semaphore::new(BODY_BUDGET_KIB),
        uploads: Semaphore::new(MAX_UPLOADS),
        uploading: Mutex::default(),
        dispatcher: dispatcher.clone(),
        scheduler: scheduler.clone(),
        packs: packs.clone(),
        module_catalog,
        p2p: p2p.clone(),
        vault: vault.clone(),
        chunks: chunks.clone(),
        staging,
        prewarm,
        review: hooks.review,
        settle: settle.clone(),
        judge: judge.clone(),
        handles,
        wake: wake.clone(),
        status_waiters: hooks.status_waiters,
        metrics,
        shutdown: shutdown.clone(),
        store: store.clone(),
        config,
    });
    let recover = Box::pin(settler.clone().recover(shutdown.clone()));
    let mut tasks: Vec<Task> = vec![
        Box::pin(dispatcher.run(shutdown.clone())),
        Box::pin(settler.run(settle, shutdown.clone())),
        Box::pin(sweep_files(
            store.clone(),
            vault.clone(),
            chunks,
            p2p.clone(),
            shutdown.clone(),
        )),
        Box::pin(evict_p2p_peers(p2p.clone(), shutdown.clone())),
        Box::pin(canary::run_judge(desk.clone(), judge, shutdown.clone())),
        Box::pin(canary::run_stock(desk.clone(), shutdown.clone())),
    ];
    if let Some(packs) = &packs {
        tasks.push(Box::pin(load_packs(
            packs.clone(),
            store,
            environments,
            module_indexes,
            wake,
            shutdown.clone(),
        )));
        let references = scheduler.clone().keep_references(packs.clone(), shutdown);
        tasks.push(Box::pin(references));
    }
    Ok(EdgeService {
        router: router(edge),
        recover,
        tasks,
        vault,
        packs,
        scheduler,
        canaries: desk,
        p2p,
    })
}

/// Delivered certificates, each named by its SHA-256.
pub(crate) fn certificate_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("edge").join("attachments")
}

/// `references` is the directory for files that custody answers are checked against.
fn new_scheduler(
    store: &Store,
    environments: &BTreeMap<String, EdgeEnvironment>,
    references: Option<PathBuf>,
) -> Scheduler {
    let new = || {
        let entropy = |bytes: &mut [u8]| getrandom::fill(bytes).is_ok();
        Scheduler::new(
            store.clone(),
            environments,
            Arc::new(now_ms),
            Arc::new(entropy),
        )
    };
    let Some(directory) = references else {
        return new();
    };
    new().with_references(&directory).unwrap_or_else(|error| {
        tracing::warn!(%error, "custody of caches is not checked");
        new()
    })
}

/// Load the manifests once, repeating those that fail, and synchronize any configured
/// Strategy-B module indexes into `store` once their signed `.ltoc` manifests are
/// verified by `packs`. When trust root rotation polling is enabled, continues polling
/// periodically after manifests are loaded.
async fn load_packs(
    packs: Arc<PackIndex>,
    store: Store,
    environments: BTreeMap<String, EdgeEnvironment>,
    module_indexes: Arc<Vec<StrategyBIndexDoc>>,
    wake: Arc<Notify>,
    mut shutdown: watch::Receiver<bool>,
) {
    let gate = BlockingGate::new(1, SLOT_WAIT);
    let environments = Arc::new(environments);
    // A blocking network refresh can outlive the task after shutdown. Let
    // this task own the database handle until an import actually needs it,
    // so a pending download cannot keep the old store locked on restart.
    let store = Arc::new(store);
    let poll_rotations = packs.polls_trust_root();
    let sync_state = Arc::new(Mutex::new((
        packs.trust_root_version(),
        HashSet::<(String, String)>::new(),
        HashSet::<String>::new(),
    )));
    loop {
        // Dropping a spawn_blocking handle doesn't stop a manifest download or
        // its retries. Keep the store entirely out of that cancellable phase,
        // so a dead mirror cannot hold the database lock through a restart.
        let (index, wanted) = (packs.clone(), environments.clone());
        let refresh = gate.run(move || Ok::<_, ApiError>(index.refresh(&wanted)));
        let refreshed = tokio::select! {
            () = stopped(&mut shutdown) => return,
            result = refresh => result,
        };
        let (index, wanted, store_ref, docs, state_ref) = (
            packs.clone(),
            environments.clone(),
            Arc::downgrade(&store),
            module_indexes.clone(),
            sync_state.clone(),
        );
        // Finish any local write transaction before releasing the store.
        let outcome = gate
            .run(move || {
                let failed = refreshed?;
                let mut guard = state_ref.lock().unwrap_or_else(PoisonError::into_inner);
                let current_version = index.trust_root_version();
                if current_version != guard.0 {
                    guard.0 = current_version;
                    guard.1.clear();
                    guard.2.clear();
                }
                let (imported_now, pending) = if docs.is_empty() {
                    (0, 0)
                } else {
                    let store_ref = store_ref.upgrade().ok_or(ApiError::BUSY)?;
                    let (_, ref mut synced, ref mut reconciled) = *guard;
                    sync_module_indexes(&index, &store_ref, &wanted, &docs, synced, reconciled)
                };
                Ok::<_, ApiError>((failed, imported_now, pending))
            })
            .await;
        if let Ok((failed, imported_now, pending)) = outcome {
            if imported_now > 0 {
                wake.notify_waiters();
            }
            if failed == 0 && pending == 0 && !poll_rotations {
                return stopped(&mut shutdown).await;
            }
        }
        tokio::select! {
            () = stopped(&mut shutdown) => return,
            () = tokio::time::sleep(PACK_RETRY) => {}
        }
    }
}

pub(crate) fn sync_module_indexes(
    packs: &PackIndex,
    store: &Store,
    environments: &BTreeMap<String, EdgeEnvironment>,
    module_indexes: &[StrategyBIndexDoc],
    synced: &mut HashSet<(String, String)>,
    reconciled_envs: &mut HashSet<String>,
) -> (usize, usize) {
    let mut by_env: BTreeMap<&str, Vec<&StrategyBIndexDoc>> = BTreeMap::new();
    for doc in module_indexes {
        by_env
            .entry(doc.environment_id.as_str())
            .or_default()
            .push(doc);
    }

    let mut imported_now = 0usize;
    let mut pending = 0usize;

    for (env_id, docs) in by_env {
        let fallback_url = |pack_id: &str| -> Option<&str> {
            environments.get(env_id).and_then(|env| {
                env.base_packs
                    .iter()
                    .chain(&env.extension_packs)
                    .find(|p| p.pack_id == pack_id)
                    .map(|p| p.r2_url.as_str())
            })
        };

        let all_manifests_ready = docs
            .iter()
            .all(|doc| packs.manifest(&doc.bao_root_hash).is_some());

        if all_manifests_ready && !reconciled_envs.contains(env_id) {
            let mut env_modules = 0usize;
            let mut env_ok = true;
            for (idx, doc) in docs.iter().enumerate() {
                let Some(manifest) = packs.manifest(&doc.bao_root_hash) else {
                    env_ok = false;
                    pending += 1;
                    break;
                };
                match strategy_b::import_index_into_store(
                    store,
                    doc,
                    &manifest,
                    fallback_url(&doc.pack_id),
                    idx == 0,
                ) {
                    Ok(count) => {
                        env_modules += count;
                        synced.insert((doc.environment_id.clone(), doc.pack_id.clone()));
                        imported_now += 1;
                    }
                    Err(error) => {
                        tracing::warn!(
                            environment = %doc.environment_id,
                            pack = %doc.pack_id,
                            %error,
                            "cannot import Strategy-B module index into store"
                        );
                        env_ok = false;
                        pending += 1;
                    }
                }
            }
            if env_ok {
                reconciled_envs.insert(env_id.to_owned());
                tracing::info!(
                    environment = %env_id,
                    packs = docs.len(),
                    modules = env_modules,
                    "reconciled verified Strategy-B module indexes"
                );
            }
            continue;
        }

        for doc in docs {
            let key = (doc.environment_id.clone(), doc.pack_id.clone());
            if synced.contains(&key) {
                continue;
            }
            let Some(manifest) = packs.manifest(&doc.bao_root_hash) else {
                pending += 1;
                continue;
            };
            match strategy_b::import_index_into_store(
                store,
                doc,
                &manifest,
                fallback_url(&doc.pack_id),
                false,
            ) {
                Ok(count) => {
                    synced.insert(key);
                    imported_now += 1;
                    tracing::info!(
                        environment = %doc.environment_id,
                        pack = %doc.pack_id,
                        modules = count,
                        "imported verified Strategy-B module index"
                    );
                }
                Err(error) => {
                    tracing::warn!(
                        environment = %doc.environment_id,
                        pack = %doc.pack_id,
                        %error,
                        "cannot import Strategy-B module index into store"
                    );
                    pending += 1;
                }
            }
        }
    }

    (imported_now, pending)
}

async fn sweep_files(
    store: Store,
    vault: Vault,
    chunks: Arc<Chunks>,
    p2p: Arc<P2pDirectory>,
    mut shutdown: watch::Receiver<bool>,
) {
    let gate = BlockingGate::new(1, SLOT_WAIT);
    loop {
        p2p.evict_stale(now_ms());
        let (store, vault, chunks) = (store.clone(), vault.clone(), chunks.clone());
        let _: Result<(), ApiError> = gate
            .run(move || {
                chunks.sweep(|lease_id| may_upload(&store, lease_id).unwrap_or(true));
                // An incomplete list would make needed files look unused.
                let Ok(wanted) = needed_certificates(&store) else {
                    return Ok(());
                };
                if let Err(error) = vault.sweep(&wanted, SystemTime::now()) {
                    tracing::warn!(kind = ?error.kind(), "cannot remove old attachments");
                }
                Ok(())
            })
            .await;
        tokio::select! {
            () = stopped(&mut shutdown) => return,
            () = tokio::time::sleep(SWEEP_INTERVAL) => {}
        }
    }
}

/// Periodically evict stale P2P peer IP entries from memory so disconnected volunteers'
/// addresses are not retained for up to an hour (D37 §4 / Audit MEDIUM #7).
async fn evict_p2p_peers(p2p: Arc<P2pDirectory>, mut shutdown: watch::Receiver<bool>) {
    loop {
        tokio::select! {
            () = stopped(&mut shutdown) => return,
            () = tokio::time::sleep(P2P_EVICT_INTERVAL) => {}
        }
        p2p.evict_stale(now_ms());
    }
}

/// Certificates the center has not decided on.
fn needed_certificates(store: &Store) -> Result<HashSet<String>, StoreError> {
    const PAGE: u32 = if cfg!(test) { 2 } else { 1_000 };
    let mut wanted = HashSet::new();
    let mut last: Option<String> = None;
    loop {
        let page = store.pending_verifications(last.as_deref(), PAGE)?;
        let Some(end) = page.last() else {
            return Ok(wanted);
        };
        last = Some(end.lease.lease_id.clone());
        wanted.extend(page.into_iter().filter_map(|p| p.kproof_sha256));
    }
}

/// Only a started lease that still runs may bring a certificate.
fn may_upload(store: &Store, lease_id: &str) -> Result<bool, StoreError> {
    let Some(LeaseLookup { lane_id, lease, .. }) = store.find_lease(lease_id)? else {
        return Ok(false);
    };
    let history = store.lease_history(&lane_id, &lease.request_id)?;
    Ok(history.iter().any(|record| {
        record.lease.lease_id == lease_id
            && record.state == LeaseState::Started
            && record.lease.expires_at_ms > now_ms()
    }))
}

fn router(edge: Shared) -> Router {
    let error =
        |status| move || async move { EdgeError::new(status, EdgeErrorCode::InvalidRequest) };
    let no_method = error(StatusCode::METHOD_NOT_ALLOWED);
    let mut routes = Router::new();
    if edge.r2_uploads.is_some() {
        routes = routes
            .route(
                PATH_KPROOF_UPLOAD_TICKET,
                post(r2_upload::ticket).fallback(no_method),
            )
            .route(
                PATH_KPROOF_UPLOAD_COMPLETE,
                post(r2_upload::complete).fallback(no_method),
            );
    }
    routes
        .route(PATH_HEARTBEAT, post(heartbeat).fallback(no_method))
        .route(PATH_CLAIM, post(claim).fallback(no_method))
        .route(PATH_START, post(start).fallback(no_method))
        .route(PATH_RENEW, post(renew).fallback(no_method))
        .route(PATH_DECLINE, post(decline).fallback(no_method))
        .route(PATH_KPROOF_CHUNK, post(kproof_chunk).fallback(no_method))
        .route(PATH_SUBMIT_RESULT, post(submit_result).fallback(no_method))
        .fallback(error(StatusCode::NOT_FOUND))
        .layer(from_fn_with_state(edge.clone(), count))
        .with_state(edge)
}

async fn count(State(edge): State<Shared>, request: Request, next: Next) -> Response {
    let endpoint = match request.uri().path() {
        PATH_HEARTBEAT => "heartbeat",
        PATH_CLAIM => "claim",
        PATH_START => "start",
        PATH_RENEW => "renew",
        PATH_DECLINE => "decline",
        PATH_KPROOF_CHUNK => "kproof_chunk",
        PATH_KPROOF_UPLOAD_TICKET => "kproof_upload_ticket",
        PATH_KPROOF_UPLOAD_COMPLETE => "kproof_upload_complete",
        PATH_SUBMIT_RESULT => "submit_result",
        _ => "other",
    };
    let response = next.run(request).await;
    if edge.r2_uploads.is_some()
        && matches!(endpoint, "kproof_upload_ticket" | "kproof_upload_complete")
        && !response.status().is_success()
    {
        edge.metrics.r2_upload_errors.add(1);
    }
    edge.metrics
        .request("edge", endpoint, response.status().as_u16());
    response
}

/// An authenticated node.
struct Caller {
    token: AccessToken,
    identity: Identity,
    ip_prefix_16: String,
}

async fn blocking<T: Send + 'static>(
    gate: &BlockingGate,
    work: impl FnOnce() -> Result<T, EdgeError> + Send + 'static,
) -> Result<T, EdgeError> {
    gate.run(move || Ok(work())).await?
}

/// Two members in one such network count as one for quorum votes.
fn network_prefix(address: IpAddr) -> String {
    match address {
        IpAddr::V4(v4) => format!("{}.{}", v4.octets()[0], v4.octets()[1]),
        IpAddr::V6(v6) => format!("{:x}:{:x}", v6.segments()[0], v6.segments()[1]),
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

impl Edge {
    /// Rate limits and identity. Runs before anything of the body is read.
    async fn admit(
        &self,
        peer: SocketAddr,
        headers: &HeaderMap,
        max_age: Duration,
    ) -> Result<Caller, EdgeError> {
        let limited = |wait: Duration| EdgeError::busy(wait.as_secs() + 1);
        let now = std::time::Instant::now();
        let address = client_address(peer.ip(), headers, &self.config.trusted_proxies);
        self.sources
            .check(source_key(address), now)
            .map_err(limited)?;
        let token = AccessToken::from_headers(headers).ok_or(EdgeError::UNAUTHORIZED)?;
        let identity = self.auth.verify_within(&token, max_age).await?;
        self.workers
            .check(identity.worker_id.clone(), now)
            .map_err(limited)?;
        Ok(Caller {
            token,
            identity,
            ip_prefix_16: network_prefix(address),
        })
    }

    async fn receive<T: EdgeMessage>(
        &self,
        caller: &Caller,
        body: Body,
        claimed_id: impl Fn(&T) -> &str,
    ) -> Result<T, EdgeError> {
        let expected = body.size_hint().upper().unwrap_or(u64::MAX);
        let kib = (expected.min(T::MAX_BYTES as u64) / 1024 + 1) as u32;
        let _budget = match timeout(SLOT_WAIT, self.bodies.acquire_many(kib)).await {
            Ok(Ok(permit)) => permit,
            _ => return Err(EdgeError::busy(2)),
        };
        let bytes = read_body(body, T::MAX_BYTES, BODY_WAIT).await?;
        let message = T::decode(&bytes)?;
        if claimed_id(&message) != caller.identity.worker_id {
            return Err(EdgeError::UNAUTHORIZED);
        }
        Ok(message)
    }

    /// Also report whether a formal lane matches before applying member limits.
    fn filters(
        &self,
        caller: &Caller,
        request: &ClaimRequest,
        formal: bool,
        memory_cap_mb: u32,
        private_packs: bool,
    ) -> (Vec<ClaimFilter>, bool) {
        let wanted = |name: &str| request.capabilities.contains(name);
        let mut formal_lane = false;
        let filters = self
            .lanes
            .iter()
            .filter(|lane| private_packs || !lane.private_packs)
            .filter(|lane| match lane.capability.as_str() {
                pmev_scheduler::dag_l2::DAG_CAPABILITY => false,
                pmev_scheduler::dag_l2::MODULE_CAPABILITY => self
                    .dag_driver
                    .as_ref()
                    .and_then(|hook| hook.get())
                    .is_some_and(|driver| {
                        driver.lane_id() == lane.id && driver.environment_id() == lane.environment
                    }),
                _ => true,
            })
            .filter(|lane| {
                let environment = self.config.environments.get(&lane.environment);
                environment.is_some_and(|e| request.toolchains.contains(&e.toolchain))
            })
            .filter_map(|lane| {
                let mut capabilities = Vec::new();
                if wanted(&lane.capability) {
                    formal_lane = true;
                    if formal {
                        capabilities.push(lane.capability.clone());
                    }
                }
                if lane.drafts && wanted(DRAFT_CAPABILITY) {
                    capabilities.push(DRAFT_CAPABILITY.to_owned());
                }
                (!capabilities.is_empty()).then(|| ClaimFilter {
                    lane_id: lane.id.clone(),
                    worker_id: caller.identity.worker_id.clone(),
                    capabilities,
                    ip_prefix_16: caller.ip_prefix_16.clone(),
                    environment_ids: vec![lane.environment.clone()],
                    start_ttl_ms: CLAIM_TTL_MS,
                    trusted: self.is_central(&caller.identity),
                    memory_cap_mb,
                    request_id: None,
                })
            })
            .collect();
        (filters, formal_lane)
    }

    /// Replace the handle a node knows by the request id it stands for. An unknown
    /// lease and a wrong handle get the same answer.
    fn resolve(&self, lease: &LeaseRef) -> Result<LeaseRef, EdgeError> {
        if (lease.epoch, lease.attempt) != (EDGE_EPOCH, EDGE_ATTEMPT) {
            return Err(EdgeError::STALE);
        }
        let found = self
            .store
            .find_lease(&lease.lease_id)?
            .ok_or(EdgeError::STALE)?;
        let LeaseLookup {
            lane_id,
            lease: held,
            ..
        } = found;
        if !self
            .handles
            .matches(&lease.request_id, &lane_id, &held.request_id, held.epoch)
        {
            return Err(EdgeError::STALE);
        }
        Ok(held.lease_ref())
    }

    /// Whether the node is a machine of the center. A trusted verifier is only a
    /// member allowed to try formal jobs.
    fn is_central(&self, identity: &Identity) -> bool {
        let member = identity.member_id.to_ascii_lowercase();
        self.config.central_members.contains(&member)
    }

    /// Tell whoever has to act on a new state.
    fn announce(&self, request_id: &str, outcome: &SubmitOutcome) {
        match outcome {
            SubmitOutcome::DraftCompleted => {
                if let Some(waiters) = &self.status_waiters {
                    waiters.notify_request(request_id);
                }
            }
            SubmitOutcome::NeedsReceipt { .. } => self.settle.notify_one(),
            SubmitOutcome::VerifyingCentral => {
                if let Some(review) = &self.review {
                    review.notify();
                }
            }
            SubmitOutcome::Requeued { .. }
            | SubmitOutcome::Escalated { .. }
            | SubmitOutcome::AwaitingConfirmation => self.wake.notify_waiters(),
        }
    }
}

// --------------------------------------------------------------- heartbeat

/// Extract the worker version from `User-Agent: pmev-worker/<version>` on steady-state
/// heartbeats (`profile: None`) so servers upgrading online learn already-connected
/// workers' versions on the very next heartbeat without waiting for a worker restart.
fn user_agent_client_version(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::USER_AGENT)?.to_str().ok()?.trim();
    let rest = raw.strip_prefix("pmev-worker/")?;
    let token = rest.split_whitespace().next()?;
    let valid = (1..=64).contains(&token.len())
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-_+".contains(&b));
    valid.then(|| token.to_owned())
}

/// Workers `>= 0.2.1` raise `MAX_PREWARM_PACKS` from 32 to 64 and consume
/// `prewarm_packs` in the background. Older workers (`0.1.0` / `0.2.0`) reject
/// heartbeats carrying more than `LEGACY_MAX_PREWARM_PACKS` (32) entries.
fn supports_extended_prewarm(version: Option<&str>) -> bool {
    let Some(raw) = version else {
        return false;
    };
    let core = raw.split(['-', '+']).next().unwrap_or("");
    let mut parts = core.split('.');
    let Some(major) = parts.next().and_then(|s| s.parse::<u64>().ok()) else {
        return false;
    };
    let Some(minor) = parts.next().and_then(|s| s.parse::<u64>().ok()) else {
        return false;
    };
    let patch = parts
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    (major, minor, patch) >= (0, 2, 1)
}

fn heartbeat_answer(
    drain: bool,
    need_profile: bool,
    advice: Advice,
    packs: &[PackRef],
    min_trust_root_version: Option<u64>,
    trust_root_base_url: Option<String>,
) -> HeartbeatResponse {
    HeartbeatResponse {
        protocol_version: EDGE_PROTOCOL_VERSION,
        drain,
        next_heartbeat_secs: HEARTBEAT_INTERVAL_SECS,
        need_profile,
        need_baseline: advice.need_baseline,
        custody_challenge: advice.custody_challenge,
        prewarm_packs: packs.to_vec(),
        min_trust_root_version,
        trust_root_base_url,
    }
}

fn capacity_report(headers: &HeaderMap) -> Option<CapacityReport> {
    let raw = headers.get(HEADER_CAPACITY_REPORT)?.as_bytes();
    if raw.len() > MAX_CAPACITY_REPORT_BYTES {
        return None;
    }
    let report: CapacityReport = serde_json::from_slice(raw).ok()?;
    report.validate().ok()?;
    Some(report)
}

fn effective_capacity_kinds(edge: &Edge, report: &CapacityReport, trusted: bool) -> Vec<String> {
    let mut kinds = BTreeSet::new();
    for lane in &edge.lanes {
        let Some(environment) = edge.config.environments.get(&lane.environment) else {
            continue;
        };
        if !report.toolchains.contains(&environment.toolchain)
            || (lane.private_packs && !report.private_packs)
        {
            continue;
        }
        if lane.drafts && report.capabilities.contains(DRAFT_CAPABILITY) {
            kinds.insert(LeanLane::L1Draft.name());
        }
        if !lane.kind.is_draft() && trusted && report.capabilities.contains(&lane.capability) {
            kinds.insert(lane.kind.name());
        }
    }
    kinds.into_iter().map(str::to_owned).collect()
}

async fn heartbeat(
    State(edge): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, EdgeError> {
    let caller = edge.admit(peer, &headers, edge.config.auth_ttl).await?;
    let request: HeartbeatRequest = edge
        .receive(&caller, body, |m: &HeartbeatRequest| &m.worker_id)
        .await?;
    let capacity_report = capacity_report(&headers);
    let capacity_kinds = capacity_report
        .as_ref()
        .map(|report| effective_capacity_kinds(&edge, report, caller.identity.trusted))
        .unwrap_or_default();
    let capacity_reports = edge.metrics.capacity_reports();
    let capacity_worker_id = caller.identity.worker_id.clone();
    let observed_drain = capacity_reports.drain_generation(&capacity_worker_id);
    let capacity_trusted = caller.identity.trusted;
    let (store, scheduler) = (edge.store.clone(), edge.scheduler.clone());
    let central = edge.is_central(&caller.identity);
    let reported_trust_root = request.trust_root_version;
    let p2p_src_ip = p2p_source_ip(peer.ip(), &headers, &edge.config.trusted_proxies);
    let p2p_status = request.p2p.clone();
    let Identity {
        worker_id,
        member_id,
        trusted,
    } = caller.identity;
    let worker_id_p2p = worker_id.clone();
    if trusted {
        edge.metrics.node_toolchains(&worker_id, None);
    }
    let (min_trust_root_version, trust_root_base_url) = match &edge.packs {
        Some(packs) => {
            let current = packs.trust_root_version();
            let min_ver = edge
                .config
                .min_trust_root_version
                .map_or(current, |floor| current.max(floor));
            (Some(min_ver), edge.config.trust_root_base_url.clone())
        }
        None => (None, None),
    };
    if let Some(min_ver) = min_trust_root_version {
        let outdated = reported_trust_root.is_none_or(|version| version < min_ver);
        edge.metrics.trust_root_status(&worker_id, outdated);
    }
    let ua_client_version = user_agent_client_version(&headers);
    let prewarm_client_version = ua_client_version
        .clone()
        .or_else(|| request.profile.as_ref().map(|p| p.client_version.clone()));
    let (state, advice) = blocking(&edge.writes, move || {
        let result = match request.profile.clone() {
            Some(profile) => {
                let version = profile.client_version;
                store.register_worker_with_version(
                    WorkerProfile {
                        worker_id,
                        member_id,
                        display_name: profile.display_name,
                        memory_tier: profile.memory_tier,
                        total_ram_mb: profile.total_ram_mb,
                        sandbox_cap_ram_mb: profile.sandbox_cap_ram_mb,
                        zram_cap_mb: profile.zram_cap_mb,
                        cpu_logical_cores: profile.cpu_logical_cores,
                        nat_type: request.p2p.nat_type,
                        uplink_kbps: request.p2p.uplink_kbps,
                        isp_region_tag: profile.isp_region_tag,
                        iroh_node_id: request.p2p.iroh_node_id.clone(),
                    },
                    Some(&version),
                    now_ms(),
                )
            }
            None => {
                // Edge heartbeats arrive every 15 s while `ONLINE_WINDOW_MS` is 120 s;
                // throttling `last_seen_at_ms` DB writes to 30 s cuts heartbeat writer ops
                // in half while still reading live `TrustState::Quarantined` and detecting
                // self-upgrade `User-Agent: pmev-worker/<version>` changes immediately.
                const WORKER_TOUCH_THROTTLE_MS: u64 = 30_000;
                store.touch_worker_with_version(
                    &worker_id,
                    ua_client_version.as_deref(),
                    now_ms(),
                    WORKER_TOUCH_THROTTLE_MS,
                )
            }
        };
        match result {
            Ok(TrustState::Quarantined) => {
                store.record_heartbeat(&request.worker_id, now_ms(), false, false)?;
                Ok((Some(TrustState::Quarantined), Advice::default()))
            }
            Ok(state) => Ok((Some(state), scheduler.heartbeat(central, &request)?)),
            Err(StoreError::UnknownWorker) => Ok((None, Advice::default())),
            Err(error) => Err(error.into()),
        }
    })
    .await?;
    let now = now_ms();
    let drain = if state == Some(TrustState::Quarantined) {
        capacity_reports.set_center_draining(&capacity_worker_id, true);
        true
    } else if state.is_none() {
        capacity_reports.clear(&capacity_worker_id);
        false
    } else if let Some(mut capacities) =
        capacity_reports.after_trust_check(&capacity_worker_id, observed_drain)
    {
        // Publish the DB-confirmed release and the fresh offer together.
        capacities.lift_center_draining(&capacity_worker_id);
        if let Some(report) = capacity_report {
            capacities.report(
                &capacity_worker_id,
                report,
                capacity_kinds,
                capacity_trusted,
                now,
            );
        } else {
            capacities.clear(&capacity_worker_id);
        }
        false
    } else {
        // A newer quarantine took precedence over this heartbeat.
        true
    };
    if state.is_none() || drain {
        edge.p2p.remove(&worker_id_p2p);
    } else {
        edge.p2p
            .record_heartbeat(&worker_id_p2p, p2p_src_ip, &p2p_status, &[], now);
    }
    // D37 §4 / Audit HIGH #2: P2P peer lists are handed out ONLY with dispatched
    // ClaimAssignments, never on heartbeat prewarm_packs (prevents IP harvesting
    // and avoids blocking Tokio async threads on Scheduler mutex lookups).
    let prewarm_cap = if supports_extended_prewarm(prewarm_client_version.as_deref()) {
        MAX_PREWARM_PACKS
    } else {
        LEGACY_MAX_PREWARM_PACKS
    };
    let prewarm = &edge.prewarm[..edge.prewarm.len().min(prewarm_cap)];
    let mut response = message(&heartbeat_answer(
        // The only thing a node learns about its standing.
        drain,
        state.is_none(),
        advice,
        prewarm,
        min_trust_root_version,
        trust_root_base_url,
    ))?;
    response.headers_mut().insert(
        header::HeaderName::from_static(HEADER_ACCEPT_KPROOF_ENCODING),
        HeaderValue::from_static(ACCEPT_KPROOF_ENCODINGS_VALUE),
    );
    response.headers_mut().insert(
        header::HeaderName::from_static(HEADER_ACCEPT_CAPACITY_REPORT),
        HeaderValue::from_static(ACCEPT_CAPACITY_REPORT_VALUE),
    );
    Ok(response)
}

// ------------------------------------------------------------------- claim

async fn claim(
    State(edge): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, EdgeError> {
    let caller = edge.admit(peer, &headers, edge.config.auth_ttl).await?;
    let request: ClaimRequest = edge
        .receive(&caller, body, |m: &ClaimRequest| &m.worker_id)
        .await?;
    if caller.identity.trusted {
        edge.metrics
            .node_toolchains(&caller.identity.worker_id, Some(&request.toolchains));
    }
    let started = Instant::now();
    let until = started + Duration::from_secs(u64::from(request.wait_secs.max(1)));
    let (store, worker_id) = (edge.store.clone(), caller.identity.worker_id.clone());
    let capacity_reports = edge.metrics.capacity_reports();
    let member_id = caller.identity.member_id.clone();
    let central = edge.is_central(&caller.identity);
    let (record, active, invalid, pending_certs, pending_certs_cap, faulty, slots) =
        blocking(&edge.reads, move || {
            let now = now_ms();
            let record = store.worker(&worker_id)?.ok_or(StoreError::UnknownWorker)?;
            let (capacity, blocked) = capacity_reports.for_claim(&worker_id, now);
            let since = now.saturating_sub(INVALID_CERTIFICATE_WINDOW_MS);
            let invalid = store.invalid_certificates(&member_id, since)?;
            let pending_certs = store.pending_certificates(&member_id)?;
            let since = now.saturating_sub(FAULT_WINDOW_MS);
            // Wave 12 RT-1: pass `min_faults = 1` (0 extra SQL on the 99% clean path where
            // `total_faults == 0`; indexed ~5.8 us covering scan only when `faults >= 1`) so
            // ANY recent countable fault immediately revokes W8 adaptive `cap > 4` expansion
            // without triggering D33 below `MIN_FAULTS = 5`.
            let fault_status = store.member_fault_status(&member_id, since, 1)?;
            let faulty = fault_status.unconfirmed_timeouts >= MAX_UNCONFIRMED_TIMEOUTS
                || fault_status
                    .faults
                    .is_some_and(|recent| fault_rate_exceeded(recent.runs, recent.faults));
            let has_recent_faults = fault_status.faults.is_some_and(|recent| recent.faults > 0);
            let active = store.active_leases(&worker_id, now)?;
            let cpu_slots = u32::from(record.profile.cpu_logical_cores.clamp(1, MAX_ACTIVE_LEASES));
            let slots = if blocked {
                0
            } else {
                capacity.map_or(cpu_slots, |capacity| {
                    let effective = cpu_slots.min(u32::from(capacity.report.effective_slots));
                    // The worker report is a snapshot. Discount leases acquired
                    // after that snapshot, then use the remaining reported offer
                    // as the center-side safety ceiling. This prevents a paused,
                    // draining, or memory-starved worker from receiving a new
                    // lease while retaining the independent CPU ceiling.
                    let newly_active =
                        u64::from(active).saturating_sub(u64::from(capacity.report.active_slots));
                    let available = if capacity.report.capacity_reason != "ok" {
                        0
                    } else {
                        u64::from(capacity.report.available_slots).saturating_sub(newly_active)
                    };
                    effective.min(
                        u64::from(active)
                            .saturating_add(available)
                            .min(u64::from(u32::MAX)) as u32,
                    )
                })
            };
            let in_slow_or_cooldown =
                invalid > 0 || faulty || fault_status.unconfirmed_timeouts > 0 || has_recent_faults;
            // Zero-overhead fast path: 99%+ of claims have `pending_certs < 4` (or are
            // central/small/cooldown) and run 0 extra SQLite queries. Only clean multi-slot
            // untrusted donors reaching the base cap of 4 pay the indexed 24h check (<20 us).
            let pending_certs_cap = if !central
                && pending_certs >= BASE_MAX_PENDING_CERTS
                && !in_slow_or_cooldown
                && slots >= ADAPTIVE_MIN_SLOTS
            {
                let donor_since = now.saturating_sub(ADAPTIVE_DONOR_WINDOW_MS);
                let invalid_24h = store.invalid_certificates(&member_id, donor_since)?;
                let has_min_verified_24h = if invalid_24h == 0 {
                    store.has_verified_accepted_certificates(
                        &member_id,
                        donor_since,
                        ADAPTIVE_MIN_VERIFIED_ACCEPTED,
                    )?
                } else {
                    false
                };
                pending_certificates_cap(
                    slots,
                    invalid_24h,
                    has_min_verified_24h,
                    in_slow_or_cooldown,
                )
            } else {
                BASE_MAX_PENDING_CERTS
            };
            Ok((
                record,
                active,
                invalid,
                pending_certs,
                pending_certs_cap,
                faulty,
                slots,
            ))
        })
        .await?;
    if record.trust_state == TrustState::Quarantined {
        edge.p2p.remove(&caller.identity.worker_id);
        return Err(EdgeError::QUARANTINED);
    }
    if central && invalid >= MAX_INVALID_CERTIFICATES {
        tracing::error!(
            member_id = %caller.identity.member_id,
            invalid,
            "central member exceeded invalid certificate threshold; keeping formal claims enabled"
        );
    }
    let invalid_limit = !central && invalid >= MAX_INVALID_CERTIFICATES;
    let pending_limit = !central && pending_certs >= pending_certs_cap;
    let fault_limit = !central && faulty;
    let eligible = caller.identity.trusted && !invalid_limit && !fault_limit;
    let formal = eligible && !pending_limit;
    let limits = [
        // The center spends minutes on each certificate, valid or not. Central
        // machines are never auto-locked out of formal claims (see alert above).
        (FormalLimit::Certificates, invalid_limit || pending_limit),
        // The center keeps its own machines in order, and their results are final.
        (FormalLimit::Faults, fault_limit),
    ];
    for (reason, limited) in limits {
        let member_id = &caller.identity.member_id;
        if caller.identity.trusted && edge.metrics.formal_limit(reason, member_id, limited) {
            tracing::warn!(%member_id, ?reason, "a member gets no formal jobs for a while");
        }
    }
    let profile = record.profile;
    if profile.memory_tier != request.memory_tier {
        // The next heartbeat brings the new profile.
        return Err(EdgeError::busy(5));
    }
    // The validated profile only bounds a future idle offer. The scheduler
    // narrows this ceiling with observed Whole probes for Split placement.
    let idle_cap_mb = profile
        .sandbox_cap_ram_mb
        .min(profile.memory_tier.sandbox_ram_mb());
    let memory_cap_mb = memory_cap_mb(&profile, request.free_ram_mb);
    // Capability negotiation only. Authentication and lane permissions still
    // apply even for workers that explicitly opt in.
    let private_packs = headers
        .get_all(HEADER_PRIVATE_PACKS)
        .iter()
        .map(HeaderValue::as_bytes)
        .eq([PRIVATE_PACKS_R2_GET_V1.as_bytes()]);
    let memory_class = headers.get(HEADER_MEMORY_CLASS).and_then(|value| {
        [MemoryClass::Split, MemoryClass::Whole]
            .into_iter()
            .find(|class| value == class.header())
    });
    // A whole-only probe follows a short split poll or a drain. Do not leave
    // the node idle for a full long poll if the queue contains only light work.
    let until = if memory_class == Some(MemoryClass::Whole) {
        until.min(Instant::now() + Duration::from_secs(1))
    } else {
        until
    };
    let (filters, formal_lane) =
        edge.filters(&caller, &request, formal, memory_cap_mb, private_packs);
    let has_room = active < slots && memory_cap_mb >= MIN_MEMORY_CAP_MB;
    let recheck = has_room && eligible && pending_limit && formal_lane;
    let end_wait = || async {
        let mut shutdown = edge.shutdown.clone();
        tokio::select! {
            biased;
            () = stopped(&mut shutdown) => {}
            () = tokio::time::sleep_until(until) => {}
            () = edge.pending_slot(&caller.identity, pending_certs_cap, started, until), if recheck => {}
        }
    };
    if !has_room || filters.is_empty() {
        // A formal-only poll at the cap has no place in the dispatch queue.
        end_wait().await;
        return Ok(no_content());
    }
    let demand = Arc::new(Demand {
        memory_class,
        trusted: central,
        worker_id: caller.identity.worker_id.clone(),
        filters,
        memory_cap_mb,
        idle_cap_mb,
        active_leases: active,
        slots,
    });
    while let Some(offer) = edge.dispatcher.wait(demand.clone(), end_wait()).await {
        // The wait may have been long. This applies to every job alike, so the check
        // reveals nothing about the job. An early return gives the lease back.
        let identity = edge
            .auth
            .verify_within(&caller.token, DISPATCH_IDENTITY_AGE)
            .await?;
        if identity.trusted != caller.identity.trusted {
            return Ok(no_content());
        }
        let prepared = edge.prepare(&offer, profile.clone(), memory_cap_mb).await;
        match prepared {
            // The center is busy, whatever the job.
            Err(error) => {
                offer.postpone(TROUBLE_PAUSE_MS);
                return Err(error);
            }
            Ok(Prepared::Trouble) => {
                offer.trouble(TROUBLE_PAUSE_MS);
                return Err(EdgeError::busy(TROUBLE_PAUSE_MS / 1000));
            }
            Ok(Prepared::Ready(assignment, grants)) => {
                offer.keep();
                edge.metrics.r2_pack_grants.add(grants);
                let mut response = answer(StatusCode::OK, assignment);
                if edge.r2_uploads.is_some() && identity.trusted {
                    response.headers_mut().insert(
                        header::HeaderName::from_static(HEADER_KPROOF_UPLOAD),
                        HeaderValue::from_static(KPROOF_UPLOAD_R2_PUT_V1),
                    );
                }
                response.headers_mut().insert(
                    header::HeaderName::from_static(HEADER_ACCEPT_KPROOF_ENCODING),
                    HeaderValue::from_static(ACCEPT_KPROOF_ENCODINGS_VALUE),
                );
                return Ok(response);
            }
            Ok(Prepared::Refused(refusal)) => edge.refuse(offer, refusal).await?,
        }
    }
    Ok(no_content())
}

enum Prepared {
    Ready(Vec<u8>, u64),
    /// The job can never be handed out.
    Refused(Refusal),
    /// It cannot be read right now.
    Trouble,
}

impl Edge {
    /// A lower count only ends the wait. The next claim checks all limits anew,
    /// including a cap that may have fallen after a rejection. Keep the original
    /// schedule even if an unusable draft makes the same request wait again.
    async fn pending_slot(&self, identity: &Identity, cap: u32, started: Instant, until: Instant) {
        let jitter = Duration::from_millis(u64::from(Sha256::digest(&identity.worker_id)[0]));
        for secs in [1, 3, 7, 15] {
            let at = started + Duration::from_secs(secs) + jitter;
            if at >= until {
                break;
            }
            if at <= Instant::now() {
                continue;
            }
            tokio::time::sleep_until(at).await;
            let (store, member) = (self.store.clone(), identity.member_id.clone());
            let released = self
                .reads
                .try_run(move || {
                    Ok(Instant::now() < until
                        && store.pending_certificates(&member).is_ok_and(|n| n < cap))
                })
                .await;
            if matches!(released, Ok(true)) {
                return;
            }
        }
        std::future::pending().await
    }

    async fn prepare(
        self: &Arc<Self>,
        offer: &Offer,
        profile: WorkerProfile,
        memory_cap_mb: u32,
    ) -> Result<Prepared, EdgeError> {
        let (edge, claimed) = (self.clone(), offer.claimed.clone());
        blocking(&self.reads, move || {
            let lease = &claimed.lease;
            let payload = edge
                .store
                .leased_payload(&lease.lease_ref(), &lease.worker_id, now_ms());
            let payload = match payload {
                // Gone or altered. No other node would fare better.
                Err(StoreError::Corrupt(_)) => {
                    tracing::error!("a stored payload cannot be used");
                    return Ok(Prepared::Refused(Refusal::Fault("payload_unusable".into())));
                }
                Err(error) if is_trouble(&error) => {
                    tracing::error!("a stored payload cannot be read");
                    return Ok(Prepared::Trouble);
                }
                payload => payload?,
            };
            let env_id = &claimed.job.request.environment_id;
            let assembled = match edge.config.environments.get(env_id) {
                Some(environment) => {
                    let dag = payload.request.capability == pmev_scheduler::dag_l2::MODULE_CAPABILITY;
                    let extra_plan = if dag {
                        let driver = edge.dag_driver.as_ref().and_then(|hook| hook.get());
                        let Some(driver) = driver else {
                            return Ok(Prepared::Trouble);
                        };
                        match assign::dag_dependencies(driver, &claimed, &payload, environment) {
                            Ok(deps) => Some(deps),
                            Err(crate::dag_driver::DagDriverError::Store(err)) if is_trouble(&err) => {
                                return Ok(Prepared::Trouble);
                            }
                            Err(_) => return Ok(Prepared::Refused(Refusal::Fault(
                                "dag_dispatch_unavailable".into(),
                            ))),
                        }
                    } else if payload.required_modules.is_empty() {
                        None
                    } else {
                        match edge.extensions.plan(
                            edge.packs.as_deref(), environment, &payload, lease, now_ms(),
                        ) {
                            Ok(Some(plan)) => Some(plan),
                            Err(()) => return Ok(Prepared::Trouble),
                            Ok(None) => {
                                let req = strategy_b::PlanRequest {
                                    store: &edge.store,
                                    environment_id: env_id,
                                    environment,
                                    extension_packs: &environment.extension_packs,
                                    required_modules: &payload.required_modules,
                                    pack_index: edge.packs.as_deref(),
                                    catalog: edge.module_catalog.as_deref(),
                                    policy: ArtifactFetchPolicy::default(),
                                    // D20 / D38 §2-3 / Audit HIGH #4: keep source-compile disabled
                                    // on live relocated packs until worker-side relocation + full D7
                                    // triad verification and fallback-to-pack download are wired.
                                    allow_source_compile: false,
                                };
                                match strategy_b::plan_dependencies(&req, |key| {
                                    edge.scheduler.worker_has_key(&lease.worker_id, key)
                                }) {
                                    Ok(plan) => Some(plan),
                                    Err(strategy_b::StrategyBError::DependencyUnavailable(_)) => {
                                        return Ok(Prepared::Refused(Refusal::Fault(
                                            "dependency_unavailable".into(),
                                        )));
                                    }
                                    Err(strategy_b::StrategyBError::ManifestsPending(_)) => {
                                        tracing::warn!(
                                            environment = %env_id,
                                            "base pack manifests not yet loaded; postponing job with required_modules"
                                        );
                                        return Ok(Prepared::Trouble);
                                    }
                                    Err(strategy_b::StrategyBError::Store(_)) => {
                                        tracing::error!("strategy-b module lookup failed");
                                        return Ok(Prepared::Trouble);
                                    }
                                }
                            }
                        }
                    };
                    // A newly configured private pack might still be loading
                    // or undergoing trust-root rotation. Wait at the source
                    // instead of charging repeated download faults to workers.
                    if let Some(storage) = &edge.config.r2 {
                        let mut required = environment.base_packs.iter().chain(
                            extra_plan.iter().flat_map(|plan| plan.precompiled_modules.iter().map(|module| &module.pack))
                        );
                        if required.any(|pack| storage.is_private(pack)
                            && edge.packs.as_ref().and_then(|index| index.manifest(&pack.bao_root)).is_none())
                        {
                            return Err(EdgeError::busy(TROUBLE_PAUSE_MS / 1000));
                        }
                    }
                    let lane = &claimed.job.lane_id;
                    let handle = edge.handles.seal(lane, &lease.request_id, lease.epoch);
                    // The same input would panic for every node.
                    catch_unwind(AssertUnwindSafe(|| {
                        let mut assignment = build_assignment_with_dependencies(
                            &claimed,
                            handle,
                            &payload,
                            environment,
                            &profile,
                            memory_cap_mb,
                            extra_plan,
                        )?;
                        edge.p2p.enrich_dependency_plan(
                            &lease.worker_id,
                            &mut assignment.dependency_plan,
                            now_ms(),
                            |worker, key| edge.scheduler.worker_has_key(worker, key),
                        );
                        let grants = match &edge.config.r2 {
                            None => 0,
                            Some(r2) => r2.grant(&mut assignment.dependency_plan)
                                .map_err(|_| Refusal::Fault("r2_pack_configuration".into()))?,
                        };
                        assignment
                            .encode()
                            .map(|bytes| (bytes, grants))
                            .map_err(|_| Refusal::Fault("assignment_not_encodable".into()))
                    }))
                    .unwrap_or_else(|_| Err(Refusal::Fault("assignment_failed".into())))
                }
                None => Err(Refusal::Fault("environment_not_configured".into())),
            };
            // A large closure can outlive the reservation during assembly.
            if payload.request.capability == pmev_scheduler::dag_l2::MODULE_CAPABILITY
                && assembled.is_ok()
            {
                edge.store.leased_payload(&lease.lease_ref(), &lease.worker_id, now_ms())?;
            }
            Ok(assembled.map_or_else(Prepared::Refused, |(bytes, count)| Prepared::Ready(bytes, count)))
        })
        .await
    }

    /// End a job that cannot be handed out.
    async fn refuse(&self, offer: Offer, refusal: Refusal) -> Result<(), EdgeError> {
        let store = self.store.clone();
        let lease = offer.claimed.lease.clone();
        // Submitting would count as a result of the node, which has not seen the job.
        let refusal = match refusal {
            Refusal::Rejected(detail) if offer.claimed.job.schedule.canary_kind.is_some() => {
                Refusal::Fault(detail)
            }
            refusal => refusal,
        };
        tracing::warn!(lane = %offer.claimed.job.lane_id, "a job was not offered and is settled");
        let settled = blocking(&self.writes, move || {
            let (reference, worker_id) = (lease.lease_ref(), lease.worker_id);
            let now = now_ms();
            Ok(match refusal {
                Refusal::Fault(detail) => store.abandon(
                    &reference,
                    &worker_id,
                    FailureClass::Environment,
                    &sanitize_detail(&detail).unwrap_or_default(),
                    now,
                )?,
                // The center itself found the violation, which is confirmation enough.
                Refusal::Rejected(detail) => {
                    let detail = sanitize_detail(&detail).unwrap_or_default();
                    store.reject(&reference, &worker_id, &detail, now)?
                }
            })
        })
        .await;
        let request_id = offer.claimed.job.request.request_id.clone();
        match settled {
            Ok(outcome) => {
                offer.keep();
                self.announce(&request_id, &outcome);
                Ok(())
            }
            Err(error) => {
                offer.postpone(TROUBLE_PAUSE_MS);
                Err(error)
            }
        }
    }
}

// -------------------------------------------------- start, renew and decline

async fn start(
    State(edge): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, EdgeError> {
    let caller = edge.admit(peer, &headers, Duration::ZERO).await?;
    let request: StartRequest = edge
        .receive(&caller, body, |m: &StartRequest| &m.worker_id)
        .await?;
    let shared = edge.clone();
    let expires_at_ms = blocking(&edge.writes, move || {
        let lease = shared.resolve(&request.lease)?;
        let expires = shared
            .store
            .start(&lease, &request.worker_id, RUN_TTL_MS, now_ms())?;
        shared.extensions.renew(&lease.lease_id, expires);
        Ok(expires)
    })
    .await?;
    message(&StartResponse {
        protocol_version: EDGE_PROTOCOL_VERSION,
        expires_at_ms,
    })
}

async fn renew(
    State(edge): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, EdgeError> {
    let caller = edge.admit(peer, &headers, edge.config.auth_ttl).await?;
    let request: RenewRequest = edge
        .receive(&caller, body, |m: &RenewRequest| &m.worker_id)
        .await?;
    let shared = edge.clone();
    let (expires_at_ms, cancel) = blocking(&edge.writes, move || {
        let lease = shared.resolve(&request.lease)?;
        shared.extend(&lease, &request.worker_id, now_ms())
    })
    .await?;
    message(&RenewResponse {
        protocol_version: EDGE_PROTOCOL_VERSION,
        expires_at_ms,
        cancel,
    })
}

async fn decline(
    State(edge): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, EdgeError> {
    let caller = edge.admit(peer, &headers, edge.config.auth_ttl).await?;
    let request: DeclineRequest = edge
        .receive(&caller, body, |m: &DeclineRequest| &m.worker_id)
        .await?;
    let retry_after_ms = match request.reason {
        DeclineReason::ShuttingDown => Some(0),
        DeclineReason::HostBusy => Some(60_000),
        DeclineReason::InsufficientMemory | DeclineReason::InsufficientDisk => Some(300_000),
        DeclineReason::DependencyUnavailable => Some(600_000),
        DeclineReason::UnsupportedEnvironment => None,
    };
    let shared = edge.clone();
    blocking(&edge.writes, move || {
        let lease = shared.resolve(&request.lease)?;
        Ok(shared
            .store
            .decline(&lease, &request.worker_id, retry_after_ms, now_ms())?)
    })
    .await?;
    edge.wake.notify_waiters();
    Ok(no_content())
}

// ----------------------------------------------------------- submit-result

/// Report for the store. `payload` is absent when only a recorded answer is wanted;
/// the report is not stored then. `resource` decides what follows a report of too
/// little memory.
fn worker_report(
    result: &EdgeResult,
    payload: Option<&LeanPayload>,
    resource: impl FnOnce(&OomReport) -> Result<WorkerReport, EdgeError>,
) -> Result<WorkerReport, EdgeError> {
    let clean = |text: &Option<String>| text.as_deref().and_then(sanitize_detail);
    Ok(match result {
        EdgeResult::Failed(r) => {
            // Positions refer to the assembled source; the submitter knows only his own.
            let guarded = payload.and_then(|p| guard(&GuardInput::from_payload(p)).ok());
            let text = match guarded {
                Some(guarded) => guarded.remap_diagnostic(&r.diagnostics),
                None => r.diagnostics.clone(),
            };
            WorkerReport::Failed {
                detail: sanitize_detail(&text).unwrap_or_else(|| "compilation failed".into()),
                confirmations: FAILURE_CONFIRMATIONS,
            }
        }
        EdgeResult::OomExceededTier(r) => resource(r)?,
        EdgeResult::InfraFault(r) => WorkerReport::InfraFault {
            failure_class: r.failure_class,
            detail: clean(&r.detail),
        },
        EdgeResult::DraftPassed(r) => WorkerReport::DraftPassed {
            detail: clean(&r.diagnostics),
        },
        EdgeResult::KproofUploaded(r) => WorkerReport::KproofUploaded {
            sha256: r.kproof_sha256.clone(),
            size_bytes: r.kproof_size_bytes,
        },
        // No job asks for it.
        EdgeResult::QuorumReceipt(_) => return Err(EdgeError::INVALID),
    })
}

/// One upload per node at a time, and a few per member.
struct UploadSlot<'a> {
    edge: &'a Edge,
    worker_id: &'a str,
}

impl<'a> UploadSlot<'a> {
    fn take(edge: &'a Edge, identity: &'a Identity) -> Option<Self> {
        let worker_id = &identity.worker_id;
        let member = identity.member_id.to_ascii_lowercase();
        let mut uploading = edge
            .uploading
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let others = uploading.values().filter(|of| **of == member).count();
        if uploading.contains_key(worker_id) || others >= MAX_MEMBER_UPLOADS {
            return None;
        }
        uploading.insert(worker_id.clone(), member);
        Some(Self { edge, worker_id })
    }
}

impl Drop for UploadSlot<'_> {
    fn drop(&mut self) {
        self.edge
            .uploading
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(self.worker_id);
    }
}

/// Take one chunk of a large certificate, or tell which are missing.
async fn kproof_chunk(
    State(edge): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, EdgeError> {
    // The identity is confirmed afresh when the result is submitted.
    let caller = edge.admit(peer, &headers, edge.config.auth_ttl).await?;
    let (meta, upload) = Upload::open(&headers, body, edge.config.upload_timeouts).await?;
    let (request, lease, mut missing) = match edge.check_chunk(&caller, &meta).await {
        Ok(checked) => checked,
        Err(error) => {
            upload.discard().await;
            return Err(error);
        }
    };
    match request.chunk {
        None => {
            upload.receive(Vec::new(), &edge.staging).await?;
        }
        Some(chunk) => {
            let Some(size) = request.kproof.chunk_len(chunk.index) else {
                upload.discard().await;
                return Err(EdgeError::INVALID);
            };
            let spec = PartSpec::chunk(&chunk.sha256, size);
            let part = edge
                .receive_part(&caller, &request.lease, upload, spec)
                .await?;
            let shared = edge.clone();
            missing = blocking(&edge.writes, move || {
                let (kproof, now) = (&request.kproof, now_ms());
                let missing = shared
                    .chunks
                    .put(&lease.lease_id, kproof, chunk.index, part, now)?;
                shared.extend(&lease, &request.worker_id, now)?;
                Ok(missing)
            })
            .await?;
        }
    }
    message(&KproofChunkResponse {
        protocol_version: EDGE_PROTOCOL_VERSION,
        missing,
    })
}

async fn submit_result(
    State(edge): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, EdgeError> {
    let caller = edge.admit(peer, &headers, Duration::ZERO).await?;
    let (meta, upload) = Upload::open(&headers, body, edge.config.upload_timeouts).await?;
    let (request, checked) = match edge.check_submission(&caller, &meta).await {
        Ok(checked) => checked,
        Err(error) => {
            upload.discard().await;
            return Err(error);
        }
    };
    let reply = match checked {
        Checked::Known(reply) => {
            upload.discard().await;
            reply
        }
        Checked::New(pending) => {
            let vault_hold = edge.receive_attachments(&caller, &request, upload).await?;
            edge.commit_submission(*pending, vault_hold).await?
        }
    };
    submit_response(reply)
}

fn submit_response(reply: SubmitReply) -> Result<Response, EdgeError> {
    let disposition = reply.outcome.disposition();
    message(&SubmitResultResponse {
        protocol_version: EDGE_PROTOCOL_VERSION,
        disposition,
        retain_kproof_until_ms: None,
    })
}

pub(super) struct PendingSubmission {
    lease: LeaseRef,
    message: SubmitResultRequest,
    digest: String,
    payload: LeanPayload,
    central: bool,
}

enum Checked {
    /// Recorded before; the answer is repeated.
    Known(SubmitReply),
    New(Box<PendingSubmission>),
}

impl Edge {
    /// One commit, replay and review path for both attachment transports.
    /// Computes side-effecting failure/resource reports only after attachments
    /// are received, commits `center_confirms` atomically with `store.submit`,
    /// applies scheduler budget/hold-back mutations only on a committed
    /// non-replayed submission, and deletes any newly stored unused Vault file
    /// if commit fails.
    async fn commit_submission(
        self: &Arc<Self>,
        pending: PendingSubmission,
        vault_hold: Option<VaultHold>,
    ) -> Result<SubmitReply, EdgeError> {
        let shared = self.clone();
        let request_id = pending.lease.request_id.clone();
        let reply = blocking(&self.writes, move || {
            let cleanup = |hold: Option<VaultHold>| {
                if let Some(hold) = hold {
                    let sha256 = hold.into_sha256();
                    let _ = shared
                        .vault
                        .remove_if_unused(&sha256, || shared.store.certificate_is_needed(&sha256));
                }
            };
            let mut resource_effect: Option<ResourceReportEffect> = None;
            let report =
                match worker_report(&pending.message.result, Some(&pending.payload), |oom| {
                    let held = shared.store.find_lease(&pending.lease.lease_id)?;
                    let held = held.ok_or(EdgeError::STALE)?;
                    let (worker_report, effect) = shared.scheduler.prepare_resource_report(
                        &held,
                        &pending.message.worker_id,
                        pending.central,
                        oom,
                    )?;
                    resource_effect = Some(effect);
                    Ok(worker_report)
                }) {
                    Ok(report) => report,
                    Err(error) => {
                        cleanup(vault_hold);
                        return Err(error);
                    }
                };
            let confirm_failure_at_center =
                if matches!(report, WorkerReport::Failed { .. }) && !pending.central {
                    match shared.should_ask_center(&pending.lease) {
                        Ok(ask) => ask,
                        Err(error) => {
                            cleanup(vault_hold);
                            return Err(error);
                        }
                    }
                } else {
                    false
                };
            if !pending.central
                && matches!(
                    report,
                    WorkerReport::InfraFault {
                        failure_class: FailureClass::ResourceLimit,
                        ..
                    }
                )
            {
                let held = shared
                    .store
                    .find_lease(&pending.lease.lease_id)?
                    .ok_or(EdgeError::STALE)?;
                resource_effect = Some(shared.scheduler.prefer_center_once(&held));
            }
            let lease_id = pending.lease.lease_id.clone();
            let submission = Submission {
                lease: pending.lease,
                worker_id: pending.message.worker_id,
                digest: pending.digest,
                report,
            };
            match shared.store.submit_with_center_confirmation(
                submission,
                confirm_failure_at_center,
                now_ms(),
            ) {
                Ok(reply) => {
                    if !reply.replayed {
                        if let Some(effect) = resource_effect {
                            shared.scheduler.commit_resource_report(effect);
                        }
                    }
                    shared.chunks.forget(&lease_id);
                    drop(vault_hold);
                    Ok(reply)
                }
                Err(error) => {
                    cleanup(vault_hold);
                    Err(error.into())
                }
            }
        })
        .await?;
        if !reply.replayed {
            self.announce(&request_id, &reply.outcome);
            self.judge.notify_one();
        }
        Ok(reply)
    }

    /// Renew a started or unstarted lease and tell whether it is about to end anyway.
    /// During an upload in chunks only new chunks keep it, see decision D36.
    fn extend(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        now: u64,
    ) -> Result<(u64, bool), EdgeError> {
        let left = self.chunks.time_left_ms(&lease.lease_id, now);
        let ttl = left.map_or(RUN_TTL_MS, |left| left.min(RUN_TTL_MS));
        if ttl == 0 {
            return Err(EdgeError::STALE);
        }
        let expires = self.store.renew(lease, worker_id, ttl, now)?;
        self.extensions.renew(&lease.lease_id, expires);
        // The store caps the total time. Close to the cap, another renewal is no use.
        let cancel = expires < now + ttl.min(u64::from(RENEW_INTERVAL_SECS) * 1000);
        Ok((expires, cancel))
    }

    /// Check the sender of a chunk and make room for the upload.
    async fn check_chunk(
        self: &Arc<Self>,
        caller: &Caller,
        meta: &[u8],
    ) -> Result<(KproofChunkRequest, LeaseRef, Vec<u32>), EdgeError> {
        let request = KproofChunkRequest::decode(meta)?;
        if request.worker_id != caller.identity.worker_id || !caller.identity.trusted {
            return Err(EdgeError::UNAUTHORIZED);
        }
        let member = caller.identity.member_id.to_ascii_lowercase();
        let edge = self.clone();
        blocking(&self.writes, move || {
            let lease = edge.resolve(&request.lease)?;
            let payload = edge
                .store
                .leased_payload(&lease, &request.worker_id, now_ms())?;
            let result = EdgeResult::KproofUploaded(request.kproof.clone());
            if !result.fits_capability(&payload.request.capability) {
                return Err(EdgeError::INVALID);
            }
            edge.check_size(&result)?;
            if !may_upload(&edge.store, &lease.lease_id)? {
                // It may also have ended since the check above.
                edge.store
                    .leased_payload(&lease, &request.worker_id, now_ms())?;
                return Err(StoreError::NotStarted.into());
            }
            let (worker_id, now) = (&request.worker_id, now_ms());
            let sender = Sender {
                worker_id: worker_id.clone(),
                member_id: member,
            };
            let missing =
                edge.chunks
                    .begin(&lease.lease_id, sender, &request.kproof, now, |id| {
                        may_upload(&edge.store, id).unwrap_or(true)
                    })?;
            // Only the first size announced for a lease counts.
            let size = request.kproof.encoded_size_bytes;
            let more_ms = size.saturating_mul(1000).div_ceil(UPLOAD_BYTES_PER_SEC);
            edge.store
                .extend_for_upload(&lease, worker_id, more_ms, now)?;
            edge.extend(&lease, worker_id, now)?;
            Ok((request, lease, missing))
        })
        .await
    }

    /// Everything that can be decided before the attachments arrive, without
    /// mutating the store, vault, or scheduler. Unstarted (`Claimed`) leases are
    /// rejected immediately with `409 not_started`.
    async fn check_submission(
        self: &Arc<Self>,
        caller: &Caller,
        meta: &[u8],
    ) -> Result<(SubmitResultRequest, Checked), EdgeError> {
        let request = SubmitResultRequest::decode(meta)?;
        if request.worker_id != caller.identity.worker_id {
            return Err(EdgeError::UNAUTHORIZED);
        }
        let trusted = caller.identity.trusted;
        let central = self.is_central(&caller.identity);
        let (edge, message) = (self.clone(), request.clone());
        let checked = blocking(&self.writes, move || {
            let lease = edge.resolve(&message.lease)?;
            let digest = sha256_hex(&message.encode()?);
            // Both calls use one time: a lease that is over for the first cannot be
            // alive for the second, which would record a result without attachments.
            let now = now_ms();
            match edge.store.started_payload(&lease, &message.worker_id, now) {
                Ok(payload) => {
                    let capability = &payload.request.capability;
                    if !message.result.fits_capability(capability)
                        || matches!(message.result, EdgeResult::QuorumReceipt(_))
                    {
                        return Err(EdgeError::INVALID);
                    }
                    if capability != DRAFT_CAPABILITY && !trusted {
                        return Err(EdgeError::UNAUTHORIZED);
                    }
                    edge.check_size(&message.result)?;
                    Ok(Checked::New(Box::new(PendingSubmission {
                        lease,
                        message,
                        digest,
                        payload,
                        central,
                    })))
                }
                Err(StoreError::StaleLease(_)) => {
                    let report = worker_report(&message.result, None, |_| {
                        // Only the digest of a repeated result is looked at.
                        Ok(WorkerReport::OomExceededTier {
                            detail: String::new(),
                            next: ResourceDecision::Finish,
                            exclude_member: false,
                            state: "none".into(),
                        })
                    })?;
                    let submission = Submission {
                        lease,
                        worker_id: message.worker_id,
                        digest,
                        report,
                    };
                    Ok(Checked::Known(edge.store.submit(submission, now)?))
                }
                Err(error) => Err(error.into()),
            }
        })
        .await?;
        Ok((request, checked))
    }

    fn check_size(&self, result: &EdgeResult) -> Result<(), EdgeError> {
        match result {
            EdgeResult::KproofUploaded(report)
                if report.kproof_size_bytes > self.config.max_kproof_bytes =>
            {
                Err(EdgeError::TOO_LARGE)
            }
            _ => Ok(()),
        }
    }

    /// Two members may agree on the failure of a good proof. While a machine of the center
    /// can try it, only that one decides, see decision D41. Read-only check; the DB flag
    /// is applied atomically inside [`Store::submit_with_center_confirmation`].
    fn should_ask_center(&self, lease: &LeaseRef) -> Result<bool, EdgeError> {
        let held = self.store.find_lease(&lease.lease_id)?;
        let Some(held) = held.filter(|held| !held.canary) else {
            return Ok(false);
        };
        let Some(job) = self.store.job(&held.lane_id, &lease.request_id)? else {
            return Ok(false);
        };
        let environment = &job.request.environment_id;
        Ok(self
            .scheduler
            .center_can_run(environment, job.schedule.min_memory_tier))
    }

    /// Receive what the result announces and keep it. The files are in place before the
    /// result is recorded, so a waiting job always has its certificate.
    async fn receive_attachments(
        self: &Arc<Self>,
        caller: &Caller,
        request: &SubmitResultRequest,
        upload: Upload,
    ) -> Result<Option<VaultHold>, EdgeError> {
        let EdgeResult::KproofUploaded(report) = &request.result else {
            upload.receive(Vec::new(), &self.staging).await?;
            return Ok(None);
        };
        let part = if report.is_chunked() {
            upload.receive(Vec::new(), &self.staging).await?;
            let edge = self.clone();
            let (lease_id, report) = (request.lease.lease_id.clone(), report.clone());
            blocking(&self.joins, move || {
                edge.chunks.assemble(&lease_id, &report, &edge.staging)
            })
            .await?
        } else {
            self.receive_part(caller, &request.lease, upload, PartSpec::kproof(report))
                .await?
        };
        self.keep_certificate(part, report).await.map(Some)
    }

    async fn keep_certificate(
        &self,
        part: StoredPart,
        report: &pmev_contract::edge_v2::KproofReport,
    ) -> Result<VaultHold, EdgeError> {
        let limit = self.config.max_kproof_bytes;
        let (vault, report) = (self.vault.clone(), report.clone());
        blocking(&self.writes, move || {
            let head = &part.head[..part.head.len().min(KPROOF_HEADER_BYTES)];
            inspect_kproof_header(head, report.kproof_size_bytes, limit)
                .map_err(|_| EdgeError::INVALID)?;
            vault
                .keep_guarded(part, &report.kproof_sha256)
                .map_err(|error| {
                    tracing::error!(kind = ?error.kind(), "cannot keep an attachment");
                    EdgeError::busy(30)
                })
        })
        .await
    }

    /// Receive one large part. A node sends one at a time.
    async fn receive_part(
        &self,
        caller: &Caller,
        lease: &LeaseRef,
        upload: Upload,
        spec: PartSpec,
    ) -> Result<StoredPart, EdgeError> {
        let slot = UploadSlot::take(self, &caller.identity);
        let permit = match &slot {
            Some(_) => timeout(SLOT_WAIT, self.uploads.acquire()).await.ok(),
            None => None,
        };
        if permit.is_none() {
            upload.discard().await;
            if slot.is_some() {
                // The node could not help it, so it is no stall.
                self.chunks.excuse(&lease.lease_id, now_ms());
            }
            return Err(EdgeError::busy(5));
        }
        let mut parts = upload.receive(vec![spec], &self.staging).await?;
        parts.pop().ok_or(EdgeError::INVALID)
    }
}

#[cfg(test)]
mod adaptive_cap_tests {
    use super::{pending_certificates_cap, ADAPTIVE_MAX_PENDING_CERTS, BASE_MAX_PENDING_CERTS};

    #[test]
    fn adaptive_pending_cert_cap_covers_all_four_quadrants() {
        // Q1: Brand-new Sybil (even claiming 32/44 cores) stays pinned at 4 until >=10 verified.
        assert_eq!(
            pending_certificates_cap(16, 0, false, false),
            BASE_MAX_PENDING_CERTS
        );
        assert_eq!(
            pending_certificates_cap(4, 0, false, false),
            BASE_MAX_PENDING_CERTS
        );

        // Q2: Proven clean multi-slot donors scale `clamp(slots * 2, 4, 16)`; small (<4) stay at 4.
        assert_eq!(
            pending_certificates_cap(1, 0, true, false),
            BASE_MAX_PENDING_CERTS
        );
        assert_eq!(
            pending_certificates_cap(2, 0, true, false),
            BASE_MAX_PENDING_CERTS
        );
        assert_eq!(
            pending_certificates_cap(3, 0, true, false),
            BASE_MAX_PENDING_CERTS
        );
        assert_eq!(pending_certificates_cap(4, 0, true, false), 8);
        assert_eq!(pending_certificates_cap(6, 0, true, false), 12);
        assert_eq!(
            pending_certificates_cap(8, 0, true, false),
            ADAPTIVE_MAX_PENDING_CERTS
        );
        assert_eq!(
            pending_certificates_cap(16, 0, true, false),
            ADAPTIVE_MAX_PENDING_CERTS
        );
        assert_eq!(
            pending_certificates_cap(32, 0, true, false),
            ADAPTIVE_MAX_PENDING_CERTS
        );

        // Q3: First-offense circuit-breaker: a single invalid cert in 24h drops straight back to 4.
        assert_eq!(
            pending_certificates_cap(16, 1, true, false),
            BASE_MAX_PENDING_CERTS
        );
        assert_eq!(
            pending_certificates_cap(8, 2, true, false),
            BASE_MAX_PENDING_CERTS
        );

        // Q4: Slow-lane or cooldown member (including `has_recent_faults` RT-1 revocation)
        // never gets expanded cap even with 0 invalid certs in 24h.
        assert_eq!(
            pending_certificates_cap(16, 0, true, true),
            BASE_MAX_PENDING_CERTS
        );
        assert_eq!(
            pending_certificates_cap(8, 0, true, true),
            BASE_MAX_PENDING_CERTS
        );
        assert_eq!(
            pending_certificates_cap(4, 0, true, true),
            BASE_MAX_PENDING_CERTS
        );
    }
}
