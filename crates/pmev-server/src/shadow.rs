//! Shadow run (plan pattern 1, M7 stage 1): a relay in front of the previous
//! verifier that also shows the new one the same submissions and compares verdicts.
//!
//! It runs as its own process, `pmev-shadow`. The Host points `PM_VERIFY_URL` here.
//! Every answer the Host gets is the previous verifier's, byte for byte. Everything
//! about the new verifier happens after that answer was handed over, with bounded
//! memory, and its failure only costs a comparison.
//!
//! Mirrored submissions use the new verifier's own token. The journal holds request
//! ids, HTTP statuses, error codes and verdicts, but no source, detail or credential.

use crate::config::{
    err, existing_directory, validate_origin, ConfigError, ConnectionLimits, Env, Secret,
};
use crate::http_util::{read_body, serve, ApiError, BlockingGate, TokenDigest};
use crate::now_ms;
use axum::body::{Body, Bytes};
use axum::extract::{Request as HttpRequest, State};
use axum::http::{header, HeaderMap, HeaderName, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Router;
use futures_util::future::join_all;
use hmac::{Hmac, Mac};
use pmev_contract::pm_v1::{
    is_valid_identifier, is_valid_worker_id, EnqueueAck, EnqueueStatus, FailureClass, JobState,
    Outcome, Receipt, Request, StatusView, MAX_LEAN_PAYLOAD_BYTES, MAX_RESPONSE_BYTES,
};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot, watch, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;

const SMALL_BODY_BYTES: usize = 64 * 1024;
/// Host pool snapshots have their own read budget (pm-service live/verifiers.rs, D9).
const MAX_PRIMARY_STATS_RESPONSE_BYTES: usize = 1_048_576;
/// The Host gives up after 15 seconds.
const PRIMARY_TIMEOUT: Duration = Duration::from_secs(14);
const CANDIDATE_TIMEOUT: Duration = Duration::from_secs(15);
const MIRROR_RETRIES: [Duration; 2] = [Duration::from_millis(250), Duration::from_secs(1)];
/// Answers being looked at after they were relayed.
const OBSERVERS: usize = 256;
const POLL_BATCH: u32 = 16;
const MAX_POLL_DELAY_MS: u64 = 60_000;
/// A full journal stops recording. Old records are never dropped silently.
const MAX_RECORDS: i64 = 1_000_000;
const LISTED_DIVERGENCES: u32 = 100;
/// Headers of the previous verifier that the Host or an operator may look at.
const RELAYED_HEADERS: [HeaderName; 5] = [
    header::CONTENT_TYPE,
    header::CACHE_CONTROL,
    header::RETRY_AFTER,
    header::WWW_AUTHENTICATE,
    HeaderName::from_static("x-pm-signature-kid"),
];

// ---------------------------------------------------------------- configuration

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

// ---------------------------------------------------------------- comparison

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    Match,
    /// Different for a known reason that does not matter to the Host.
    Expected,
    /// The Host would see another result after the switch.
    Divergence,
    /// One side is missing, so nothing was compared.
    Inconclusive,
}

impl Class {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Match => "match",
            Self::Expected => "expected",
            Self::Divergence => "divergence",
            Self::Inconclusive => "inconclusive",
        }
    }
}

type Finding = (Class, &'static str);

const PASSED: &str = "passed";
const REJECTED: &str = "rejected";

/// What a result means to the Host. Lease, epoch, attempt, key id, detail and the
/// name of the worker differ between two independent verifiers by design.
fn verdict(outcome: Outcome, failure: Option<FailureClass>) -> &'static str {
    match (outcome, failure) {
        (Outcome::Passed, _) => PASSED,
        (Outcome::Failed, _) => REJECTED,
        (Outcome::NotRun, _) => "not_run",
        (Outcome::InfraFault, Some(FailureClass::ResourceLimit)) => "fault:resource_limit",
        (Outcome::InfraFault, Some(FailureClass::Timeout)) => "fault:timeout",
        (Outcome::InfraFault, _) => "fault:environment",
    }
}

fn compare_verdicts(primary: &str, candidate: &str) -> Finding {
    let decided = |verdict: &str| verdict == PASSED || verdict == REJECTED;
    match (decided(primary), decided(candidate)) {
        _ if primary == candidate => (Class::Match, "verdict"),
        // The dangerous direction: the new verifier accepts what the old one refused.
        (true, true) if candidate == PASSED => (Class::Divergence, "candidate_accepts"),
        (true, true) => (Class::Divergence, "candidate_rejects"),
        (true, false) => (Class::Divergence, "candidate_undecided"),
        // Memory, time and machine faults depend on the machine.
        (false, true) => (Class::Expected, "primary_undecided"),
        (false, false) => (Class::Expected, "fault_kind"),
    }
}

/// The strict acceptance meaning of a pair of settled answers. This is kept
/// separate from `Class`, whose values are part of the diagnostic report that
/// existing operators already use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EffectiveCategory {
    SamePassed,
    SameRejected,
    CommonFault,
    SingleSidedNoVerdict,
    DifferentFaults,
    Divergence,
    Incomplete,
    Unknown,
}

impl EffectiveCategory {
    fn as_str(self) -> &'static str {
        match self {
            Self::SamePassed => "effective_same_passed",
            Self::SameRejected => "effective_same_rejected",
            Self::CommonFault => "common_fault",
            Self::SingleSidedNoVerdict => "single_sided_no_verdict",
            Self::DifferentFaults => "different_faults",
            Self::Divergence => "divergence",
            Self::Incomplete => "incomplete",
            Self::Unknown => "unknown",
        }
    }
}

fn is_real_verdict(value: &str) -> bool {
    matches!(value, PASSED | REJECTED)
}

fn is_known_no_verdict(value: &str) -> bool {
    value == "not_run" || value == "exhausted" || value.starts_with("fault:")
}

/// Classify only pairs for which both sides supplied an answer. Missing and
/// interrupted records are represented by `Incomplete` or `Unknown` at the
/// journal/report boundary and never reach this function.
fn effective_category(primary: &str, candidate: &str) -> EffectiveCategory {
    let primary_real = is_real_verdict(primary);
    let candidate_real = is_real_verdict(candidate);
    match (primary_real, candidate_real) {
        (true, true) if primary == candidate && primary == PASSED => EffectiveCategory::SamePassed,
        (true, true) if primary == candidate && primary == REJECTED => {
            EffectiveCategory::SameRejected
        }
        (true, true) => EffectiveCategory::Divergence,
        (false, true) if is_known_no_verdict(primary) => EffectiveCategory::SingleSidedNoVerdict,
        (false, true) => EffectiveCategory::Unknown,
        (true, false) if is_known_no_verdict(candidate) => EffectiveCategory::Divergence,
        (true, false) => EffectiveCategory::Unknown,
        (false, false) if is_known_no_verdict(primary) && is_known_no_verdict(candidate) => {
            if primary == candidate {
                EffectiveCategory::CommonFault
            } else {
                EffectiveCategory::DifferentFaults
            }
        }
        _ => EffectiveCategory::Unknown,
    }
}

/// Reduced answer to a submission.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Reply {
    status: u16,
    /// `enqueued`, `replayed`, or the error code.
    code: String,
    accepted: bool,
}

impl Reply {
    fn read(status: u16, body: &[u8], request_id: Option<&str>) -> Self {
        #[derive(Deserialize)]
        struct Failure {
            error: String,
        }
        let mut reply = Self {
            status,
            code: String::new(),
            accepted: false,
        };
        if matches!(status, 200..=202) {
            // The Host refuses an acknowledgement for another request.
            let ack = serde_json::from_slice::<EnqueueAck>(body)
                .ok()
                .filter(|ack| Some(ack.request_id.as_str()) == request_id);
            reply.accepted = ack.is_some();
            reply.code = match ack.map(|ack| ack.status) {
                Some(EnqueueStatus::Enqueued) => "enqueued",
                Some(EnqueueStatus::Replayed) => "replayed",
                None => "malformed",
            }
            .into();
        } else if let Ok(failure) = serde_json::from_slice::<Failure>(body) {
            // Kept only if it looks like a code, never free text.
            if is_valid_identifier(&failure.error) {
                reply.code = failure.error;
            }
        }
        reply
    }
}

/// `known`: the new verifier has already accepted this request id.
fn compare_replies(
    endpoint: Endpoint,
    primary: &Reply,
    candidate: Option<&Reply>,
    known: bool,
) -> Finding {
    let Some(candidate) = candidate.filter(|reply| reply.status < 500) else {
        return (Class::Inconclusive, "candidate_unavailable");
    };
    if matches!(candidate.status, 401 | 403) {
        return (Class::Inconclusive, "candidate_unauthorized");
    }
    match (primary.accepted, candidate.accepted) {
        (true, true) if primary.code == candidate.code => (Class::Match, "acknowledged"),
        // One side knew the request from before the shadow run or a retry.
        (true, true) => (Class::Expected, "enqueued_or_replayed"),
        // The Host removes the plan as soon as it has the old verdict.
        (true, false) if endpoint == Endpoint::Enqueue && candidate.code == "plan_rejected" => {
            (Class::Inconclusive, "plan_unavailable")
        }
        (true, false) => (Class::Divergence, "candidate_refuses_request"),
        // The conflicting first request may be older than the shadow run.
        (false, true) if primary.status == 409 && !known => {
            (Class::Inconclusive, "unknown_history")
        }
        (false, true) => (Class::Divergence, "candidate_takes_request"),
        (false, false) if primary.status == candidate.status => (Class::Match, "refused"),
        // The Host treats these alike.
        (false, false)
            if matches!(primary.status, 400 | 413 | 422)
                && matches!(candidate.status, 400 | 413 | 422) =>
        {
            (Class::Expected, "error_status")
        }
        (false, false) => (Class::Divergence, "error_status"),
    }
}

/// Check a `/v1/status` answer the way the Host does and reduce it to a verdict.
/// `None` means the job is not settled. The error names the broken rule.
fn read_status(
    body: &[u8],
    keys: &[Secret],
    worker_id: Option<&str>,
    request_sha256: &str,
) -> Result<Option<&'static str>, &'static str> {
    let view: StatusView = serde_json::from_slice(body).map_err(|_| "status_contract")?;
    if fingerprint(&view.request) != request_sha256 {
        return Err("request_binding");
    }
    view.validate().map_err(|_| "status_contract")?;
    match view.state {
        JobState::Queued | JobState::Leased => return Ok(None),
        JobState::Exhausted => return Ok(Some("exhausted")),
        JobState::Completed => {}
    }
    if let Some(draft) = &view.draft_result {
        return Ok(Some(verdict(draft.outcome, draft.failure_class)));
    }
    let signed = view.signed.ok_or("status_contract")?;
    let tag = decode_mac(&signed.mac).ok_or("receipt_signature")?;
    let authentic = keys.iter().any(|key| {
        Hmac::<Sha256>::new_from_slice(key.expose().as_bytes()).is_ok_and(|mut mac| {
            mac.update(b"pm-verifier-v1\n");
            mac.update(signed.payload.as_bytes());
            mac.verify_slice(&tag).is_ok()
        })
    });
    if !authentic {
        return Err("receipt_signature");
    }
    let receipt: Receipt = serde_json::from_str(&signed.payload).map_err(|_| "status_contract")?;
    if worker_id.is_some_and(|expected| receipt.worker_id != expected) {
        return Err("receipt_worker");
    }
    Ok(Some(verdict(receipt.outcome, receipt.failure_class)))
}

fn decode_mac(text: &str) -> Option<[u8; 32]> {
    let digits = text.as_bytes();
    let mut out = [0; 32];
    if digits.len() != 64 {
        return None;
    }
    for (byte, pair) in out.iter_mut().zip(digits.as_chunks::<2>().0) {
        let high = char::from(pair[0]).to_digit(16)?;
        let low = char::from(pair[1]).to_digit(16)?;
        *byte = (high * 16 + low) as u8;
    }
    Some(out)
}

fn hex(digest: impl AsRef<[u8]>) -> String {
    let digits = digest.as_ref().iter().map(|byte| format!("{byte:02x}"));
    digits.collect()
}

/// Identifies a request with all its fields.
fn fingerprint(request: &Request) -> String {
    hex(Sha256::digest(
        serde_json::to_vec(request).unwrap_or_default(),
    ))
}

// ---------------------------------------------------------------- journal

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS submissions (
    id INTEGER PRIMARY KEY,
    lane TEXT NOT NULL,
    request_id TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    primary_status INTEGER NOT NULL,
    primary_code TEXT NOT NULL,
    candidate_status INTEGER,
    candidate_code TEXT,
    class TEXT,
    kind TEXT,
    at_ms INTEGER NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS jobs (
    lane TEXT NOT NULL,
    request_id TEXT NOT NULL,
    request_sha256 TEXT NOT NULL,
    capability TEXT NOT NULL,
    followed INTEGER NOT NULL DEFAULT 0,
    primary_verdict TEXT,
    candidate_verdict TEXT,
    class TEXT,
    kind TEXT,
    effective_category TEXT,
    polls INTEGER NOT NULL DEFAULT 0,
    next_poll_ms INTEGER NOT NULL DEFAULT 0,
    deadline_ms INTEGER NOT NULL,
    at_ms INTEGER NOT NULL,
    PRIMARY KEY (lane, request_id)
) STRICT;
CREATE INDEX IF NOT EXISTS jobs_open ON jobs (lane, next_poll_ms) WHERE class IS NULL;
CREATE TABLE IF NOT EXISTS lost (id INTEGER PRIMARY KEY CHECK (id = 1), count INTEGER NOT NULL) STRICT;
INSERT OR IGNORE INTO lost VALUES (1, 0);
";

type Sql<T> = Result<T, rusqlite::Error>;

fn has_effective_category(conn: &Connection) -> Sql<bool> {
    let mut rows = conn.prepare("PRAGMA table_info(jobs)")?;
    let names = rows
        .query_map([], |row| row.get::<_, String>(1))?
        .collect::<Sql<Vec<_>>>()?;
    Ok(names.iter().any(|name| name == "effective_category"))
}

fn to_i64(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

/// Blocking. One process writes; the report may read at the same time.
struct Journal(Mutex<Connection>);

struct Mirrored {
    request_id: String,
    sha256: String,
    capability: String,
}

struct DueJob {
    request_id: String,
    sha256: String,
    polls: u32,
}

impl Journal {
    fn open(dir: &Path) -> Sql<Self> {
        let conn = Connection::open(dir.join("shadow.db"))?;
        conn.busy_timeout(Duration::from_secs(2))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.execute_batch(SCHEMA)?;
        if !has_effective_category(&conn)? {
            conn.execute("ALTER TABLE jobs ADD COLUMN effective_category TEXT", [])?;
        }
        // Bodies are kept in memory only, so a queue does not survive a restart.
        conn.execute_batch(
            "UPDATE submissions SET class = 'inconclusive', kind = 'interrupted' WHERE class IS NULL;
             UPDATE jobs SET class = 'inconclusive', kind = 'not_mirrored', effective_category = 'incomplete'
             WHERE class IS NULL AND followed = 0;",
        )?;
        Ok(Self(Mutex::new(conn)))
    }

    fn with<T>(&self, work: impl FnOnce(&rusqlite::Transaction<'_>) -> Sql<T>) -> Sql<T> {
        let mut conn = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let tx = conn.transaction()?;
        let value = work(&tx)?;
        tx.commit()?;
        Ok(value)
    }

    /// Record what the previous verifier answered. `None` when the journal is full.
    fn submitted(
        &self,
        lane: &str,
        endpoint: Endpoint,
        request_id: &str,
        job: Option<&Mirrored>,
        primary: &Reply,
        deadline_ms: u64,
    ) -> Sql<Option<i64>> {
        self.with(|tx| {
            let last: Option<i64> =
                tx.query_row("SELECT max(id) FROM submissions", [], |row| row.get(0))?;
            if last.unwrap_or(0) >= MAX_RECORDS {
                return Ok(None);
            }
            let now = to_i64(now_ms());
            tx.execute(
                "INSERT INTO submissions
                 (lane, request_id, endpoint, primary_status, primary_code, at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    lane,
                    request_id,
                    endpoint.path(),
                    primary.status,
                    primary.code,
                    now
                ],
            )?;
            let id = tx.last_insert_rowid();
            if let Some(job) = job.filter(|_| primary.accepted) {
                tx.execute(
                    "INSERT OR IGNORE INTO jobs
                     (lane, request_id, request_sha256, capability, deadline_ms, at_ms)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        lane,
                        job.request_id,
                        job.sha256,
                        job.capability,
                        to_i64(deadline_ms),
                        now
                    ],
                )?;
            }
            Ok(Some(id))
        })
    }

    /// Record the end of a mirrored submission. A job starts to be followed once both
    /// sides accepted it, also when an earlier attempt to mirror it had failed.
    #[allow(clippy::too_many_arguments)]
    fn mirrored(
        &self,
        id: i64,
        lane: &str,
        endpoint: Endpoint,
        request_id: &str,
        primary: &Reply,
        candidate: Option<&Reply>,
        skipped: Option<&'static str>,
        next_poll_ms: u64,
    ) -> Sql<Finding> {
        self.with(|tx| {
            let known = tx
                .query_row(
                    "SELECT followed FROM jobs WHERE lane = ?1 AND request_id = ?2",
                    params![lane, request_id],
                    |row| row.get::<_, bool>(0),
                )
                .optional()?
                .unwrap_or(false);
            let finding = match skipped {
                Some(kind) => (Class::Inconclusive, kind),
                None => compare_replies(endpoint, primary, candidate, known),
            };
            tx.execute(
                "UPDATE submissions SET candidate_status = ?2, candidate_code = ?3,
                 class = ?4, kind = ?5 WHERE id = ?1",
                params![
                    id,
                    candidate.map(|reply| reply.status),
                    candidate.map(|reply| &reply.code),
                    finding.0.as_str(),
                    finding.1
                ],
            )?;
            if primary.accepted && candidate.is_some_and(|reply| reply.accepted) {
                tx.execute(
                    "UPDATE jobs SET followed = 1, class = NULL, kind = NULL, next_poll_ms = ?3
                     WHERE lane = ?1 AND request_id = ?2 AND followed = 0",
                    params![lane, request_id, to_i64(next_poll_ms)],
                )?;
            } else if primary.accepted {
                tx.execute(
                    "UPDATE jobs SET class = 'inconclusive', kind = 'not_mirrored',
                     effective_category = 'incomplete'
                     WHERE lane = ?1 AND request_id = ?2 AND followed = 0",
                    params![lane, request_id],
                )?;
            }
            Ok(finding)
        })
    }

    fn request_sha256(&self, lane: &str, request_id: &str) -> Sql<Option<String>> {
        self.with(|tx| {
            tx.query_row(
                "SELECT request_sha256 FROM jobs WHERE lane = ?1 AND request_id = ?2",
                params![lane, request_id],
                |row| row.get(0),
            )
            .optional()
        })
    }

    /// Store one side's verdict and compare once both are there. The first verdict of
    /// a side stays, because the Host acts on the first one too.
    fn settled(
        &self,
        lane: &str,
        request_id: &str,
        side: Side,
        verdict: &str,
    ) -> Sql<Option<Finding>> {
        let column = side.column();
        self.with(|tx| {
            tx.execute(
                &format!(
                    "UPDATE jobs SET {column} = coalesce({column}, ?3)
                     WHERE lane = ?1 AND request_id = ?2"
                ),
                params![lane, request_id, verdict],
            )?;
            let both: Option<(String, String)> = tx
                .query_row(
                    "SELECT primary_verdict, candidate_verdict FROM jobs
                     WHERE lane = ?1 AND request_id = ?2
                     AND primary_verdict IS NOT NULL AND candidate_verdict IS NOT NULL
                     AND (class IS NULL OR class = 'inconclusive')",
                    params![lane, request_id],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            let Some((primary, candidate)) = both else {
                return Ok(None);
            };
            let finding = compare_verdicts(&primary, &candidate);
            close(
                tx,
                lane,
                request_id,
                finding.0,
                finding.1,
                effective_category(&primary, &candidate),
            )?;
            Ok(Some(finding))
        })
    }

    /// An answer that breaks the contract ends the comparison of a job.
    fn broken(&self, lane: &str, request_id: &str, kind: &str) -> Sql<()> {
        self.with(|tx| {
            close(
                tx,
                lane,
                request_id,
                Class::Divergence,
                kind,
                EffectiveCategory::Divergence,
            )
        })
    }

    /// Due jobs, moved to their next poll. Jobs past the deadline are closed.
    fn due(&self, lane: &str, first_poll_ms: u64) -> Sql<Vec<DueJob>> {
        self.with(|tx| {
            let now = now_ms();
            tx.execute(
                "UPDATE jobs SET class = 'inconclusive', kind = CASE
                     WHEN candidate_verdict IS NULL THEN 'candidate_unsettled'
                     ELSE 'primary_unobserved' END,
                     effective_category = 'incomplete'
                 WHERE lane = ?1 AND class IS NULL AND followed = 1 AND deadline_ms <= ?2",
                params![lane, to_i64(now)],
            )?;
            let jobs = tx
                .prepare_cached(
                    "SELECT request_id, request_sha256, polls FROM jobs
                     WHERE lane = ?1 AND class IS NULL AND followed = 1
                     AND candidate_verdict IS NULL AND next_poll_ms <= ?2
                     ORDER BY next_poll_ms LIMIT ?3",
                )?
                .query_map(params![lane, to_i64(now), POLL_BATCH], |row| {
                    Ok(DueJob {
                        request_id: row.get(0)?,
                        sha256: row.get(1)?,
                        polls: row.get(2)?,
                    })
                })?
                .collect::<Sql<Vec<_>>>()?;
            for job in &jobs {
                let delay = first_poll_ms
                    .saturating_mul(2 << job.polls.min(16))
                    .min(MAX_POLL_DELAY_MS);
                tx.execute(
                    "UPDATE jobs SET polls = polls + 1, next_poll_ms = ?3
                     WHERE lane = ?1 AND request_id = ?2",
                    params![lane, job.request_id, to_i64(now.saturating_add(delay))],
                )?;
            }
            Ok(jobs)
        })
    }

    fn add_lost(&self, count: u64) -> Sql<()> {
        self.with(|tx| {
            tx.execute("UPDATE lost SET count = count + ?1", [to_i64(count)])?;
            Ok(())
        })
    }
}

fn close(
    tx: &rusqlite::Transaction<'_>,
    lane: &str,
    request_id: &str,
    class: Class,
    kind: &str,
    effective: EffectiveCategory,
) -> Sql<()> {
    tx.execute(
        "UPDATE jobs SET class = ?3, kind = ?4, effective_category = ?5
         WHERE lane = ?1 AND request_id = ?2",
        params![lane, request_id, class.as_str(), kind, effective.as_str()],
    )?;
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Side {
    Primary,
    Candidate,
}

impl Side {
    fn column(self) -> &'static str {
        match self {
            Self::Primary => "primary_verdict",
            Self::Candidate => "candidate_verdict",
        }
    }
}

// ---------------------------------------------------------------- relay

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Endpoint {
    EnqueueLean,
    Enqueue,
    Status,
    Stats,
    Health,
}

impl Endpoint {
    fn from_path(path: &str) -> Option<Self> {
        let all = [
            Self::EnqueueLean,
            Self::Enqueue,
            Self::Status,
            Self::Stats,
            Self::Health,
        ];
        all.into_iter().find(|endpoint| endpoint.path() == path)
    }

    fn path(self) -> &'static str {
        match self {
            Self::EnqueueLean => "/v1/enqueue-lean",
            Self::Enqueue => "/v1/enqueue",
            Self::Status => "/v1/status",
            Self::Stats => "/v1/stats",
            Self::Health => "/healthz",
        }
    }

    fn method(self) -> Method {
        match self {
            Self::Stats | Self::Health => Method::GET,
            _ => Method::POST,
        }
    }

    fn body_limit(self) -> usize {
        match self {
            Self::EnqueueLean => MAX_LEAN_PAYLOAD_BYTES,
            Self::Stats | Self::Health => 0,
            _ => SMALL_BODY_BYTES,
        }
    }
}

#[derive(Clone)]
struct Answer {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
}

/// One client per side. Nothing is retried or redirected, and an idle connection is
/// never reused: reusing one the server just closed would look like a fault.
fn http_client(timeout: Duration) -> Result<reqwest::Client, StartError> {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .pool_max_idle_per_host(0)
        .timeout(timeout)
        .build()
        .map_err(|_| StartError::Client)
}

async fn ask(
    http: &reqwest::Client,
    origin: &str,
    token: &Secret,
    endpoint: Endpoint,
    body: Bytes,
    response_limit: usize,
) -> Option<Answer> {
    let mut request = http.request(endpoint.method(), format!("{origin}{}", endpoint.path()));
    if endpoint != Endpoint::Health {
        request = request.bearer_auth(token.expose());
    }
    if endpoint.method() == Method::POST {
        request = request
            .header(header::CONTENT_TYPE, "application/json")
            .body(body);
    }
    let mut response = request.send().await.ok()?;
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        if bytes.len().saturating_add(chunk.len()) > response_limit {
            return None; // The Host refuses such an answer as well.
        }
        bytes.extend_from_slice(&chunk);
    }
    Some(Answer {
        status: response.status(),
        headers: std::mem::take(response.headers_mut()),
        body: bytes.into(),
    })
}

struct Relay {
    lane: ShadowLane,
    host_token: TokenDigest,
    primary_http: reqwest::Client,
    body_timeout: Duration,
    mirror: Option<Arc<Mirror>>,
}

/// The Host reacts to 5xx by asking again. It must never see a 404 made up here: it
/// treats that as a lost job.
const PRIMARY_UNAVAILABLE: ApiError =
    ApiError::new(StatusCode::BAD_GATEWAY, "verifier_unavailable");

async fn relay(State(relay): State<Arc<Relay>>, request: HttpRequest) -> Response {
    match forward(relay, request).await {
        Ok(answer) => {
            let mut response = Response::new(Body::from(answer.body));
            *response.status_mut() = answer.status;
            for name in RELAYED_HEADERS {
                if let Some(value) = answer.headers.get(&name) {
                    response.headers_mut().insert(name, value.clone());
                }
            }
            response
        }
        Err(error) => error.into_response(),
    }
}

async fn forward(relay: Arc<Relay>, request: HttpRequest) -> Result<Answer, ApiError> {
    let endpoint = Endpoint::from_path(request.uri().path()).ok_or(ApiError::NOT_FOUND)?;
    if endpoint != Endpoint::Health && !relay.host_token.authorizes(request.headers()) {
        return Err(ApiError::UNAUTHORIZED);
    }
    if request.method() != endpoint.method() {
        return Err(ApiError::METHOD);
    }
    let body = read_body(
        request.into_body(),
        endpoint.body_limit(),
        relay.body_timeout,
    )
    .await?;
    let (reply, answered) = oneshot::channel();
    // Detached: a Host that hangs up early must not leave a job unmirrored.
    tokio::spawn(async move {
        let (lane, http) = (&relay.lane, &relay.primary_http);
        let response_limit = match endpoint {
            Endpoint::Stats => MAX_PRIMARY_STATS_RESPONSE_BYTES,
            _ => MAX_RESPONSE_BYTES,
        };
        let answer = ask(
            http,
            &lane.primary,
            &lane.submit_token,
            endpoint,
            body.clone(),
            response_limit,
        )
        .await;
        // The Host has its answer before anything below runs.
        let _ = reply.send(answer.clone());
        if let Some(mirror) = &relay.mirror {
            mirror.observe(endpoint, body, answer).await;
        }
    });
    match answered.await {
        Ok(Some(answer)) => Ok(answer),
        _ => Err(PRIMARY_UNAVAILABLE),
    }
}

// ---------------------------------------------------------------- mirror

/// Everything of one lane that concerns the new verifier.
struct Mirror {
    lane: ShadowLane,
    http: reqwest::Client,
    journal: Arc<Journal>,
    gate: BlockingGate,
    queue: mpsc::Sender<Submission>,
    queued_kib: Arc<Semaphore>,
    observers: Arc<Semaphore>,
    /// Taken in the order the Host was answered, so that a conflicting repeat never
    /// reaches the new verifier before the original.
    order: tokio::sync::Mutex<()>,
    /// Observations that could not even be recorded. Written out by the follower.
    lost: AtomicU64,
    follow_ms: u64,
    first_poll_ms: u64,
}

struct Submission {
    id: i64,
    endpoint: Endpoint,
    /// Empty when the body carries no valid request.
    request_id: String,
    primary: Reply,
    body: Bytes,
    _memory: OwnedSemaphorePermit,
}

impl Mirror {
    async fn journal<T: Send + 'static>(
        &self,
        work: impl FnOnce(&Journal) -> Sql<T> + Send + 'static,
    ) -> Option<T> {
        let journal = self.journal.clone();
        let done = self
            .gate
            .run(move || {
                work(&journal).map_err(|error| {
                    tracing::error!(%error, "shadow journal failed");
                    ApiError::INTERNAL
                })
            })
            .await;
        done.ok()
    }

    fn lose(&self) {
        self.lost.fetch_add(1, Ordering::Relaxed);
        tracing::warn!(lane = %self.lane.name, "shadow observation lost");
    }

    async fn observe(&self, endpoint: Endpoint, body: Bytes, answer: Option<Answer>) {
        if matches!(endpoint, Endpoint::Stats | Endpoint::Health) {
            return; // Numbers of two different fleets.
        }
        let Ok(_slot) = self.observers.try_acquire() else {
            return self.lose();
        };
        match (endpoint, answer) {
            (Endpoint::Status, Some(answer)) if answer.status == StatusCode::OK => {
                self.observe_status(answer.body).await;
            }
            (Endpoint::Status, _) => {}
            (_, answer) => self.observe_submission(endpoint, body, answer).await,
        }
    }

    /// Keep the first settled answer the Host was given.
    async fn observe_status(&self, body: Bytes) {
        #[derive(Deserialize)]
        struct Head {
            request: Id,
            state: String,
        }
        #[derive(Deserialize)]
        struct Id {
            request_id: String,
        }
        let Ok(head) = serde_json::from_slice::<Head>(&body) else {
            return; // Not a verdict for the Host either.
        };
        if head.state == "queued" || head.state == "leased" {
            return;
        }
        let id = head.request.request_id;
        // The record of the submission may still be on its way.
        for wait in [Duration::ZERO, Duration::from_secs(1)] {
            tokio::time::sleep(wait).await;
            let (lane, request_id) = (self.lane.name.clone(), id.clone());
            let known = self.journal(move |j| j.request_sha256(&lane, &request_id));
            match known.await {
                None => return self.lose(),
                Some(None) => {}
                Some(Some(sha256)) => {
                    let read = read_status(&body, &self.lane.primary_keys, None, &sha256);
                    return self.record(id, Side::Primary, read).await;
                }
            }
        }
        // Submitted before the shadow run began.
    }

    async fn record(
        &self,
        request_id: String,
        side: Side,
        read: Result<Option<&'static str>, &'static str>,
    ) {
        let (lane, id) = (self.lane.name.clone(), request_id.clone());
        let finding = match read {
            Ok(None) => return,
            Ok(Some(verdict)) => {
                self.journal(move |j| j.settled(&lane, &id, side, verdict))
                    .await
            }
            Err(kind) => {
                let kind = match side {
                    Side::Primary => format!("primary_{kind}"),
                    Side::Candidate => format!("candidate_{kind}"),
                };
                tracing::warn!(lane = %self.lane.name, request_id, kind, "shadow divergence");
                self.journal(move |j| j.broken(&lane, &id, &kind).map(|()| None))
                    .await
            }
        };
        match finding {
            None => self.lose(),
            Some(Some((Class::Divergence, kind))) => {
                tracing::warn!(lane = %self.lane.name, request_id, kind, "shadow divergence");
            }
            _ => {}
        }
    }

    async fn observe_submission(&self, endpoint: Endpoint, body: Bytes, answer: Option<Answer>) {
        let _in_order = self.order.lock().await;
        let lane = self.lane.name.clone();
        let deadline = now_ms().saturating_add(self.follow_ms);
        let parsed = body.clone();
        let recorded = self.journal(move |journal| {
            let job = mirrored_request(endpoint, &parsed);
            let key = job.as_ref().map(|job| job.request_id.clone());
            let primary = answer.map_or(
                Reply {
                    status: 502,
                    code: String::new(),
                    accepted: false,
                },
                |answer| Reply::read(answer.status.as_u16(), &answer.body, key.as_deref()),
            );
            let key = key.unwrap_or_default();
            let id = journal.submitted(&lane, endpoint, &key, job.as_ref(), &primary, deadline)?;
            Ok((id, key, primary))
        });
        let Some((Some(id), request_id, primary)) = recorded.await else {
            return self.lose();
        };
        let (key, reply) = (request_id.clone(), primary.clone());
        let skipped = 'queue: {
            // Not an answer about the request, so there is nothing to compare.
            if primary.status >= 500 || matches!(primary.status, 401 | 403) {
                break 'queue "primary_unavailable";
            }
            let kib = u32::try_from(body.len() / 1024 + 1).unwrap_or(u32::MAX);
            let Ok(memory) = self.queued_kib.clone().try_acquire_many_owned(kib) else {
                break 'queue "queue_full";
            };
            let submission = Submission {
                id,
                endpoint,
                request_id,
                primary,
                body,
                _memory: memory,
            };
            if self.queue.try_send(submission).is_ok() {
                return;
            }
            "queue_full"
        };
        self.finish(id, endpoint, key, reply, None, Some(skipped))
            .await;
    }

    async fn finish(
        &self,
        id: i64,
        endpoint: Endpoint,
        request_id: String,
        primary: Reply,
        candidate: Option<Reply>,
        skipped: Option<&'static str>,
    ) {
        let (lane, key) = (self.lane.name.clone(), request_id.clone());
        let next = now_ms().saturating_add(self.first_poll_ms);
        let recorded = self.journal(move |journal| {
            journal.mirrored(
                id,
                &lane,
                endpoint,
                &key,
                &primary,
                candidate.as_ref(),
                skipped,
                next,
            )
        });
        match recorded.await {
            None => self.lose(),
            Some((class @ (Class::Divergence | Class::Inconclusive), kind)) => {
                let class = class.as_str();
                tracing::warn!(lane = %self.lane.name, request_id, class, kind, "shadow submission");
            }
            _ => {}
        }
    }

    /// Repeat submissions one after another, in the order the Host was answered. A
    /// conflict between two requests with the same id would otherwise turn around.
    async fn run_queue(self: Arc<Self>, mut queue: mpsc::Receiver<Submission>) {
        while let Some(submission) = queue.recv().await {
            let mut waits = MIRROR_RETRIES.iter();
            let candidate = loop {
                let answer = ask(
                    &self.http,
                    &self.lane.candidate,
                    &self.lane.candidate_token,
                    submission.endpoint,
                    submission.body.clone(),
                    MAX_RESPONSE_BYTES,
                )
                .await;
                let id = (!submission.request_id.is_empty()).then_some(&submission.request_id);
                let reply = answer.map(|answer| {
                    Reply::read(answer.status.as_u16(), &answer.body, id.map(String::as_str))
                });
                if reply.as_ref().is_some_and(|reply| reply.status < 500) {
                    break reply;
                }
                match waits.next() {
                    Some(wait) => tokio::time::sleep(*wait).await,
                    None => break reply,
                }
            };
            self.finish(
                submission.id,
                submission.endpoint,
                submission.request_id,
                submission.primary,
                candidate,
                None,
            )
            .await;
        }
    }

    /// Ask the new verifier for the verdicts of mirrored jobs.
    async fn run_follower(self: Arc<Self>) {
        loop {
            let lost = self.lost.swap(0, Ordering::Relaxed);
            if lost > 0 && self.journal(move |j| j.add_lost(lost)).await.is_none() {
                self.lost.fetch_add(lost, Ordering::Relaxed);
            }
            let (lane, first) = (self.lane.name.clone(), self.first_poll_ms);
            let due = self.journal(move |j| j.due(&lane, first)).await;
            let due = due.unwrap_or_default();
            let more = due.len() >= POLL_BATCH as usize;
            join_all(due.into_iter().map(|job| self.poll(job))).await;
            if !more {
                let pause = self.first_poll_ms.clamp(10, 1_000);
                tokio::time::sleep(Duration::from_millis(pause)).await;
            }
        }
    }

    async fn poll(&self, job: DueJob) {
        let body = serde_json::json!({ "request_id": job.request_id }).to_string();
        let answer = ask(
            &self.http,
            &self.lane.candidate,
            &self.lane.candidate_token,
            Endpoint::Status,
            body.into(),
            MAX_RESPONSE_BYTES,
        )
        .await;
        let read = match answer {
            Some(answer) if answer.status == StatusCode::OK => read_status(
                &answer.body,
                &self.lane.candidate_keys,
                self.lane.worker_id.as_deref(),
                &job.sha256,
            ),
            // It accepted this job. The Host would take a 404 as permanent.
            Some(answer) if answer.status == StatusCode::NOT_FOUND => Err("lost_job"),
            // Asked again until the deadline.
            _ => Ok(None),
        };
        self.record(job.request_id, Side::Candidate, read).await;
    }
}

fn mirrored_request(endpoint: Endpoint, body: &[u8]) -> Option<Mirrored> {
    #[derive(Deserialize)]
    struct Payload {
        request: Request,
    }
    let request = match endpoint {
        Endpoint::EnqueueLean => serde_json::from_slice::<Payload>(body).ok()?.request,
        _ => serde_json::from_slice(body).ok()?,
    };
    request.validate().ok()?;
    Some(Mirrored {
        sha256: fingerprint(&request),
        request_id: request.request_id,
        capability: request.capability,
    })
}

// ---------------------------------------------------------------- process

#[derive(Debug)]
pub enum StartError {
    Bind(String, std::io::Error),
    Client,
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bind(lane, error) => write!(f, "cannot listen for lane {lane}: {error}"),
            Self::Client => f.write_str("cannot set up the HTTP client"),
        }
    }
}

impl std::error::Error for StartError {}

pub struct ShadowServer {
    /// Bound address of every lane.
    pub addresses: Vec<(String, SocketAddr)>,
    listeners: JoinSet<()>,
    mirrors: Vec<Arc<Mirror>>,
    /// Aborted when the server is dropped.
    _background: JoinSet<()>,
}

impl ShadowServer {
    pub fn address(&self, lane: &str) -> Option<SocketAddr> {
        let mut addresses = self.addresses.iter();
        addresses.find(|(name, _)| name == lane).map(|(_, a)| *a)
    }

    /// Wait until shutdown was requested and the Host has its answers.
    pub async fn wait(mut self) {
        while self.listeners.join_next().await.is_some() {}
        for mirror in &self.mirrors {
            // Let records of answers that were just given reach the journal.
            let idle = mirror.observers.acquire_many(OBSERVERS as u32);
            let _ = tokio::time::timeout(Duration::from_secs(5), idle).await;
        }
    }
}

pub async fn start(
    config: ShadowConfig,
    shutdown: watch::Receiver<bool>,
) -> Result<ShadowServer, StartError> {
    let state_dir = config.state_dir.clone();
    let journal = tokio::task::spawn_blocking(move || Journal::open(&state_dir)).await;
    let journal = match journal {
        Ok(Ok(journal)) => Some(Arc::new(journal)),
        // The Host keeps its verifier even if nothing can be compared.
        _ => {
            tracing::error!("cannot open the shadow journal; relaying without comparison");
            None
        }
    };
    let gate = BlockingGate::new(4, Duration::from_secs(10));
    let mut server = ShadowServer {
        addresses: Vec::new(),
        listeners: JoinSet::new(),
        mirrors: Vec::new(),
        _background: JoinSet::new(),
    };
    for lane in config.lanes {
        let bind_error = |error| StartError::Bind(lane.name.clone(), error);
        let listener = TcpListener::bind(lane.bind).await.map_err(bind_error)?;
        let address = listener.local_addr().map_err(bind_error)?;
        tracing::info!(lane = %lane.name, %address, "relaying to the previous verifier");
        server.addresses.push((lane.name.clone(), address));

        let mut mirror = None;
        if let Some(journal) = &journal {
            let (queue, submissions) = mpsc::channel(config.queue_len.max(1));
            let lane_mirror = Arc::new(Mirror {
                lane: lane.clone(),
                http: http_client(CANDIDATE_TIMEOUT)?,
                journal: journal.clone(),
                gate: gate.clone(),
                queue,
                queued_kib: Arc::new(Semaphore::new(config.queue_bytes / 1024)),
                observers: Arc::new(Semaphore::new(OBSERVERS)),
                order: tokio::sync::Mutex::new(()),
                lost: AtomicU64::new(0),
                follow_ms: u64::try_from(config.follow.as_millis()).unwrap_or(u64::MAX),
                first_poll_ms: u64::try_from(config.first_poll.as_millis()).unwrap_or(u64::MAX),
            });
            server
                ._background
                .spawn(lane_mirror.clone().run_queue(submissions));
            server._background.spawn(lane_mirror.clone().run_follower());
            server.mirrors.push(lane_mirror.clone());
            mirror = Some(lane_mirror);
        }
        let state = Arc::new(Relay {
            host_token: TokenDigest::new(&lane.submit_token),
            primary_http: http_client(PRIMARY_TIMEOUT)?,
            body_timeout: config.limits.body_timeout,
            lane,
            mirror,
        });
        let app = Router::new().fallback(relay).with_state(state);
        server
            .listeners
            .spawn(serve(listener, app, config.limits, shutdown.clone()));
    }
    Ok(server)
}

// ---------------------------------------------------------------- report

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tally {
    /// `submission` or `job`.
    pub scope: &'static str,
    /// `pending` while the comparison is open.
    pub class: String,
    pub kind: String,
    pub count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveTally {
    pub category: String,
    pub count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Divergence {
    pub lane: String,
    pub request_id: String,
    pub kind: String,
    pub primary: String,
    pub candidate: String,
}

#[derive(Debug, Clone)]
pub struct Report {
    pub tallies: Vec<Tally>,
    pub effective: Vec<EffectiveTally>,
    /// The first ones, oldest first.
    pub divergences: Vec<Divergence>,
    pub lost: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct StrictSummary {
    pub total_compared: u64,
    pub effective_same_verdicts: u64,
    pub effective_same_passed: u64,
    pub effective_same_rejected: u64,
    pub common_faults: u64,
    pub single_sided_no_verdict: u64,
    pub different_faults: u64,
    pub job_divergences: u64,
    pub submission_divergences: u64,
    pub divergences: u64,
    pub classified_compared: u64,
    pub missing: u64,
    pub incomplete: u64,
    pub unknown: u64,
    pub coverage_numerator: u64,
    pub coverage_denominator: u64,
    pub coverage_percent: f64,
}

/// A stored category only counts when it agrees with the job class and both
/// verdicts. Old rows without the category stay unknown.
fn effective_report_category(
    class: &str,
    stored: Option<&str>,
    primary: Option<&str>,
    candidate: Option<&str>,
) -> &'static str {
    use EffectiveCategory as Category;

    if class == "divergence" {
        return Category::Divergence.as_str();
    }
    if matches!(class, "pending" | "inconclusive") {
        return Category::Incomplete.as_str();
    }
    let (Some(stored), Some(primary), Some(candidate)) = (stored, primary, candidate) else {
        return Category::Unknown.as_str();
    };
    let derived = effective_category(primary, candidate);
    if stored != derived.as_str() {
        return Category::Unknown.as_str();
    }
    match (class, derived) {
        ("match", Category::SamePassed | Category::SameRejected | Category::CommonFault) => {
            derived.as_str()
        }
        ("expected", Category::SingleSidedNoVerdict | Category::DifferentFaults) => {
            derived.as_str()
        }
        _ => Category::Unknown.as_str(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrictGateReason {
    Passed,
    Diverged,
    InsufficientCompared,
    InsufficientEffective,
    InsufficientCoverage,
}

impl StrictGateReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Diverged => "diverged",
            Self::InsufficientCompared => "insufficient_compared",
            Self::InsufficientEffective => "insufficient_effective",
            Self::InsufficientCoverage => "insufficient_coverage",
        }
    }

    pub fn exit_code(self) -> u8 {
        match self {
            Self::Passed => 0,
            Self::Diverged => 1,
            Self::InsufficientCompared => 3,
            Self::InsufficientEffective | Self::InsufficientCoverage => 4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gate {
    Passed,
    Diverged,
    /// Too few verdicts were compared to say anything.
    Insufficient,
}

impl Report {
    /// Read the journal in `state_dir`, also while the relay is running.
    pub fn read(state_dir: &Path) -> Result<Self, rusqlite::Error> {
        let mut conn = Connection::open_with_flags(
            state_dir.join("shadow.db"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE,
        )?;
        conn.busy_timeout(Duration::from_secs(5))?;
        let tx = conn.transaction()?;
        let mut tallies = Vec::new();
        for (scope, table) in [("submission", "submissions"), ("job", "jobs")] {
            let mut rows = tx.prepare(&format!(
                "SELECT coalesce(class, 'pending'), coalesce(kind, ''), count(*)
                 FROM {table} GROUP BY 1, 2 ORDER BY 1, 2"
            ))?;
            let rows = rows.query_map([], |row| {
                Ok(Tally {
                    scope,
                    class: row.get(0)?,
                    kind: row.get(1)?,
                    count: row.get::<_, i64>(2)?.unsigned_abs(),
                })
            })?;
            tallies.extend(rows.collect::<Sql<Vec<_>>>()?);
        }
        let has_effective_category = has_effective_category(&tx)?;
        let category_column = if has_effective_category {
            "effective_category"
        } else {
            "NULL"
        };
        let mut effective_counts = BTreeMap::<&'static str, u64>::new();
        {
            let mut rows = tx.prepare(&format!(
                "SELECT coalesce(class, 'pending'), {category_column}, primary_verdict,
                        candidate_verdict, count(*)
                 FROM jobs GROUP BY 1, 2, 3, 4 ORDER BY 1, 2, 3, 4"
            ))?;
            let grouped = rows.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, i64>(4)?.unsigned_abs(),
                ))
            })?;
            for grouped_row in grouped {
                let (class, stored_category, primary, candidate, count) = grouped_row?;
                let category = effective_report_category(
                    &class,
                    stored_category.as_deref(),
                    primary.as_deref(),
                    candidate.as_deref(),
                );
                *effective_counts.entry(category).or_default() += count;
            }
        }
        let effective = effective_counts
            .into_iter()
            .map(|(category, count)| EffectiveTally {
                category: category.to_owned(),
                count,
            })
            .collect();
        let divergences = {
            let mut rows = tx.prepare(
                "SELECT lane, request_id, kind, a, b FROM (
                 SELECT at_ms, lane, request_id, kind,
                     primary_status || ' ' || primary_code AS a,
                     candidate_status || ' ' || candidate_code AS b
                 FROM submissions WHERE class = 'divergence'
                 UNION ALL
                 SELECT at_ms, lane, request_id, kind,
                     coalesce(primary_verdict, '-'), coalesce(candidate_verdict, '-')
                 FROM jobs WHERE class = 'divergence'
             ) ORDER BY at_ms LIMIT ?1",
            )?;
            let divergences = rows
                .query_map([LISTED_DIVERGENCES], |row| {
                    Ok(Divergence {
                        lane: row.get(0)?,
                        request_id: row.get(1)?,
                        kind: row.get(2)?,
                        primary: row.get(3)?,
                        candidate: row.get(4)?,
                    })
                })?
                .collect::<Sql<Vec<_>>>()?;
            divergences
        };
        let lost: i64 = tx.query_row("SELECT count FROM lost", [], |row| row.get(0))?;
        tx.commit()?;
        Ok(Self {
            tallies,
            effective,
            divergences,
            lost: lost.unsigned_abs(),
        })
    }

    pub fn count(&self, scope: &str, class: Class) -> u64 {
        let tallies = self.tallies.iter();
        tallies
            .filter(|tally| tally.scope == scope && tally.class == class.as_str())
            .map(|tally| tally.count)
            .sum()
    }

    /// Jobs for which both verdicts are known.
    pub fn compared(&self) -> u64 {
        self.count("job", Class::Match)
            + self.count("job", Class::Expected)
            + self.count("job", Class::Divergence)
    }

    /// Submissions and jobs without a comparison. They do not fail the gate, but the
    /// operator has to look at them: a run that compared half the traffic proves half.
    pub fn not_compared(&self) -> u64 {
        self.count("submission", Class::Inconclusive)
            + self.count("job", Class::Inconclusive)
            + self.lost
    }

    pub fn gate(&self, minimum: u64) -> Gate {
        if !self.divergences.is_empty() {
            Gate::Diverged
        } else if self.compared() < minimum {
            Gate::Insufficient
        } else {
            Gate::Passed
        }
    }

    fn effective_count(&self, category: &str) -> u64 {
        self.effective
            .iter()
            .filter(|tally| tally.category == category)
            .map(|tally| tally.count)
            .sum()
    }

    pub fn strict_summary(&self) -> StrictSummary {
        let effective_same_passed = self.effective_count(EffectiveCategory::SamePassed.as_str());
        let effective_same_rejected =
            self.effective_count(EffectiveCategory::SameRejected.as_str());
        let common_faults = self.effective_count(EffectiveCategory::CommonFault.as_str());
        let single_sided_no_verdict =
            self.effective_count(EffectiveCategory::SingleSidedNoVerdict.as_str());
        let different_faults = self.effective_count(EffectiveCategory::DifferentFaults.as_str());
        let job_divergences = self.effective_count(EffectiveCategory::Divergence.as_str());
        let submission_divergences = self.count("submission", Class::Divergence);
        let divergences = job_divergences + submission_divergences;
        let incomplete = self.effective_count(EffectiveCategory::Incomplete.as_str());
        let unknown = self.effective_count(EffectiveCategory::Unknown.as_str());
        let effective_same_verdicts = effective_same_passed + effective_same_rejected;
        let classified_compared = effective_same_verdicts
            + common_faults
            + single_sided_no_verdict
            + different_faults
            + job_divergences;
        let coverage_numerator = effective_same_verdicts;
        let coverage_denominator = classified_compared + self.lost + incomplete + unknown;
        let coverage_percent = if coverage_denominator == 0 {
            0.0
        } else {
            coverage_numerator as f64 * 100.0 / coverage_denominator as f64
        };
        StrictSummary {
            total_compared: self.compared(),
            effective_same_verdicts,
            effective_same_passed,
            effective_same_rejected,
            common_faults,
            single_sided_no_verdict,
            different_faults,
            job_divergences,
            submission_divergences,
            divergences,
            classified_compared,
            missing: self.lost,
            incomplete,
            unknown,
            coverage_numerator,
            coverage_denominator,
            coverage_percent,
        }
    }

    pub fn strict_gate(
        &self,
        minimum_compared: u64,
        minimum_effective: u64,
        minimum_coverage_percent: u8,
    ) -> StrictGateReason {
        let summary = self.strict_summary();
        if summary.divergences > 0 {
            StrictGateReason::Diverged
        } else if summary.total_compared < minimum_compared {
            StrictGateReason::InsufficientCompared
        } else if summary.effective_same_verdicts < minimum_effective {
            StrictGateReason::InsufficientEffective
        } else if summary.coverage_percent < f64::from(minimum_coverage_percent) {
            StrictGateReason::InsufficientCoverage
        } else {
            StrictGateReason::Passed
        }
    }
}

#[cfg(test)]
#[path = "shadow_tests.rs"]
mod tests;
