//! Durable state of the verification center on SQLite in WAL mode.
//!
//! One thread owns the only write connection and commits queued operations in
//! micro-batches; readers use a small pool of read-only connections. A call
//! returns after its batch has committed. Operations whose loss would break a
//! promise to the host or weaken security (enqueue, completion, quarantine)
//! commit with `synchronous = FULL`; the rest use `NORMAL` and may roll back to
//! an earlier consistent state after a power loss, but not after a process crash.
//!
//! All calls block. Timestamps are Unix milliseconds supplied by the caller.
//! Expiry is judged by the time given to each call, never by whether the reaper ran.
//!
//! # Calls by role
//!
//! - Host side: [`Store::enqueue`], [`Store::job_status`], [`Store::host_stats`], [`Store::lane_stats`].
//! - Workers: [`Store::register_worker`], [`Store::touch_worker`],
//!   [`Store::qualification_snapshot`], [`Store::active_leases`], [`Store::candidates`], [`Store::claim`],
//!   [`Store::leased_payload`], [`Store::decline`], [`Store::give_back`], [`Store::start`], [`Store::renew`],
//!   [`Store::extend_for_upload`],
//!   [`Store::submit`].
//! - Scheduler: [`Store::waiting_jobs`], [`Store::escalation`], [`Store::find_lease`].
//! - Center: [`Store::load_payload`], [`Store::abandon`], [`Store::reject`],
//!   [`Store::pending_verifications`], [`Store::begin_verification`],
//!   [`Store::postpone_verification`],
//!   [`Store::complete`], [`Store::reject_evidence`],
//!   [`Store::reject_evidence_for_center`], [`Store::dispute_evidence`],
//!   [`Store::let_center_confirm_failure`],
//!   [`Store::invalid_certificates`],
//!   [`Store::job`], [`Store::lease_history`], [`Store::member_faults`],
//!   [`Store::quarantine_worker`] and the outbox calls next to it.
//! - Quorums, only for certificates beyond the center's measured limits:
//!   [`Store::open_quorum`], [`Store::update_quorum`], [`Store::quorum`],
//!   [`Store::open_quorums`].
//! - DAGs: [`Store::enqueue_dag`], [`Store::dag_source`], [`Store::dag`],
//!   [`Store::save_dag`], [`Store::open_dags`], [`Store::conclude_dag_module`], then
//!   [`Store::settle_dag`] with `complete` (failures/faults) or
//!   [`Store::complete_dag_passed`] (full-closure verified pass).
//! - Strategy-B module index (D38): [`verify_against_manifest_hashes`],
//!   [`Store::put_modules`], [`Store::import_verified_modules`], [`Store::module`],
//!   [`Store::modules_named`], [`Store::modules_for_names`],
//!   [`Store::list_environment_modules`], [`Store::delete_environment_modules`].
//! - Canaries: [`Store::insert_canary`], [`Store::ready_canaries`],
//!   [`Store::outstanding_canary`], [`Store::assign_canary`], [`Store::member_saw_work`],
//!   [`Store::reported_canaries`], [`Store::settle_canary`], [`Store::conclude_canary`],
//!   [`Store::rescind_quarantine`], [`Store::canary_origins`], [`Store::update_trust`].
//! - Draft probes: [`Store::settle_draft_probe`], [`Store::draft_progress`],
//!   [`Store::assign_draft_probe_if_fits`].
//! - Trouble of the center itself: [`Store::postpone`], [`Store::isolated_jobs`],
//!   [`Store::isolated_count`], [`Store::release_isolated`], [`Store::is_damaged`].
//! - Housekeeping: [`Store::reap_expired`] about once a second. After a restart, go
//!   through `pending_verifications` first. [`Store::prune_settled`] only by explicit
//!   configuration.
#![forbid(unsafe_code)]

pub mod admission;
mod canary_repo;
mod convert;
mod dag_repo;
mod db;
mod error;
mod formal_repo;
mod job_repo;
mod module_repo;
mod payload;
mod quorum_repo;
mod uptime;
mod worker_repo;

pub use canary_repo::{
    DraftProgress, NewCanary, ReportedCanary, RescindOutcome, StockOffer, StockPurpose,
    StoredCanary,
};
pub use dag_repo::{DagRecord, NewDag};
pub use db::{Store, StoreOptions};
pub use error::{Result, StoreError};
pub use formal_repo::{FormalBinding, FormalPermit, FormalProgress, FormalPurpose};
/// Earliest a pilot order without a reservation can fall back to the configured reviewer.
pub const PILOT_FALLBACK_MS: u64 = 30_000;
pub use job_repo::{
    ActiveAllocation, CentralAttempt, ClaimFilter, ClaimedJob, CompletionStatus, JobCandidate,
    JobEscalation, JobLease, JobRecord, JobSchedule, JobStatus, LaneStats, LeaseLookup,
    LeaseRecord, LeaseState, MemberFaultStatus, MemberFaults, NewJob, PendingVerification,
    Postponed, QueueCounts, ReapSummary, ResourceDecision, Submission, SubmitOutcome, SubmitReply,
    Verdict, VerificationMode, WaitingCursor, WaitingJob, WorkerReport, PAYLOAD_FORMAT,
    PRIORITY_BACKGROUND, PRIORITY_FAST, PRIORITY_GLUE, PRIORITY_NORMAL, PRIORITY_TIMEOUT_RETRY,
    PRIORITY_TRUSTED_CONFIRM,
};
pub use module_repo::{
    verify_against_manifest_hashes, ManifestModuleDigests, ModuleArtifact, ModuleIndexEntry,
};
pub use payload::MAX_PAYLOAD_BYTES;
pub use quorum_repo::StoredQuorum;
pub use uptime::{UptimeWindow, UptimeWorker, UPTIME_WINDOW_MS};
pub use worker_repo::{
    HostCapacityWorker, HostStats, HostWorker, QualificationSnapshot, QuarantineOrder,
    QuarantineReport, WorkerProfile, WorkerRecord, WorkerTrust,
};
