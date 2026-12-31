//! Process counters. Labels are lane names and fixed endpoint names only, so no
//! member, worker, request or credential can appear in them.

mod record;
mod render;

use crate::internal_api::CapacityReports;
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// A node counts this long after its last request.
const NODE_SEEN: Duration = Duration::from_secs(5 * 60);

#[derive(Default)]
pub struct Counter(AtomicU64);

impl Counter {
    pub fn add(&self, n: u64) {
        self.0.fetch_add(n, Ordering::Relaxed);
    }

    pub fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

#[derive(Default)]
pub struct Metrics {
    requests: Mutex<BTreeMap<(String, &'static str, u16), u64>>,
    reviews: Mutex<BTreeMap<&'static str, u64>>,
    central: Mutex<(BTreeMap<String, bool>, u64)>,
    pub(crate) scheduler_backfill_dispatches: Counter,
    pub(crate) scheduler_backfill_reservations: Counter,
    pub(crate) scheduler_best_fit_hits: Counter,
    pub kernel_disagreements: Counter,
    pub callback_delivered: Counter,
    pub callback_demoted_zero: Counter,
    pub callback_failed: Counter,
    pub leases_reaped: Counter,
    r2_packs_enabled: AtomicU64,
    r2_uploads_enabled: AtomicU64,
    pub(crate) r2_pack_grants: Counter,
    pub(crate) r2_upload_tickets: Counter,
    pub(crate) r2_uploads_staged: Counter,
    pub(crate) r2_upload_bytes: Counter,
    pub(crate) r2_upload_errors: Counter,
    pub canaries_caught: Counter,
    pub(crate) idle_formal_leases: Counter,
    pub(crate) idle_formal_no_sample: Counter,
    pub(crate) draft_probes_assigned: Counter,
    pub(crate) edge_claims_queued: Counter,
    pub(crate) draft_probes_promoted: Counter,
    pub(crate) draft_probes_blocked: Counter,
    pub(crate) draft_probes_deferred: Counter,
    pub canaries_false_pass: Counter,
    /// Results without meaning, because the central environment changed meanwhile.
    pub canaries_void: Counter,
    canary_lanes: Mutex<BTreeMap<String, CanaryStock>>,
    toolchains: Mutex<BTreeMap<String, HashMap<String, Instant>>>,
    formal_limits: Mutex<HashMap<(FormalLimit, String), Instant>>,
    capacity_reports: CapacityReports,
    /// Members whose machines count as the center. Set once at the start.
    pub central_members: Counter,
    /// Active pack trust root version (0 when pack trust root is not configured).
    trust_root_version: AtomicU64,
    /// Heartbeats received from nodes reporting a missing or outdated trust root version.
    pub outdated_trust_root_heartbeats: Counter,
    /// Workers recently seen with a missing or outdated trust root version (counted only).
    outdated_trust_root_nodes: Mutex<HashMap<String, Instant>>,
}

/// Why a member gets no formal jobs for a while.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FormalLimit {
    /// It sent several invalid certificates.
    Certificates,
    /// Too many of its runs ended without a result.
    Faults,
}

impl FormalLimit {
    fn as_str(self) -> &'static str {
        match self {
            Self::Certificates => "invalid_certificates",
            Self::Faults => "faults",
        }
    }
}

#[derive(Clone, Copy)]
pub struct CanaryLane {
    /// A trusted checker is attached. Without one, nodes of the lane are not tested.
    pub checked: bool,
    pub ready: u64,
}

/// One current state per lane. Only fixed labels reach the admin metrics endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CanaryStock {
    UnsupportedLane,
    CheckerUnavailable,
    Pending,
    NoFormalOrigins,
    IneligibleOrigins,
    BaselineUnconfirmed,
    MutationUnconfirmed,
    DuplicateOrRejected,
    RandomUnavailable,
    StoreError,
    Depleted,
    Ready(u64),
}

impl CanaryStock {
    fn reason(self) -> &'static str {
        match self {
            Self::UnsupportedLane => "unsupported_lane",
            Self::CheckerUnavailable => "checker_unavailable",
            Self::Pending => "pending",
            Self::NoFormalOrigins => "no_formal_origins",
            Self::IneligibleOrigins => "ineligible_origins",
            Self::BaselineUnconfirmed => "baseline_unconfirmed",
            Self::MutationUnconfirmed => "mutation_unconfirmed",
            Self::DuplicateOrRejected => "duplicate_or_rejected",
            Self::RandomUnavailable => "random_unavailable",
            Self::StoreError => "store_error",
            Self::Depleted => "depleted",
            Self::Ready(_) => "ready",
        }
    }

    fn ready(self) -> u64 {
        match self {
            Self::Ready(n) => n,
            _ => 0,
        }
    }
}

pub fn header(out: &mut String, name: &str, kind: &str, help: &str) {
    let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} {kind}");
}
