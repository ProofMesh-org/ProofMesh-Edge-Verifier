//! Process counters. Labels are lane names and fixed endpoint names only, so no
//! member, worker, request or credential can appear in them.

use crate::internal_api::CapacityReports;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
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

impl Metrics {
    pub fn capacity_reports(&self) -> CapacityReports {
        self.capacity_reports.clone()
    }

    pub(crate) fn set_r2_enabled(&self, packs: bool, uploads: bool) {
        self.r2_packs_enabled
            .store(u64::from(packs), Ordering::Relaxed);
        self.r2_uploads_enabled
            .store(u64::from(uploads), Ordering::Relaxed);
    }

    /// `listener` is a lane id or another configured name, `endpoint` a constant.
    pub fn request(&self, listener: &str, endpoint: &'static str, status: u16) {
        let mut requests = self.requests.lock().unwrap_or_else(PoisonError::into_inner);
        *requests
            .entry((listener.to_owned(), endpoint, status))
            .or_default() += 1;
    }

    pub fn canary_lane(&self, lane: &str, state: CanaryLane) {
        self.canary_stock(
            lane,
            match (state.checked, state.ready) {
                (false, _) => CanaryStock::CheckerUnavailable,
                (true, 0) => CanaryStock::Pending,
                (true, n) => CanaryStock::Ready(n),
            },
        );
    }

    pub(crate) fn canary_stock(&self, lane: &str, state: CanaryStock) {
        self.canary_lanes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(lane.to_owned(), state);
    }

    /// Only a first assignment consumes stock. A retry belongs to the same worker.
    pub(crate) fn canary_assigned(&self, lane: &str) {
        let mut lanes = self
            .canary_lanes
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(state) = lanes.get_mut(lane) {
            if let CanaryStock::Ready(n) = *state {
                *state = if n > 1 {
                    CanaryStock::Ready(n - 1)
                } else {
                    CanaryStock::Depleted
                };
            }
        }
    }

    /// A toolchain some configured environment needs. Reported even without any node.
    pub fn toolchain(&self, name: &str) {
        let mut toolchains = self
            .toolchains
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        toolchains.entry(name.to_owned()).or_default();
    }

    /// What a trusted node says it can run. `None` only confirms that it is still there:
    /// a busy node does not ask for jobs.
    pub fn node_toolchains(&self, worker_id: &str, offered: Option<&BTreeSet<String>>) {
        let now = Instant::now();
        let mut toolchains = self
            .toolchains
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for (name, nodes) in toolchains.iter_mut() {
            if offered.map_or(nodes.contains_key(worker_id), |all| all.contains(name)) {
                nodes.insert(worker_id.to_owned(), now);
            } else {
                nodes.remove(worker_id);
            }
        }
    }

    /// Whether the member is kept from formal jobs for this reason. True when that is
    /// news, which is worth a warning. The members are only counted.
    pub fn formal_limit(&self, reason: FormalLimit, member_id: &str, limited: bool) -> bool {
        let mut members = self
            .formal_limits
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let key = (reason, member_id.to_owned());
        if limited {
            members.insert(key, Instant::now()).is_none()
        } else {
            members.remove(&key);
            false
        }
    }

    /// A recent formal admission limit also bounds the capacity reported to
    /// the Host. Draft work remains available when the member can still run it.
    pub fn formal_limited(&self, member_id: &str) -> bool {
        let members = self
            .formal_limits
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        [FormalLimit::Certificates, FormalLimit::Faults]
            .into_iter()
            .any(|reason| {
                members
                    .get(&(reason, member_id.to_owned()))
                    .is_some_and(|seen| seen.elapsed() < NODE_SEEN)
            })
    }

    /// Whether certificates of the environment can be reviewed.
    pub fn central_review(&self, environment: &str, attached: bool) {
        let mut central = self.central.lock().unwrap_or_else(PoisonError::into_inner);
        central.0.insert(environment.to_owned(), attached);
    }

    /// Delivered certificates without a verdict, those under review included.
    pub fn certificates_waiting(&self, count: u64) {
        self.central
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .1 = count;
    }

    /// `result` is a constant.
    pub fn reviewed(&self, result: &'static str) {
        let mut reviews = self.reviews.lock().unwrap_or_else(PoisonError::into_inner);
        *reviews.entry(result).or_default() += 1;
    }

    /// Record the currently active pack trust root version.
    pub fn set_trust_root_version(&self, version: u64) {
        self.trust_root_version.store(version, Ordering::Relaxed);
    }

    /// Track whether a node reported an outdated (or missing) trust root version.
    /// Worker IDs are never emitted in labels; only the aggregate count is exposed.
    pub fn trust_root_status(&self, worker_id: &str, outdated: bool) {
        let mut nodes = self
            .outdated_trust_root_nodes
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if outdated {
            nodes.insert(worker_id.to_owned(), Instant::now());
            self.outdated_trust_root_heartbeats.add(1);
        } else {
            nodes.remove(worker_id);
        }
    }

    /// Prometheus text format.
    pub fn render(&self, out: &mut String) {
        for (name, kind, help, value) in [
            (
                "pmev_scheduler_backfill_dispatches_total",
                "counter",
                "Worker leases issued within a reserved start horizon.",
                self.scheduler_backfill_dispatches.get(),
            ),
            (
                "pmev_scheduler_backfill_reservations_total",
                "counter",
                "New worker reservations for a waiting job.",
                self.scheduler_backfill_reservations.get(),
            ),
            (
                "pmev_scheduler_best_fit_hits_total",
                "counter",
                "Non-canary leases issued on the exact minimum tier.",
                self.scheduler_best_fit_hits.get(),
            ),
            (
                "pmev_r2_packs_enabled",
                "gauge",
                "The center has private pack delivery enabled.",
                self.r2_packs_enabled.load(Ordering::Relaxed),
            ),
            (
                "pmev_r2_uploads_enabled",
                "gauge",
                "The center offers direct uploads for eligible KProofs.",
                self.r2_uploads_enabled.load(Ordering::Relaxed),
            ),
            (
                "pmev_r2_pack_grants_total",
                "counter",
                "Private pack grants issued on claims, not a download count.",
                self.r2_pack_grants.get(),
            ),
            (
                "pmev_r2_upload_tickets_total",
                "counter",
                "Signed certificate PUT tickets issued including retries.",
                self.r2_upload_tickets.get(),
            ),
            (
                "pmev_r2_uploads_staged_total",
                "counter",
                "R2 certificates recorded for review, not mathematical passes.",
                self.r2_uploads_staged.get(),
            ),
            (
                "pmev_r2_upload_bytes_total",
                "counter",
                "Encoded bytes in R2 certificates recorded for review.",
                self.r2_upload_bytes.get(),
            ),
            (
                "pmev_r2_upload_errors_total",
                "counter",
                "Failed requests to enabled R2 upload endpoints.",
                self.r2_upload_errors.get(),
            ),
        ] {
            header(out, name, kind, help);
            let _ = writeln!(out, "{name} {value}");
        }
        header(
            out,
            "pmev_http_requests_total",
            "counter",
            "Answered HTTP requests.",
        );
        let requests = self.requests.lock().unwrap_or_else(PoisonError::into_inner);
        for ((listener, endpoint, status), count) in requests.iter() {
            let _ = writeln!(
                out,
                "pmev_http_requests_total{{listener=\"{listener}\",endpoint=\"{endpoint}\",status=\"{status}\"}} {count}"
            );
        }
        drop(requests);
        header(
            out,
            "pmev_central_reviews_total",
            "counter",
            "Central reviews by result.",
        );
        let reviews = self.reviews.lock().unwrap_or_else(PoisonError::into_inner);
        for (result, count) in reviews.iter() {
            let _ = writeln!(
                out,
                "pmev_central_reviews_total{{result=\"{result}\"}} {count}"
            );
        }
        drop(reviews);
        let central = self.central.lock().unwrap_or_else(PoisonError::into_inner);
        header(
            out,
            "pmev_central_review_attached",
            "gauge",
            "0 means that proofs of the environment wait and none is signed as passed.",
        );
        for (environment, attached) in &central.0 {
            let _ = writeln!(
                out,
                "pmev_central_review_attached{{environment=\"{environment}\"}} {}",
                u8::from(*attached)
            );
        }
        header(
            out,
            "pmev_certificates_waiting",
            "gauge",
            "Delivered certificates without a verdict.",
        );
        let _ = writeln!(out, "pmev_certificates_waiting {}", central.1);
        drop(central);
        for (name, help, counter) in [
            (
                "pmev_kernel_disagreements_total",
                "Proofs that one kernel accepts and the other refuses. Look at each.",
                &self.kernel_disagreements,
            ),
            (
                "pmev_quarantine_callbacks_delivered_total",
                "Quarantine notices the Host confirmed.",
                &self.callback_delivered,
            ),
            (
                "pmev_quarantine_callbacks_demoted_zero_total",
                "Confirmed notices for which the Host demoted no token.",
                &self.callback_demoted_zero,
            ),
            (
                "pmev_quarantine_callbacks_failed_total",
                "Failed attempts to deliver a quarantine notice.",
                &self.callback_failed,
            ),
            (
                "pmev_leases_reaped_total",
                "Leases that ended because they expired.",
                &self.leases_reaped,
            ),
            (
                "pmev_canaries_caught_total",
                "Canaries correctly reported as failing.",
                &self.canaries_caught,
            ),
            (
                "pmev_canaries_false_pass_total",
                "Canaries reported as passing. Each quarantines a worker.",
                &self.canaries_false_pass,
            ),
            (
                "pmev_canaries_void_total",
                "Canary results dropped because the central environment changed.",
                &self.canaries_void,
            ),
        ] {
            header(out, name, "counter", help);
            let _ = writeln!(out, "{name} {}", counter.get());
        }
        let lanes = self
            .canary_lanes
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        header(
            out,
            "pmev_canary_checker_attached",
            "gauge",
            "0 means that nodes of the lane are not tested with canaries.",
        );
        for (lane, state) in lanes.iter() {
            let attached = u8::from(!matches!(
                state,
                CanaryStock::UnsupportedLane | CanaryStock::CheckerUnavailable
            ));
            let _ = writeln!(
                out,
                "pmev_canary_checker_attached{{lane=\"{lane}\"}} {attached}"
            );
        }
        header(
            out,
            "pmev_canaries_ready",
            "gauge",
            "Confirmed, unassigned formal canaries in stock. Draft traffic cannot seed this stock.",
        );
        for (lane, state) in lanes.iter() {
            let _ = writeln!(
                out,
                "pmev_canaries_ready{{lane=\"{lane}\"}} {}",
                state.ready()
            );
        }
        header(
            out,
            "pmev_canary_stock_status",
            "gauge",
            "Current formal canary inventory status. One reason per lane.",
        );
        for (lane, state) in lanes.iter() {
            let _ = writeln!(
                out,
                "pmev_canary_stock_status{{lane=\"{lane}\",reason=\"{}\"}} 1",
                state.reason()
            );
        }
        drop(lanes);
        header(
            out,
            "pmev_toolchain_nodes",
            "gauge",
            "Trusted nodes that offer the toolchain. At 0 its jobs find no node.",
        );
        let mut toolchains = self
            .toolchains
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for (name, nodes) in toolchains.iter_mut() {
            nodes.retain(|_, seen| seen.elapsed() < NODE_SEEN);
            let _ = writeln!(
                out,
                "pmev_toolchain_nodes{{toolchain=\"{name}\"}} {}",
                nodes.len()
            );
        }
        drop(toolchains);
        header(
            out,
            "pmev_central_members",
            "gauge",
            "Configured members whose nodes count as machines of the center.",
        );
        let _ = writeln!(out, "pmev_central_members {}", self.central_members.get());
        header(
            out,
            "pmev_members_without_formal_jobs",
            "gauge",
            "Members that get no formal jobs for a while, by reason.",
        );
        let mut limited = self
            .formal_limits
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        limited.retain(|_, seen| seen.elapsed() < NODE_SEEN);
        for reason in [FormalLimit::Certificates, FormalLimit::Faults] {
            let members = limited.keys().filter(|(of, _)| *of == reason).count();
            let _ = writeln!(
                out,
                "pmev_members_without_formal_jobs{{reason=\"{}\"}} {members}",
                reason.as_str()
            );
        }
        drop(limited);
        header(
            out,
            "pmev_trust_root_version",
            "gauge",
            "Active pack trust root version (0 when pack trust root is not configured).",
        );
        let _ = writeln!(
            out,
            "pmev_trust_root_version {}",
            self.trust_root_version.load(Ordering::Relaxed)
        );
        header(
            out,
            "pmev_outdated_trust_root_heartbeats_total",
            "counter",
            "Heartbeats from nodes holding a missing or outdated pack trust root version.",
        );
        let _ = writeln!(
            out,
            "pmev_outdated_trust_root_heartbeats_total {}",
            self.outdated_trust_root_heartbeats.get()
        );
        header(
            out,
            "pmev_outdated_trust_root_nodes",
            "gauge",
            "Recently seen nodes reporting a missing or outdated pack trust root version.",
        );
        let mut outdated = self
            .outdated_trust_root_nodes
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        outdated.retain(|_, seen| seen.elapsed() < NODE_SEEN);
        let _ = writeln!(out, "pmev_outdated_trust_root_nodes {}", outdated.len());
    }
}

pub fn header(out: &mut String, name: &str, kind: &str, help: &str) {
    let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} {kind}");
}
