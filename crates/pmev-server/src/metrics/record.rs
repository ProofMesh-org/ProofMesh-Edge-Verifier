use super::{CanaryLane, CanaryStock, CapacityReports, FormalLimit, Metrics, NODE_SEEN};
use std::collections::BTreeSet;
use std::sync::atomic::Ordering;
use std::sync::PoisonError;
use std::time::Instant;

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
}
