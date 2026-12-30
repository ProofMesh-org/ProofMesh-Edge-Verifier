//! Placement, cache custody and escalation for the edge listener.
//!
//! [`Scheduler`] ties the pure logic of `pmev-scheduler` to the store. It decides who
//! should run what; the store checks every claim and every escalation again. All calls
//! block and belong on a blocking thread. Time and randomness come from the caller.
//!
//! What survives a restart is in the store: escalation state, excluded members, trust.
//! Cache digests, open challenges and the quota of believed resource reports are not
//! kept; nodes send their digests again when asked.
//!
//! `trusted` always means a machine of the center itself, by configuration. A role the
//! Host gave to a member does not count.

mod custody_pool;
mod escalation;
mod heartbeat;
mod placement;
mod references;
mod slurm;

pub use custody_pool::ReferenceLoad;
use custody_pool::References;
pub use escalation::ResourceReportEffect;

use crate::edge_api::dispatch::Demand;
use crate::edge_api::EdgeEnvironment;
use crate::metrics::Metrics;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use pmev_cas::local_store::StoreError as CasError;
use pmev_cas::packfile::VerifiedManifest;
use pmev_cas::r2_fetcher::{FetchError, HttpFetcher};
use pmev_cas::Hash;
use pmev_contract::cache_digest::digest_key;
use pmev_contract::edge_v2::{
    module_key64, CacheReport, CustodyChallenge, HeartbeatRequest, MemoryClass, OomReport,
    OomTrigger, PackRef,
};
use pmev_contract::tier::MemoryTier;
use pmev_scheduler::chbl_router::{Closure, ModuleWeight, Router};
use pmev_scheduler::custody::{Answer, CustodyLedger, Verdict};
use pmev_scheduler::digest::BaselineFilter;
use pmev_scheduler::escalation::ReportBudget;
use pmev_store::{Store, WaitingCursor};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

// Keep the original scheduling target for tracing filters.
const LOG_TARGET: &str = module_path!();

const MAX_SLOTS: u32 = 16;
/// Two heartbeats and some slack, so that one lost message is not taken for a refusal.
/// Any deadline lets a node fetch the data in the meantime; see `custody`.
const CUSTODY_DEADLINE_MS: u64 = 35_000;
/// A job the store did not give to a worker is not planned for it again for this long.
const REFUSAL_MS: u64 = 3_000;
/// How long a job that ran out of memory is kept for a larger node.
const HOLD_MS: u64 = 30_000;
/// Runs of a member are counted over this time to see how often they fail.
pub const FAULT_WINDOW_MS: u64 = 60 * 60_000;
const MIN_FAULTS: u32 = 5;
/// Modules per pack that nodes can be asked about. They are replaced one by one.
const REFERENCES_PER_PACK: usize = 8;
/// Larger modules are never asked about.
const MAX_REFERENCE_BYTES: u64 = 64 << 20;
const MIB: u64 = 1 << 20;

pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;
/// Fills the buffer from the operating system; `false` if it could not.
pub type Entropy = Arc<dyn Fn(&mut [u8]) -> bool + Send + Sync>;

/// What the scheduler adds to the answer to a heartbeat.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Advice {
    pub need_baseline: bool,
    pub custody_challenge: Option<CustodyChallenge>,
}

/// A node with an open claim.
pub(crate) struct Seeker<'a> {
    pub demand: &'a Demand,
    pub active_leases: u32,
    /// Leases it may hold at once.
    pub slots: u32,
}

/// A job for a node, to be claimed by name. Never a canary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pick {
    pub worker_id: String,
    pub lane_id: String,
    pub request_id: String,
    /// The selected job's capability matters when a worker offers both L1 modes.
    pub is_draft: bool,
    pub(crate) backfill_until_ms: Option<u64>,
    pub(crate) exact_fit: bool,
}

impl Pick {
    pub(crate) fn within_reservation(&self, now: u64, timeout_secs: u32) -> bool {
        self.backfill_until_ms
            .is_none_or(|until| slurm::finishes_by(now, timeout_secs, until))
    }
}

#[derive(Default)]
struct State {
    router: Router,
    policy: slurm::Policy,
    /// Challenged workers, and whether they were heard from since.
    asked: HashMap<String, bool>,
    custody: CustodyLedger,
    /// Earliest time of the next challenge, by worker.
    next_challenge: HashMap<String, u64>,
    budget: ReportBudget,
    /// Where the next plan goes on reading, by lane.
    resume: HashMap<String, WaitingCursor>,
    /// Keep the original filters because class and environment bits are plan-local.
    central: HashMap<String, Vec<pmev_store::ClaimFilter>>,
    /// (lane, request) -> (reporting lease epoch, expiry). Never a durable trust gate.
    center_checks: HashMap<(String, String), (u64, u64)>,
    /// `(lane, request)` to workers and the time until which they are left out.
    refused: HashMap<(String, String), Vec<(String, u64)>>,
    /// Until when a job that ran out of memory waits for a larger node that is online but
    /// not asking for work. Lost in a restart, which only ends the wait.
    held_back: HashMap<(String, String), u64>,
    evicted_ms: u64,
    swept_ms: u64,
}

pub struct Scheduler {
    metrics: Arc<Metrics>,
    store: Store,
    /// By environment.
    closures: HashMap<String, Arc<Closure>>,
    no_closure: Arc<Closure>,
    references: Option<References>,
    packs: Vec<PackRef>,
    clock: Clock,
    entropy: Entropy,
    state: Mutex<State>,
}

fn hash_of(hex: &str) -> Option<[u8; 32]> {
    Some(*Hash::from_hex(hex).ok()?.as_bytes())
}

/// What a node must hold to run jobs of an environment. Every job of an environment uses
/// all of its packs.
fn closure_of(environment: &EdgeEnvironment) -> Option<Closure> {
    let mut packs: Vec<ModuleWeight> = Vec::new();
    for pack in &environment.base_packs {
        let key = module_key64(&pack.bao_root)?;
        if !packs.iter().any(|p| p.key == key) {
            packs.push(ModuleWeight {
                key,
                bytes: pack.size,
            });
        }
    }
    Closure::new(&[], &packs).ok()
}

/// Whether a member should get no formal jobs for now, see decision D33 + Wave 12 RT-1.
/// `runs` and `faults` are its started jobs and countable faults (plus hoarded unstarted
/// expiries) within [`FAULT_WINDOW_MS`], excluding resource limits and honest wall-clock
/// timeouts. Tightening from `>= 50%` to `> 25%` (`faults * 4 > runs`) closes the 40%–49%
/// gray-hat silent-dropper evasion window while keeping honest nodes (`p <= 2%`) at <1e-6
/// false-positive probability and requiring `faults >= MIN_FAULTS` (5) so small samples
/// (`runs < MIN_FAULTS`) are never early-killed.
pub fn fault_rate_exceeded(runs: u32, faults: u32) -> bool {
    faults >= MIN_FAULTS && u64::from(faults) * 4 > u64::from(runs)
}

#[cfg(test)]
mod grayhat_d33_tests {
    use super::{fault_rate_exceeded, MIN_FAULTS};

    #[test]
    fn grayhat_40pct_caught_while_25pct_exact_and_honest_1_to_2pct_safe() {
        // 40%–45% gray-hat silent droppers (previously escaped >=50%) MUST be caught.
        assert!(fault_rate_exceeded(20, 8));
        assert!(fault_rate_exceeded(20, 9));
        assert!(fault_rate_exceeded(15, 6));
        assert!(fault_rate_exceeded(19, 5));
        // Exact 25.0% boundary is NOT exceeded (strict `> 25%`).
        assert!(!fault_rate_exceeded(20, 5));
        // Honest workers with 1%–2% transient faults (and even flaky 5%–10%) incur 0 misban.
        assert!(!fault_rate_exceeded(100, 1));
        assert!(!fault_rate_exceeded(100, 2));
        assert!(!fault_rate_exceeded(200, 4));
        assert!(!fault_rate_exceeded(100, 5));
        assert!(!fault_rate_exceeded(50, 5));
    }

    #[test]
    fn small_sample_below_min_faults_never_early_kills() {
        assert_eq!(MIN_FAULTS, 5);
        for runs in 0..MIN_FAULTS {
            assert!(
                !fault_rate_exceeded(runs, runs),
                "must not early-kill when runs={runs} < MIN_FAULTS"
            );
        }
        assert!(fault_rate_exceeded(MIN_FAULTS, MIN_FAULTS));
    }
}

impl Scheduler {
    pub fn new(
        store: Store,
        environments: &BTreeMap<String, EdgeEnvironment>,
        clock: Clock,
        entropy: Entropy,
    ) -> Self {
        let no_closure = Arc::new(Closure::empty());
        let mut closures = HashMap::new();
        let mut packs: Vec<PackRef> = Vec::new();
        for (id, environment) in environments {
            match closure_of(environment) {
                Some(closure) => drop(closures.insert(id.clone(), Arc::new(closure))),
                None => tracing::warn!(
                    environment = %id,
                    "packs cannot be weighed; its jobs are placed by load only"
                ),
            }
            for pack in &environment.base_packs {
                if !packs.iter().any(|p| p.bao_root == pack.bao_root) {
                    packs.push(pack.clone());
                }
            }
        }
        Self {
            store,
            closures,
            metrics: Arc::default(),
            no_closure,
            references: None,
            packs,
            clock,
            entropy,
            state: Mutex::new(State {
                custody: CustodyLedger::new(CUSTODY_DEADLINE_MS),
                ..State::default()
            }),
        }
    }

    pub(crate) fn with_metrics(mut self, metrics: Arc<Metrics>) -> Self {
        self.metrics = metrics;
        self
    }

    /// Enable memory-only references. Leave any legacy directory untouched.
    pub fn with_references(mut self, _directory: &Path) -> Result<Self, CasError> {
        self.references = Some(References::default());
        Ok(self)
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn random<const N: usize>(&self) -> Option<[u8; N]> {
        let mut bytes = [0; N];
        (self.entropy)(&mut bytes).then_some(bytes)
    }

    fn random_words<const N: usize>(&self) -> Option<[u64; N]> {
        let mut words = [0; N];
        for word in &mut words {
            *word = u64::from_le_bytes(self.random()?);
        }
        Some(words)
    }
}

#[cfg(test)]
mod tests;
