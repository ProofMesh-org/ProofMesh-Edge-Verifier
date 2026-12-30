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

mod slurm;

use crate::edge_api::canary::{trust_record, write_back};
use crate::edge_api::dispatch::Demand;
use crate::edge_api::{EdgeEnvironment, PackIndex};
use crate::metrics::Metrics;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use pmev_cas::local_store::{LocalStore, Pinned, StoreError as CasError};
use pmev_cas::packfile::VerifiedManifest;
use pmev_cas::r2_fetcher::{FetchError, HttpFetcher, PackSource};
use pmev_cas::Hash;
use pmev_contract::cache_digest::digest_key;
use pmev_contract::edge_v2::{
    module_key64, CacheReport, CustodyChallenge, HeartbeatRequest, MemoryClass, OomReport,
    OomTrigger, PackRef, TrustState,
};
use pmev_contract::pm_v1::DRAFT_CAPABILITY;
use pmev_contract::tier::{MemoryTier, HOME_LEAF_ESTIMATE_MB};
use pmev_scheduler::chbl_router::{Closure, JobDemand, ModuleWeight, NodeSpec, Offer, Router};
use pmev_scheduler::custody::{Answer, CustodyLedger, GroupFile, SlicePlan, Verdict};
use pmev_scheduler::digest::{Baseline, BaselineFilter, Delta};
use pmev_scheduler::escalation::{
    Decision, EscalationPolicy, EscalationState, ReportBudget, ResourceEvidence, ResourceReport,
};
use pmev_store::{
    LeaseLookup, ResourceDecision, Store, StoreError, WaitingCursor, WaitingJob, WorkerRecord,
    WorkerReport,
};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::sync::watch;

/// Waiting jobs read per lane and step of a plan.
const PAGE: u32 = 256;
/// Steps of one plan. The first reads the head of the queue, the others go on where the
/// previous plan stopped, so every job is looked at after a bounded number of plans.
const STEPS: usize = 4;
const MAX_SLOTS: u32 = 16;
/// A node silent for this long is forgotten. Heartbeats come every 15 s.
const MAX_SILENCE_MS: u64 = 120_000;
const EVICT_INTERVAL_MS: u64 = 30_000;
const SWEEP_INTERVAL_MS: u64 = 1_000;
/// Two heartbeats and some slack, so that one lost message is not taken for a refusal.
/// Any deadline lets a node fetch the data in the meantime; see `custody`.
const CUSTODY_DEADLINE_MS: u64 = 35_000;
/// A job the store did not give to a worker is not planned for it again for this long.
const REFUSAL_MS: u64 = 3_000;
/// How long a job that ran out of memory is kept for a larger node.
const HOLD_MS: u64 = 30_000;
const CHALLENGE_INTERVAL_MS: u64 = 5 * 60_000;
/// After a failure the node may win its affinity back, but not at once.
const CHALLENGE_RETRY_MS: u64 = 10 * 60_000;
/// Runs of a member are counted over this time to see how often they fail.
pub const FAULT_WINDOW_MS: u64 = 60 * 60_000;
const MIN_FAULTS: u32 = 5;
const REFERENCE_CAPACITY: u64 = 1 << 30;
/// Modules per pack that nodes can be asked about. They are replaced one by one.
const REFERENCES_PER_PACK: usize = 8;
/// Larger modules are never asked about.
const MAX_REFERENCE_BYTES: u64 = 64 << 20;
const REFERENCE_INTERVAL: Duration = Duration::from_secs(600);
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

/// The files of one module of a pack, held to check custody answers.
struct Reference {
    pack: [u8; 32],
    files: Vec<Pinned>,
}

struct References {
    store: LocalStore,
    held: Mutex<Vec<Arc<Reference>>>,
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

/// Filter the offer class separately from the check against the actual sandbox cap.
fn memory_class(job: &WaitingJob) -> MemoryClass {
    if matches!(job.capability.as_str(), "lean4:l1" | DRAFT_CAPABILITY)
        && job.min_tier == MemoryTier::T1_16G
        && job.est_peak_ram_mb <= HOME_LEAF_ESTIMATE_MB
        && job.oom_escalations == 0
    {
        MemoryClass::Split
    } else {
        MemoryClass::Whole
    }
}

impl State {
    /// Enter a node, or bring its entry up to date.
    fn admit(&mut self, record: &WorkerRecord, trusted: bool, now_ms: u64) {
        let profile = &record.profile;
        let worker_id = profile.worker_id.as_str();
        let spec = NodeSpec {
            worker_id: worker_id.to_owned(),
            member_id: profile.member_id.clone(),
            tier: profile.memory_tier,
            slots: u32::from(profile.cpu_logical_cores).clamp(1, MAX_SLOTS),
            trusted,
        };
        let same = self.router.spec(worker_id).map(|known| {
            known.member_id == spec.member_id
                && known.tier == spec.tier
                && known.trusted == spec.trusted
        });
        if same == Some(false) {
            self.router.remove(worker_id);
        }
        if same != Some(true) {
            if let Err(error) = self.router.register(spec, now_ms) {
                tracing::warn!(%error, worker = worker_id, "node cannot be scheduled");
                return;
            }
        }
        self.router.touch(worker_id, now_ms);
        self.router
            .set_quarantined(worker_id, record.trust_state == TrustState::Quarantined);
    }

    /// Take in a cache report. A malformed one is ignored: the node is then asked for a
    /// new baseline or counts as empty.
    fn absorb(&mut self, worker_id: &str, report: &CacheReport) {
        if let Some(baseline) = &report.baseline {
            let filter = STANDARD
                .decode(&baseline.filter_b64)
                .ok()
                .and_then(|bytes| BaselineFilter::decode(&bytes).ok());
            match filter {
                Some(filter) => {
                    let baseline = Baseline {
                        incarnation: report.incarnation,
                        generation: baseline.generation,
                        covers_seq: baseline.covers_seq,
                        filter,
                    };
                    if let Some(Err(error)) = self.router.apply_baseline(worker_id, baseline) {
                        tracing::debug!(%error, worker = worker_id, "baseline ignored");
                    }
                }
                None => tracing::debug!(worker = worker_id, "malformed baseline ignored"),
            }
        }
        if report.delta_seq > 0 {
            let delta = Delta {
                incarnation: report.incarnation,
                seq: report.delta_seq,
                added: report.delta_added.clone(),
                evicted: report.delta_evicted.clone(),
            };
            if let Some(Err(error)) = self.router.apply_delta(worker_id, delta) {
                tracing::debug!(%error, worker = worker_id, "cache delta ignored");
            }
        }
    }

    /// The node's word counts for nothing until it passes a challenge.
    fn distrust(&mut self, worker_id: &str) {
        self.router.set_affinity(worker_id, false);
        self.router.reset_digest(worker_id);
    }

    /// Act on an answer. Returns what to record in the node's reputation.
    fn settle(&mut self, worker_id: &str, verdict: Verdict, now_ms: u64) -> Option<bool> {
        let (wait_ms, passed) = match verdict {
            Verdict::Ignored => return None,
            Verdict::Passed { .. } => {
                self.router.set_affinity(worker_id, true);
                (CHALLENGE_INTERVAL_MS, Some(true))
            }
            Verdict::Failed { reason, .. } => {
                tracing::info!(?reason, worker = worker_id, "cache custody failed");
                self.distrust(worker_id);
                (CHALLENGE_RETRY_MS, Some(false))
            }
            Verdict::Disclaimed { module_key } => {
                // Should it claim something else, it is asked again at once.
                self.router.mark_absent(worker_id, digest_key(&module_key));
                (0, None)
            }
        };
        self.asked.remove(worker_id);
        self.next_challenge
            .insert(worker_id.to_owned(), now_ms.saturating_add(wait_ms));
        passed
    }

    /// Regular upkeep. Returns the workers that stayed silent on a challenge although
    /// they were heard from.
    fn upkeep(&mut self, now_ms: u64) -> Vec<String> {
        let mut failed = Vec::new();
        if now_ms.saturating_sub(self.swept_ms) >= SWEEP_INTERVAL_MS {
            self.swept_ms = now_ms;
            for (worker, _) in self.custody.sweep_expired(now_ms) {
                // Either way it has to pass before its claims count again. A machine that
                // was switched off has done nothing wrong, though.
                self.distrust(&worker);
                if self.asked.remove(&worker) == Some(true) {
                    self.next_challenge
                        .insert(worker.clone(), now_ms.saturating_add(CHALLENGE_RETRY_MS));
                    failed.push(worker);
                } else {
                    self.next_challenge.remove(&worker);
                }
            }
            self.center_checks.retain(|_, (_, until)| *until > now_ms);
            self.held_back.retain(|_, until| *until > now_ms);
            self.refused.retain(|_, workers| {
                workers.retain(|(_, until)| *until > now_ms);
                !workers.is_empty()
            });
        }
        if now_ms.saturating_sub(self.evicted_ms) >= EVICT_INTERVAL_MS {
            self.evicted_ms = now_ms;
            self.policy.sweep(now_ms);
            for worker in self.router.evict_stale(now_ms, MAX_SILENCE_MS) {
                self.policy.forget(&worker);
            }
            let router = &self.router;
            self.central
                .retain(|worker, _| router.spec(worker).is_some());
            self.next_challenge.retain(|_, at| *at > now_ms);
        }
        failed
    }

    /// Whether a machine of the center took part lately that could run such a job.
    fn central_can_run(&self, environment: &str, tier: MemoryTier) -> bool {
        self.central.iter().any(|(worker, filters)| {
            filters
                .iter()
                .any(|f| f.environment_ids.iter().any(|e| e == environment))
                && self
                    .router
                    .spec(worker)
                    .is_some_and(|s| s.trusted && s.tier >= tier)
        })
    }

    fn demand(
        &self,
        scheduler: &Scheduler,
        lane_id: &str,
        job: &WaitingJob,
        now_ms: u64,
    ) -> JobDemand {
        let closure = scheduler
            .closures
            .get(&job.environment_id)
            .unwrap_or(&scheduler.no_closure);
        let mut barred_workers = job.backing_off.clone();
        let key = (lane_id.to_owned(), job.request_id.clone());
        let hold_until_ms = self.held_back.get(&key).copied().unwrap_or(0);
        if let Some(refused) = self.refused.get(&key) {
            barred_workers.extend(refused.iter().map(|(worker, _)| worker.clone()));
        }
        let mut demand = JobDemand {
            submitter: job.submitter_member_id.clone(),
            trusted_only: job.trusted_only,
            excluded_members: job.excluded_members.clone(),
            spent_members: job.spent_members.clone(),
            barred_workers,
            peak_ram_mb: job.est_peak_ram_mb,
            // Match before issuing a lease: the dispatch, store and execution spec
            // all use exactly the same cap, including on a whole-budget retry.
            memory_class: memory_class(job),
            // Glue (100), drafts (50) and `center_only` refutations (50) bypass CHBL
            // cache-affinity patience; trusted timeout confirmations (30), fresh formal
            // jobs (20), retries (5) and background repeats (0) keep cache affinity.
            urgent: job.priority >= pmev_store::PRIORITY_FAST,
            queued_at_ms: job.created_at_ms,
            preferred_tier: job.preferred_tier,
            hold_until_ms,
            ..JobDemand::new(closure.clone(), job.min_tier)
        };
        // An edge report can prefer one center lease, never bind later
        // votes or promotions. Recheck the actual offer and member fences
        // on every plan. A stale center poll can delay work by at most HOLD_MS.
        if !demand.trusted_only
            && job.capability != DRAFT_CAPABILITY
            && job.capability != pmev_scheduler::dag_l2::MODULE_CAPABILITY
            && self
                .center_checks
                .get(&key)
                .is_some_and(|&(epoch, until)| epoch == job.last_epoch && now_ms < until)
        {
            demand.trusted_only = self.central.iter().any(|(worker, filters)| {
                filters.iter().any(|f| {
                    f.lane_id == lane_id
                        && f.capabilities.contains(&job.capability)
                        && f.environment_ids.contains(&job.environment_id)
                }) && self.router.last_center_offer_allows(worker, &demand)
            });
        }
        demand
    }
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

    /// Only a committed named claim consumes share, never a speculative pick.
    pub(crate) fn dispatched(&self, pick: &Pick, job: &pmev_store::JobRecord) {
        if pick.backfill_until_ms.is_some() {
            self.metrics.scheduler_backfill_dispatches.add(1);
        }
        if job.schedule.canary_kind.is_none() {
            self.state()
                .policy
                .record(job.submitter_member_id.as_deref(), (self.clock)());
            if pick.exact_fit {
                self.metrics.scheduler_best_fit_hits.add(1);
            }
        }
    }

    /// Keep files to check custody answers against in `directory`. Without them, or
    /// before the first are loaded, no node is challenged.
    pub fn with_references(mut self, directory: &Path) -> Result<Self, CasError> {
        self.references = Some(References {
            store: LocalStore::open(directory, REFERENCE_CAPACITY)?,
            held: Mutex::default(),
        });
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

    /// A lost note about custody must not fail the message it came with.
    fn note_custody(&self, worker_id: &str, passed: bool) {
        if !passed && self.store.uptime_enabled() {
            if let Err(error) = self.store.record_custody_failure(worker_id, (self.clock)()) {
                tracing::warn!(%error, "failed to record custody failure for Points");
            }
        }
        let noted = self.store.update_trust(worker_id, move |trust| {
            let mut record = trust_record(trust);
            record.record_custody(passed);
            write_back(record, trust);
        });
        if let Err(error) = noted {
            tracing::warn!(%error, worker = worker_id, "custody result not recorded");
        }
    }

    /// Heap memory of all node digests, for the metrics. The budget bounds it.
    pub fn digest_bytes(&self) -> usize {
        self.state().router.digest_bytes()
    }

    // ----------------------------------------------------------- heartbeat

    /// Take in a heartbeat whose sender was authenticated. An unknown worker gets no
    /// advice; it has to send its profile first.
    pub fn heartbeat(
        &self,
        trusted: bool,
        request: &HeartbeatRequest,
    ) -> Result<Advice, StoreError> {
        let now_ms = (self.clock)();
        let worker_id = request.worker_id.as_str();
        let Some(record) = self.store.worker(worker_id)? else {
            return Ok(Advice::default());
        };
        let active = self.store.active_leases(worker_id, now_ms)?;
        let (silent, passed, need_baseline, due, warm) = {
            let mut state = self.state();
            state.admit(&record, trusted, now_ms);
            if state.router.set_in_flight(worker_id, active) {
                state
                    .policy
                    .heartbeat(&record.profile, request.cache.incarnation);
            }
            let mut passed = None;
            if let Some(response) = &request.custody_response {
                if let Some(nonce) = hash_of(&response.nonce) {
                    let answer = match &response.digest {
                        Some(digest) => Answer::Digest(digest),
                        None => Answer::NotHeld,
                    };
                    let verdict = state.custody.answer(worker_id, &nonce, answer, now_ms);
                    passed = state.settle(worker_id, verdict, now_ms);
                }
            }
            if let Some(heard) = state.asked.get_mut(worker_id) {
                *heard = true;
            }
            let silent = state.upkeep(now_ms);
            // After a failure the report below still counts as a claim to be checked.
            state.absorb(worker_id, &request.cache);
            let due = record.trust_state != TrustState::Quarantined
                && !state.asked.contains_key(worker_id)
                && state
                    .next_challenge
                    .get(worker_id)
                    .is_none_or(|at| *at <= now_ms);
            // The router may defer requesting a baseline until it has room.
            // In either case an unsynchronized digest says nothing about warmth.
            let warm = state
                .router
                .digest(worker_id)
                .filter(|d| self.store.uptime_enabled() && !d.needs_baseline())
                .map(|d| d.has_cached_keys());
            (
                silent,
                passed,
                state.router.wants_baseline(worker_id),
                due,
                warm,
            )
        };
        if self.store.uptime_enabled() {
            // Busy sandboxes don't advertise a free slot. Count only leases the
            // coordinator still sees, never worker-supplied busy-slot counts.
            self.store.record_heartbeat(
                worker_id,
                now_ms,
                request.sandbox_slots_free > 0 || active > 0,
                warm,
            )?;
        }
        if let Some(passed) = passed {
            self.note_custody(worker_id, passed);
        }
        for worker in silent {
            self.note_custody(&worker, false);
        }
        Ok(Advice {
            need_baseline,
            custody_challenge: due.then(|| self.challenge(worker_id, now_ms)).flatten(),
        })
    }

    /// Ask for a random slice of something the node claims to hold.
    fn challenge(&self, worker_id: &str, now_ms: u64) -> Option<CustodyChallenge> {
        let references = self.references.as_ref()?;
        let held = references.held().clone();
        let mut claimed: Vec<([u8; 32], Vec<&Pinned>)> = Vec::new();
        {
            let state = self.state();
            let digest = state.router.digest(worker_id)?;
            for reference in &held {
                if digest.contains(digest_key(&reference.pack)) {
                    claimed.push((reference.pack, reference.files.iter().collect()));
                    continue;
                }
                for file in &reference.files {
                    let key = *file.hash().as_bytes();
                    if digest.contains(digest_key(&key)) {
                        claimed.push((key, vec![file]));
                    }
                }
            }
        }
        if claimed.is_empty() {
            return None;
        }
        let [which, file, offset] = self.random_words()?;
        let (key, files) = &claimed[(which % claimed.len() as u64) as usize];
        let group: Vec<GroupFile> = files
            .iter()
            .map(|f| GroupFile {
                blake3: *f.hash().as_bytes(),
                len: f.len(),
            })
            .collect();
        let plan = SlicePlan::new(*key, &group, [file, offset]).ok()?;
        let source = files
            .iter()
            .find(|f| *f.hash().as_bytes() == plan.file_blake3())?;
        let slice = match read_slice(source, plan.offset(), plan.len()) {
            Ok(slice) => slice,
            Err(error) => {
                tracing::warn!(kind = ?error.kind(), "reference file unreadable");
                return None;
            }
        };
        let seed = self.random::<32>()?;
        let mut state = self.state();
        let challenge = state
            .custody
            .issue(worker_id, plan, &slice, &seed, now_ms)
            .ok()?;
        state.asked.insert(worker_id.to_owned(), false);
        Some(CustodyChallenge {
            file_blake3: Hash::from_bytes(challenge.file_blake3).to_hex().to_string(),
            byte_offset: challenge.byte_offset,
            nonce: Hash::from_bytes(challenge.nonce).to_hex().to_string(),
        })
    }

    // ---------------------------------------------------------- references

    /// Fetch one more module of `pack` to ask nodes about. When enough are held, it
    /// takes the place of the oldest.
    pub fn load_reference(
        &self,
        fetcher: &HttpFetcher,
        pack: &PackRef,
        manifest: &VerifiedManifest,
    ) -> Result<(), FetchError> {
        let Some(references) = &self.references else {
            return Ok(());
        };
        let root = *manifest.lcas_root.as_bytes();
        let known: HashSet<Hash> = references
            .held()
            .iter()
            .flat_map(|r| r.files.iter().map(Pinned::hash))
            .collect();
        let suitable: Vec<&str> = manifest
            .modules
            .iter()
            .filter(|m| {
                let bytes: u64 = m.files.iter().map(|f| f.raw_len).sum();
                bytes <= MAX_REFERENCE_BYTES
                    && !m.files.is_empty()
                    && !m
                        .files
                        .iter()
                        .any(|f| f.raw_len == 0 || known.contains(&f.hash))
            })
            .map(|m| m.name.as_str())
            .collect();
        let Some([word]) = self.random_words().filter(|_| !suitable.is_empty()) else {
            return Ok(());
        };
        let name = suitable[(word % suitable.len() as u64) as usize];
        let outboard = fetcher.fetch_outboard(&pack.outboard_url, manifest.lcas_root, pack.size)?;
        let dictionary = match &pack.dictionary_url {
            Some(url) => fetcher.fetch_dictionary(url, manifest)?,
            None => None,
        };
        let source = PackSource {
            lcas_url: &pack.r2_url,
            manifest,
            outboard: &outboard,
            dictionary: dictionary.as_ref(),
        };
        let files = fetcher
            .install_modules(source, &references.store, &[name])?
            .into_iter()
            .flat_map(|module| module.files)
            .map(|resolved| resolved.file)
            .collect();
        let evicted = {
            let mut held = references.held();
            let evicted = if held.iter().filter(|r| r.pack == root).count() >= REFERENCES_PER_PACK {
                held.iter()
                    .position(|r| r.pack == root)
                    .map(|oldest| held.remove(oldest))
            } else {
                None
            };
            held.push(Arc::new(Reference { pack: root, files }));
            evicted
        };
        // Drop the retired Reference outside the lock so its Pinned handles release,
        // then immediately reclaim unpinned custody files from tmpfs instead of letting
        // dead references accumulate up to the 1 GiB REFERENCE_CAPACITY ceiling.
        if let Some(retired) = evicted {
            drop(retired);
            references.store.shrink_to(0);
        }
        Ok(())
    }

    /// Keep the references of all packs filled and changing until shutdown.
    pub(crate) async fn keep_references(
        self: Arc<Self>,
        index: Arc<PackIndex>,
        mut shutdown: watch::Receiver<bool>,
    ) {
        let cancel = Arc::new(AtomicBool::new(false));
        loop {
            let (this, index, stop) = (self.clone(), index.clone(), cancel.clone());
            let mut work =
                tokio::task::spawn_blocking(move || this.refresh_references(&index, stop));
            tokio::select! {
                () = crate::http_util::stopped(&mut shutdown) => {
                    cancel.store(true, Ordering::Relaxed);
                    // Scheduler owns a Store. A detached refresh would keep
                    // SQLite locked even after graceful shutdown has finished.
                    let _ = work.await;
                    return;
                }
                _ = &mut work => {}
            }
            tokio::select! {
                () = crate::http_util::stopped(&mut shutdown) => return,
                () = tokio::time::sleep(REFERENCE_INTERVAL) => {}
            }
        }
    }

    fn refresh_references(&self, index: &PackIndex, cancel: Arc<AtomicBool>) {
        let Some(references) = &self.references else {
            return;
        };
        let fetcher = index.fetcher().with_cancel(cancel.clone());
        for pack in &self.packs {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            let Some(manifest) = index.manifest(&pack.bao_root) else {
                continue;
            };
            let root = *manifest.lcas_root.as_bytes();
            let held = references.held().iter().filter(|r| r.pack == root).count();
            for _ in 0..REFERENCES_PER_PACK.saturating_sub(held).max(1) {
                let Some(pack) = index.for_read(pack) else {
                    tracing::warn!(pack = %pack.pack_id, "cannot authorize custody read");
                    break;
                };
                if let Err(error) = self.load_reference(&fetcher, &pack, &manifest) {
                    tracing::warn!(kind = ?error.kind(), pack = %pack.pack_id, "no custody reference");
                    break;
                }
            }
        }
    }

    // ----------------------------------------------------------- placement

    /// Choose jobs for the nodes that wait for one, at most one each. The caller claims
    /// them by name; it may also leave a pick unused.
    pub(crate) fn plan(&self, seekers: &[Seeker<'_>]) -> Result<Vec<Pick>, StoreError> {
        let now_ms = (self.clock)();
        let mut lanes: Vec<&str> = Vec::new();
        let mut classes: Vec<(&str, &str)> = Vec::new();
        let mut environments: Vec<&str> = Vec::new();
        for filter in seekers.iter().flat_map(|s| &s.demand.filters) {
            if !lanes.contains(&filter.lane_id.as_str()) {
                lanes.push(&filter.lane_id);
            }
            for capability in &filter.capabilities {
                let class = (filter.lane_id.as_str(), capability.as_str());
                if !classes.contains(&class) {
                    classes.push(class);
                }
            }
            for environment in &filter.environment_ids {
                if !environments.contains(&environment.as_str()) {
                    environments.push(environment);
                }
            }
        }
        // Both lists come from the configuration and are short. What does not fit the masks
        // is left out, never given to a node that cannot run it.
        if classes.len() > 64 || environments.len() > 64 {
            tracing::warn!("too many capabilities or environments; some jobs are not placed");
        }
        let bit = |index: Option<usize>| index.filter(|i| *i < 64).map_or(0, |i| 1u64 << i);
        let class_bit = |lane: &str, capability: &str| {
            bit(classes.iter().position(|c| *c == (lane, capability)))
        };
        let environment_bit = |id: &str| bit(environments.iter().position(|e| *e == id));

        let mut unknown = Vec::new();
        {
            let state = self.state();
            for seeker in seekers {
                let id = &seeker.demand.worker_id;
                let spec = state.router.spec(id);
                if spec.is_none_or(|s| s.trusted != seeker.demand.trusted) {
                    unknown.push((id, seeker.demand.trusted));
                }
            }
        }
        // After a restart nodes ask for work before their next heartbeat.
        let mut records = Vec::with_capacity(unknown.len());
        for (id, trusted) in unknown {
            if let Some(record) = self.store.worker(id)? {
                records.push((record, trusted));
            }
        }
        let silent = {
            let mut state = self.state();
            let silent = state.upkeep(now_ms);
            for (record, trusted) in &records {
                state.admit(record, *trusted, now_ms);
            }
            state.router.clear_waiting();
            for seeker in seekers {
                let id = &seeker.demand.worker_id;
                let mut offer = Offer {
                    classes: 0,
                    memory_cap_mb: seeker.demand.memory_cap_mb,
                    memory_class: seeker.demand.memory_class,
                    environments: 0,
                };
                for filter in &seeker.demand.filters {
                    for id in &filter.environment_ids {
                        offer.environments |= environment_bit(id);
                    }
                    for capability in &filter.capabilities {
                        offer.classes |= class_bit(&filter.lane_id, capability);
                    }
                }
                if seeker.demand.trusted {
                    state
                        .central
                        .insert(id.clone(), seeker.demand.filters.clone());
                }
                state.router.touch(id, now_ms);
                state.router.set_slots(id, seeker.slots.clamp(1, MAX_SLOTS));
                state.router.set_in_flight(id, seeker.active_leases);
                // A Whole probe is useful even when the queue is empty or
                // the node cannot take any of its jobs.
                if state.router.set_offer(id, offer) {
                    state.policy.observe(seeker.demand, now_ms);
                }
            }
            silent
        };
        for worker in silent {
            self.note_custody(&worker, false);
        }

        let offers: Vec<_> = seekers
            .iter()
            .map(|s| (s.demand.worker_id.as_str(), s.demand.memory_cap_mb))
            .collect();
        let mut found = Vec::new();
        let mut heads = self.state().policy.heads(seekers);
        let mut seen = HashSet::new();
        let mut ends: HashMap<&str, WaitingCursor> = HashMap::new();
        for step in 0..STEPS {
            for &lane in &lanes {
                let after = match step {
                    0 => None,
                    1 => match self
                        .state()
                        .resume
                        .get(lane)
                        .copied()
                        .or(ends.get(lane).copied())
                    {
                        Some(cursor) => Some(cursor),
                        None => continue,
                    },
                    _ => match ends.get(lane) {
                        Some(cursor) => Some(*cursor),
                        None => continue,
                    },
                };
                let mut page = self.store.waiting_jobs(lane, after, PAGE, now_ms)?;
                let more = page.len() == PAGE as usize;
                let end = page.last().filter(|_| more).map(|job| job.cursor);
                match end {
                    Some(cursor) => drop(ends.insert(lane, cursor)),
                    None => drop(ends.remove(lane)),
                }
                if step > 0 {
                    // At the end of the queue, start over behind the first page.
                    let mut state = self.state();
                    match end {
                        Some(cursor) => drop(state.resume.insert(lane.to_owned(), cursor)),
                        None => drop(state.resume.remove(lane)),
                    }
                }
                if let Some(mut reserved) = heads.remove(lane) {
                    reserved.retain(|r| !page.iter().any(|job| job.cursor == *r));
                    if !reserved.is_empty() {
                        page.extend(self.store.waiting_reserved(lane, &reserved, now_ms)?);
                    }
                }
                page.retain(|job| seen.insert((lane, job.request_id.clone())));
                self.store
                    .mark_resource_backoffs(&mut page, &offers, now_ms)?;
                found.extend(page.into_iter().map(|job| (lane, job)));
            }
            if ends.is_empty() {
                break;
            }
        }
        if found.is_empty() {
            return Ok(Vec::new());
        }
        let active = self.store.active_allocations(now_ms)?;
        let mut state = self.state();
        let demands = found
            .iter()
            .map(|(lane, job)| JobDemand {
                classes: class_bit(lane, &job.capability),
                environments: environment_bit(&job.environment_id),
                ..state.demand(self, lane, job, now_ms)
            })
            .collect();
        let (picks, reservations) = state.place(seekers, &found, demands, active, now_ms);
        self.metrics
            .scheduler_backfill_reservations
            .add(reservations);
        Ok(picks)
    }

    /// The store did not give out a pick. Others get a chance at the job before the same
    /// worker is chosen again.
    pub fn refused(&self, pick: &Pick) {
        let until = (self.clock)().saturating_add(REFUSAL_MS);
        self.state()
            .refused
            .entry((pick.lane_id.clone(), pick.request_id.clone()))
            .or_default()
            .push((pick.worker_id.clone(), until));
    }

    /// Whether a machine of the center that asked for work lately could run such a job.
    /// Right after a restart the answer is no until one asks again.
    pub fn center_can_run(&self, environment_id: &str, tier: MemoryTier) -> bool {
        self.state().central_can_run(environment_id, tier)
    }

    /// Whether `worker_id`'s latest accepted cache digest claims to hold `key`
    /// (a pack `bao_root` key or a file BLAKE3 key produced by [`module_key64`]).
    pub fn worker_has_key(&self, worker_id: &str, key: u64) -> bool {
        self.state()
            .router
            .digest(worker_id)
            .is_some_and(|digest| digest.contains(key))
    }

    // ---------------------------------------------------------- escalation

    /// Applied only after the first successful submission of this edge lease.
    pub(crate) fn prefer_center_once(&self, lease: &LeaseLookup) -> ResourceReportEffect {
        ResourceReportEffect {
            center_check: Some((
                lease.lane_id.clone(),
                lease.lease.request_id.clone(),
                lease.lease.epoch,
            )),
            now_ms: (self.clock)(),
            ..Default::default()
        }
    }

    /// Decide what follows a report of too little memory and immediately apply the
    /// scheduler-side budget and hold-back updates.
    pub fn resource_report(
        &self,
        lease: &LeaseLookup,
        worker_id: &str,
        trusted: bool,
        report: &OomReport,
    ) -> Result<WorkerReport, StoreError> {
        let (worker_report, effect) =
            self.prepare_resource_report(lease, worker_id, trusted, report)?;
        self.commit_resource_report(effect);
        Ok(worker_report)
    }

    /// Compute the [`WorkerReport`] for an OOM report without mutating [`ReportBudget`] or
    /// `held_back`. Call [`Scheduler::commit_resource_report`] only after `store.submit`
    /// commits without replay.
    pub fn prepare_resource_report(
        &self,
        lease: &LeaseLookup,
        worker_id: &str,
        trusted: bool,
        report: &OomReport,
    ) -> Result<(WorkerReport, ResourceReportEffect), StoreError> {
        let now_ms = (self.clock)();
        let request_id = &lease.lease.request_id;
        let record = self
            .store
            .worker(worker_id)?
            .ok_or(StoreError::UnknownWorker)?;
        let member_id = record.profile.member_id;
        let before = self.store.escalation(&lease.lane_id, request_id)?;
        let (min_tier, preferred_tier, escalations, allowed, trusted_only) = match &before {
            Some(b) => (
                b.min_tier,
                b.preferred_tier,
                b.escalations,
                b.escalation_allowed,
                b.trusted_only,
            ),
            // The answer must not tell a canary from a job.
            None => (MemoryTier::T1_16G, MemoryTier::T1_16G, 0, true, false),
        };
        let saved = before.as_ref().and_then(|b| b.state.as_deref());
        let mut state = saved
            .and_then(EscalationState::from_json)
            .unwrap_or_else(|| {
                // Waiting in the queue is free, see decision D29.
                let first_start_ms = before
                    .as_ref()
                    .and_then(|b| b.first_started_at_ms)
                    .unwrap_or(lease.lease.acquired_at_ms);
                let policy = if allowed {
                    EscalationPolicy::leaf(first_start_ms)
                } else {
                    EscalationPolicy::glue(first_start_ms)
                };
                let escalations = u8::try_from(escalations).unwrap_or(u8::MAX);
                EscalationState::new(policy, min_tier, escalations)
            });
        if trusted_only {
            state.restrict_to_trusted();
        }
        let numbers = ResourceReport {
            worker_id,
            member_id: &member_id,
            worker_tier: lease.worker_tier,
            trusted,
            evidence: match report.trigger {
                OomTrigger::MemoryMax => ResourceEvidence::MemoryCap,
                // The message has no figures; the trigger stands for these.
                OomTrigger::PsiThrash => ResourceEvidence::PressureStall {
                    stalled_percent: 20,
                    duration_ms: 60_000,
                },
            },
            peak_bytes: (u64::from(report.peak_rss_mb) + u64::from(report.peak_zram_mb)) * MIB,
            limit_bytes: u64::from(lease.memory_cap_mb) * MIB,
            attempt: lease.lease.attempt,
        };
        let environment = self
            .store
            .job(&lease.lane_id, request_id)?
            .map(|job| job.request.environment_id);
        let (decision, spent_budget) = {
            let shared = self.state();
            let central = environment
                .is_some_and(|id| shared.central_can_run(&id, lease.worker_tier.max(min_tier)));
            state.preview(&shared.budget, &numbers, central, now_ms)
        };
        let hold_back = matches!(decision, Decision::Retry { escalated, .. } if escalated)
            .then(|| (lease.lane_id.clone(), request_id.clone()));
        let effect = if !trusted && numbers.low_peak_memory() {
            self.prefer_center_once(lease)
        } else {
            ResourceReportEffect {
                budget_member: spent_budget.then(|| member_id.clone()),
                hold_back,
                now_ms,
                center_check: None,
            }
        };
        let mut detail = format!(
            "{} peak_rss_mb={} peak_zram_mb={} limit_mb={}",
            match report.trigger {
                OomTrigger::MemoryMax => "memory_max",
                OomTrigger::PsiThrash => "psi_thrash",
            },
            report.peak_rss_mb,
            report.peak_zram_mb,
            lease.memory_cap_mb,
        );
        let next = match decision {
            Decision::Retry {
                min_tier,
                min_offer_mb,
                preferred_tier,
                trusted_only,
                ..
            } => ResourceDecision::Retry {
                min_tier,
                min_offer_mb,
                preferred_tier,
                trusted_only,
            },
            Decision::Finish(terminal) => {
                detail = format!("{}; {detail}", terminal.detail);
                ResourceDecision::Finish
            }
            // The job has moved up while this node was running it.
            Decision::Stale => ResourceDecision::Retry {
                min_tier,
                min_offer_mb: 0,
                preferred_tier,
                trusted_only,
            },
        };
        let exclude_member = !trusted
            && state
                .excluded_members()
                .iter()
                .any(|m| m.eq_ignore_ascii_case(&member_id));
        Ok((
            WorkerReport::OomExceededTier {
                detail,
                next,
                exclude_member,
                state: state.to_json(),
            },
            effect,
        ))
    }

    /// Apply the deferred scheduler state mutations from [`Scheduler::prepare_resource_report`]
    /// once the corresponding submission has committed in the store.
    pub fn commit_resource_report(&self, effect: ResourceReportEffect) {
        if effect.budget_member.is_none()
            && effect.hold_back.is_none()
            && effect.center_check.is_none()
        {
            return;
        }
        let mut shared = self.state();
        if let Some((lane, request, epoch)) = effect.center_check {
            shared.center_checks.insert(
                (lane, request),
                (epoch, effect.now_ms.saturating_add(HOLD_MS)),
            );
        }
        if let Some(member_id) = effect.budget_member {
            let _ = shared.budget.record_spend(&member_id, effect.now_ms);
        }
        if let Some(key) = effect.hold_back {
            shared
                .held_back
                .insert(key, effect.now_ms.saturating_add(HOLD_MS));
        }
    }
}

/// Deferred scheduler-side mutations produced by [`Scheduler::prepare_resource_report`].
#[derive(Debug, Clone, Default)]
pub struct ResourceReportEffect {
    center_check: Option<(String, String, u64)>,
    budget_member: Option<String>,
    hold_back: Option<(String, String)>,
    now_ms: u64,
}

impl References {
    fn held(&self) -> MutexGuard<'_, Vec<Arc<Reference>>> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests;

fn read_slice(file: &Pinned, offset: u64, len: u64) -> std::io::Result<Vec<u8>> {
    let mut source = file.open()?;
    source.seek(SeekFrom::Start(offset))?;
    // At most one slice of 4 KiB.
    let mut slice = vec![0; len as usize];
    source.read_exact(&mut slice)?;
    Ok(slice)
}
