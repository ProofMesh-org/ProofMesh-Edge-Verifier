//! Worker admission, cache digests and custody challenges.

use super::{
    digest_key, hash_of, Advice, Answer, BaselineFilter, CacheReport, Engine, HeartbeatRequest,
    Scheduler, State, Verdict, LOG_TARGET, MAX_SLOTS, STANDARD,
};
use crate::edge_api::canary::{trust_record, write_back};
use pmev_contract::edge_v2::TrustState;
use pmev_scheduler::chbl_router::NodeSpec;
use pmev_scheduler::digest::{Baseline, Delta};
use pmev_store::{StoreError, WorkerRecord};

/// A node silent for this long is forgotten. Heartbeats come every 15 s.
const MAX_SILENCE_MS: u64 = 120_000;
const EVICT_INTERVAL_MS: u64 = 30_000;
const SWEEP_INTERVAL_MS: u64 = 1_000;
const CHALLENGE_INTERVAL_MS: u64 = 5 * 60_000;
/// After a failure the node may win its affinity back, but not at once.
const CHALLENGE_RETRY_MS: u64 = 10 * 60_000;

impl State {
    /// Enter a node, or bring its entry up to date.
    pub(super) fn admit(&mut self, record: &WorkerRecord, trusted: bool, now_ms: u64) {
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
                tracing::warn!(target: LOG_TARGET, %error, worker = worker_id, "node cannot be scheduled");
                return;
            }
        }
        self.router.touch(worker_id, now_ms);
        self.router
            .set_quarantined(worker_id, record.trust_state == TrustState::Quarantined);
    }

    /// Take in a cache report. A malformed one is ignored: the node is then asked for a
    /// new baseline or counts as empty.
    pub(super) fn absorb(&mut self, worker_id: &str, report: &CacheReport) {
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
                        tracing::debug!(target: LOG_TARGET, %error, worker = worker_id, "baseline ignored");
                    }
                }
                None => {
                    tracing::debug!(target: LOG_TARGET, worker = worker_id, "malformed baseline ignored")
                }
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
                tracing::debug!(target: LOG_TARGET, %error, worker = worker_id, "cache delta ignored");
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
                tracing::info!(target: LOG_TARGET, ?reason, worker = worker_id, "cache custody failed");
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
    pub(super) fn upkeep(&mut self, now_ms: u64) -> Vec<String> {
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
}

impl Scheduler {
    /// Sweep failures have no heartbeat slot of their own.
    pub(super) fn note_sweep_failure(&self, worker_id: &str, now_ms: u64) {
        if let Err(error) = self.store.record_custody_failure(worker_id, now_ms) {
            tracing::warn!(target: LOG_TARGET, %error, "failed to record custody failure for Points");
        }
        self.update_custody_trust(worker_id, false);
    }

    /// A lost note about custody must not fail the message it came with.
    fn update_custody_trust(&self, worker_id: &str, passed: bool) {
        let noted = self.store.update_trust(worker_id, move |trust| {
            let mut record = trust_record(trust);
            record.record_custody(passed);
            write_back(record, trust);
        });
        if let Err(error) = noted {
            tracing::warn!(target: LOG_TARGET, %error, worker = worker_id, "custody result not recorded");
        }
    }

    /// Heap memory of all node digests, for the metrics. The budget bounds it.
    pub fn digest_bytes(&self) -> usize {
        self.state().router.digest_bytes()
    }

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
            // Record failure with this heartbeat, even if it also resynced
            // the digest. A separate write could cross a window boundary.
            let warm = if !self.store.uptime_enabled() {
                None
            } else if passed == Some(false) {
                Some(false)
            } else {
                state.router.digest(worker_id).and_then(|d| d.warmth())
            };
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
            self.update_custody_trust(worker_id, passed);
        }
        for worker in silent {
            self.note_sweep_failure(&worker, now_ms);
        }
        Ok(Advice {
            need_baseline,
            custody_challenge: due.then(|| self.challenge(worker_id, now_ms)).flatten(),
        })
    }

    /// Whether `worker_id`'s latest accepted cache digest claims to hold `key`
    /// (a pack `bao_root` key or a file BLAKE3 key produced by [`module_key64`](pmev_contract::edge_v2::module_key64)).
    pub fn worker_has_key(&self, worker_id: &str, key: u64) -> bool {
        self.state()
            .router
            .digest(worker_id)
            .is_some_and(|digest| digest.contains(key))
    }
}
