//! Select pending certificates fairly and submit them to available kernels.

use super::{lock, pause, Attached, CentralReview, State, Work, LOG_TARGET};
use crate::edge_api::settle::is_dag;
use crate::now_ms;
use pmev_arbiter::final_review::ReviewJob;
use pmev_contract::pm_v1::{FailureClass, Outcome};
use pmev_store::{CentralAttempt, PendingVerification, StoreError};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::time::{Duration, Instant};

const BATCH: u32 = 1_000;
const REMINDER: Duration = Duration::from_secs(10 * 60);
/// Certificates up to 256 KiB enter the fast central-review lane (P50 ~10.8 s vs >2 MiB
/// P95 ~136 s in live telemetry). Records with `kproof_size_bytes == None` are placed
/// conservatively in the slow lane so unknown/legacy rows cannot starve small proofs.
pub(super) const FAST_KPROOF_BYTES: u64 = 256 * 1024;
/// 7:1 WFQ anti-starvation burst: while any slow certificate is waiting, at most 7 fast
/// certificates dispatch before the slow lane is guaranteed a turn.
const FAST_WFQ_BURST: u32 = 7;
/// A member with any rejected certificate within this window loses fast-lane 7:1 WFQ
/// priority and is routed to the slow lane so 466 B forged-certificate floods cannot
/// jump ahead of honest certificates (aligned with `INVALID_CERTIFICATE_WINDOW_MS`).
const PROBATION_INVALID_WINDOW_MS: u64 = 60 * 60 * 1000;

#[derive(Default)]
struct MemberQueues {
    fast: VecDeque<PendingVerification>,
    slow: VecDeque<PendingVerification>,
}

impl MemberQueues {
    fn is_empty(&self) -> bool {
        self.fast.is_empty() && self.slow.is_empty()
    }
}

pub(super) fn is_fast_certificate(item: &PendingVerification) -> bool {
    item.kproof_size_bytes
        .is_some_and(|bytes| bytes <= FAST_KPROOF_BYTES)
}

impl CentralReview {
    /// Record results and hand out as many certificates as there are free threads. True if
    /// certificates only wait for a kernel to start. An error means that the store is of no
    /// use at the moment; everything unfinished stays pending there.
    pub(super) fn pass(&self) -> Result<bool, StoreError> {
        let mut state = lock(&self.state);
        self.record_results(&mut state)?;
        let attached = lock(&self.attached);
        let Some(attached) = attached.as_ref() else {
            return Ok(false);
        };
        let ready: BTreeSet<&str> = attached
            .iter()
            .filter(|(_, kernels)| kernels.ready())
            .map(|(id, _)| id.as_str())
            .collect();
        let now = Instant::now();
        state.paused.retain(|_, until| *until > now);
        let (mut waiting, mut starting, mut unattended) = (0, false, false);
        let mut running_per_env: HashMap<String, usize> = HashMap::new();
        for work in state.reviewing.values() {
            *running_per_env.entry(work.environment.clone()).or_default() += 1;
        }
        // By environment_id -> lowercase member_id -> fast/slow FIFO queues for 7:1 WFQ.
        let mut eligible: BTreeMap<String, BTreeMap<String, MemberQueues>> = BTreeMap::new();
        let mut member_cache: HashMap<String, String> = HashMap::new();
        let mut suspect_cache: HashMap<String, bool> = HashMap::new();
        let review_now_ms = now_ms();
        let mut last: Option<String> = None;
        loop {
            let batch = self
                .store
                .pending_verifications(last.as_deref(), BATCH)
                .inspect_err(|_| tracing::warn!(target: LOG_TARGET, "cannot list certificates"))?;
            let Some(end) = batch.last() else { break };
            last = Some(end.lease.lease_id.clone());
            for item in batch {
                // The settler signs everything else.
                if item.kproof_sha256.is_none()
                    || item.reported_outcome != Outcome::Passed
                    || item.has_quorum
                {
                    continue;
                }
                waiting += 1;
                let environment = self.lanes.get(&item.lane_id).map(|keys| &keys.environment);
                let Some((id, kernels)) = environment.and_then(|id| attached.get_key_value(id))
                else {
                    unattended = true;
                    continue;
                };
                if !ready.contains(id.as_str()) {
                    starting = true;
                    continue;
                }
                if running_per_env.get(id).copied().unwrap_or(0) >= kernels.threads
                    || state.reviewing.contains_key(&item.lease.request_id)
                    || state.deferred.contains_key(&item.lease.request_id)
                    || state.paused.contains_key(&item.lease.lease_id)
                {
                    continue;
                }
                let member_id = self.resolve_member(&mut member_cache, &item)?;
                let suspect =
                    self.is_suspect_member(&mut suspect_cache, &member_id, review_now_ms)?;
                let queues = eligible
                    .entry(id.clone())
                    .or_default()
                    .entry(member_id)
                    .or_default();
                // Bound per-member memory independently per lane so a backlog of >256 KiB
                // slow certificates cannot clip fast certificates from the same member.
                let member_cap = kernels.threads.saturating_mul(16).max(32);
                let lane = if !suspect && is_fast_certificate(&item) {
                    &mut queues.fast
                } else {
                    &mut queues.slow
                };
                if lane.len() < member_cap {
                    lane.push_back(item);
                }
            }
        }
        for (env_id, mut by_member) in eligible {
            let Some(kernels) = attached.get(&env_id) else {
                continue;
            };
            let mut active_total = 0usize;
            let mut active_by_member: HashMap<String, usize> = HashMap::new();
            for work in state.reviewing.values().filter(|w| w.environment == env_id) {
                active_total += 1;
                *active_by_member.entry(work.member_id.clone()).or_default() += 1;
            }
            while active_total < kernels.threads && !by_member.is_empty() {
                let has_fast = by_member.values().any(|q| !q.fast.is_empty());
                let has_slow = by_member.values().any(|q| !q.slow.is_empty());
                let streak = state.fast_streak.get(&env_id).copied().unwrap_or(0);
                let choose_fast = if has_fast && (!has_slow || streak < FAST_WFQ_BURST) {
                    true
                } else if has_slow {
                    false
                } else {
                    break;
                };
                let per_member_cap = (kernels.threads > 1 && by_member.len() > 1)
                    .then(|| (kernels.threads / 2).max(1));
                let cursor = state.last_member.get(&env_id).map(String::as_str);
                let Some(member_id) = pick_next_member(
                    &by_member,
                    choose_fast,
                    cursor,
                    &active_by_member,
                    per_member_cap,
                ) else {
                    break;
                };
                let item = {
                    let Some(queues) = by_member.get_mut(&member_id) else {
                        break;
                    };
                    let item = if choose_fast {
                        queues.fast.pop_front()
                    } else {
                        queues.slow.pop_front()
                    };
                    if queues.is_empty() {
                        by_member.remove(&member_id);
                    }
                    item
                };
                let Some(item) = item else {
                    continue;
                };
                if state.reviewing.contains_key(&item.lease.request_id) {
                    continue;
                }
                if self.begin(&mut state, &env_id, kernels, item, member_id.clone())? {
                    active_total += 1;
                    *active_by_member.entry(member_id.clone()).or_default() += 1;
                    state.last_member.insert(env_id.clone(), member_id);
                    if choose_fast {
                        if has_slow {
                            *state.fast_streak.entry(env_id.clone()).or_default() += 1;
                        } else {
                            state.fast_streak.insert(env_id.clone(), 0);
                        }
                    } else {
                        state.fast_streak.insert(env_id.clone(), 0);
                    }
                }
            }
        }
        self.metrics.certificates_waiting(waiting);
        if unattended && state.reminded.is_none_or(|at| at.elapsed() > REMINDER) {
            state.reminded = Some(now);
            tracing::error!(target: LOG_TARGET,
                waiting,
                "certificates wait for a central review that is not available"
            );
        }
        Ok(starting)
    }

    pub(super) fn is_suspect_member(
        &self,
        cache: &mut HashMap<String, bool>,
        member_id: &str,
        now_ms: u64,
    ) -> Result<bool, StoreError> {
        if self.is_central(member_id) {
            return Ok(false);
        }
        if let Some(&suspect) = cache.get(member_id) {
            return Ok(suspect);
        }
        let since = now_ms.saturating_sub(PROBATION_INVALID_WINDOW_MS);
        let suspect = self.store.invalid_certificates(member_id, since)? > 0;
        cache.insert(member_id.to_owned(), suspect);
        Ok(suspect)
    }

    fn resolve_member(
        &self,
        cache: &mut HashMap<String, String>,
        item: &PendingVerification,
    ) -> Result<String, StoreError> {
        if let Some(member) = cache.get(&item.lease.worker_id) {
            return Ok(member.clone());
        }
        let member = if let Some(worker) = self.store.worker(&item.lease.worker_id)? {
            worker.profile.member_id
        } else {
            self.store
                .lease_history(&item.lane_id, &item.lease.request_id)?
                .into_iter()
                .find(|record| record.lease.lease_id == item.lease.lease_id)
                .map(|record| record.member_id)
                .unwrap_or_else(|| item.lease.worker_id.clone())
        };
        let member = member.to_ascii_lowercase();
        cache.insert(item.lease.worker_id.clone(), member.clone());
        Ok(member)
    }

    fn begin(
        &self,
        state: &mut State,
        environment: &str,
        kernels: &Attached,
        item: PendingVerification,
        member_id: String,
    ) -> Result<bool, StoreError> {
        let lease = item.lease;
        let decision = self.store.formal_decision(&lease.lease_id)?;
        if decision == Some(None) {
            // The decision dispatcher retries the frozen request. If the
            // in-memory review was lost, recheck only once the Host approves.
            return Ok(false);
        }
        let payload = match self.store.load_payload(&item.lane_id, &lease.request_id) {
            Ok(payload) => payload,
            // It stays damaged, whoever proves the statement.
            Err(StoreError::Corrupt(_)) => {
                tracing::error!(target: LOG_TARGET, lane = %item.lane_id, "the payload of a job is damaged");
                if decision.is_some() {
                    // A locked winner cannot be abandoned. Keep it frozen
                    // for repair without blocking unrelated review work.
                    pause(state, lease.lease_id, u32::MAX);
                    return Ok(false);
                }
                let reference = lease.lease_ref();
                self.store.abandon(
                    &reference,
                    &lease.worker_id,
                    FailureClass::Environment,
                    "the stored job is damaged",
                    now_ms(),
                )?;
                self.metrics.reviewed("gave_up");
                return Ok(false);
            }
            Err(error @ StoreError::DatabaseCorrupt(_)) => return Err(error),
            Err(_) => {
                tracing::warn!(target: LOG_TARGET, lane = %item.lane_id, "cannot read the payload of a job");
                pause(state, lease.lease_id, 1);
                return Ok(false);
            }
        };
        if is_dag(&payload.request) {
            tracing::error!(target: LOG_TARGET, lane = %item.lane_id, "modules of a dag are not reviewed yet");
            pause(state, lease.lease_id, u32::MAX);
            return Ok(false);
        }
        // Use the durable lease, including on restart or after issuance stops.
        let rebuild = self.store.is_pilot(&lease.lease_id)?;
        let begun = self
            .store
            .begin_verification(&lease.lease_ref(), &lease.worker_id, now_ms());
        let attempt = match begun {
            Ok(CentralAttempt::Begun { number }) => number,
            // The center stopped during every one of them.
            Ok(CentralAttempt::GaveUp) => {
                tracing::error!(target: LOG_TARGET, lane = %item.lane_id, "gave up on reviewing a certificate");
                self.metrics.reviewed("gave_up");
                self.dispute(&lease, "the center could not review the certificate")?;
                return Ok(false);
            }
            Err(StoreError::StaleLease(_)) => return Ok(false),
            Err(error) => return Err(error),
        };
        let Some(sha256) = item.kproof_sha256 else {
            return Ok(false);
        };
        let request = payload.request.clone();
        let job = ReviewJob {
            payload,
            worker_id: lease.worker_id.clone(),
            kproof_path: self.certificates.join(&sha256),
            kproof_sha256: sha256.clone(),
        };
        let submitted = if rebuild {
            kernels.service.submit_with_source_check(job)
        } else {
            kernels.service.submit(job)
        };
        if submitted.is_err() {
            tracing::error!(target: LOG_TARGET, "a review thread is gone");
            pause(state, lease.lease_id, attempt);
            return Ok(false);
        }
        let work = Work {
            lane_id: item.lane_id,
            environment: environment.to_owned(),
            request,
            kproof_sha256: sha256,
            member_id,
            attempt,
            lease,
        };
        state.reviewing.insert(work.lease.request_id.clone(), work);
        Ok(true)
    }
}

fn pick_next_member(
    by_member: &BTreeMap<String, MemberQueues>,
    choose_fast: bool,
    last_member: Option<&str>,
    active_by_member: &HashMap<String, usize>,
    per_member_cap: Option<usize>,
) -> Option<String> {
    let has_lane = |queues: &MemberQueues| {
        if choose_fast {
            !queues.fast.is_empty()
        } else {
            !queues.slow.is_empty()
        }
    };
    let ordered: Vec<&String> = match last_member {
        Some(last) => by_member
            .iter()
            .filter(|(member, q)| member.as_str() > last && has_lane(q))
            .chain(
                by_member
                    .iter()
                    .filter(|(member, q)| member.as_str() <= last && has_lane(q)),
            )
            .map(|(member, _)| member)
            .collect(),
        None => by_member
            .iter()
            .filter(|(_, q)| has_lane(q))
            .map(|(member, _)| member)
            .collect(),
    };
    if ordered.is_empty() {
        return None;
    }
    if let Some(cap) = per_member_cap {
        if let Some(under_cap) = ordered
            .iter()
            .find(|member| active_by_member.get(member.as_str()).copied().unwrap_or(0) < cap)
        {
            return Some((*under_cap).clone());
        }
        // Every waiting member is already at or above `cap` (e.g. odd thread count with two
        // active members); use the remaining slot for the least-active member in rotation order.
        let min_active = ordered
            .iter()
            .map(|member| active_by_member.get(member.as_str()).copied().unwrap_or(0))
            .min()
            .unwrap_or(0);
        return ordered
            .into_iter()
            .find(|member| {
                active_by_member.get(member.as_str()).copied().unwrap_or(0) == min_active
            })
            .cloned();
    }
    Some(ordered[0].clone())
}
