//! 领单准入、长轮询和停机时的退租。

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, MutexGuard, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use pmev_contract::edge_v2::*;

use super::{
    lock, Admission, Hold, JobEngine, Pending, Runner, MAX_PARTIAL_CLAIMS, MIN_ASSIGNMENT_MB, TICK,
};
use crate::client::{Assigned, Backoff, CallError};
use crate::self_updater::{ActivityGate, TaskGuard};

/// 部分额度可能接不到队首的大任务，尽早用整额再试。
const SPLIT_CLAIM_WAIT_SECS: u8 = 2;
/// 关停时只等一个短窗口，涵盖迟到响应和退租。更晚的租约由中心到期回收。
const CLAIM_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(1);

/// 退租明确被拒时保留原因。收不到确认时，不能推断中心是否已经收回租约。
pub(super) fn warn_return(lease: &LeaseRef, error: &CallError) {
    match error {
        CallError::Edge(code) => log!("{}: assignment return refused: {code:?}", lease.lease_id),
        _ => log!("{}: assignment return was not confirmed", lease.lease_id),
    }
}

/// 只记录这一次领单线程观察到的结果。未收到响应时不能推断中心有无租约。
#[derive(Default)]
struct ClaimShutdown {
    abort: AtomicBool,
    late_assignment: AtomicBool,
    return_confirmed: OnceLock<bool>,
}

impl ClaimShutdown {
    fn warning(&self, timed_out: bool) -> Option<&'static str> {
        if !self.late_assignment.load(Ordering::SeqCst) {
            return timed_out.then_some(
                "shutdown timed out waiting for the claim thread; no assignment observed yet for this request",
            );
        }
        match self.return_confirmed.get() {
            Some(true) => None,
            None if timed_out => {
                Some("shutdown timed out waiting for a late assignment to be returned")
            }
            _ => Some("shutdown: late assignment return was not confirmed"),
        }
    }
}

impl<E: JobEngine> Runner<'_, E> {
    /// 守卫只跨越本地决策，不跨越宿主机探测、网络请求或执行。
    pub(super) fn admission_guard(&self) -> Result<MutexGuard<'_, Admission>, DeclineReason> {
        let state = lock(&self.admission);
        if self.stopping() || state.updater_paused || state.draining || state.quarantined {
            return Err(DeclineReason::ShuttingDown);
        }
        if state.sandbox_unavailable {
            return Err(DeclineReason::UnsupportedEnvironment);
        }
        if state.heartbeat_failed || state.trust_root_outdated {
            return Err(DeclineReason::DependencyUnavailable);
        }
        Ok(state)
    }

    pub(super) fn check_admission(&self) -> Result<(), DeclineReason> {
        self.admission_guard().map(drop)
    }

    /// 探测可能调用系统接口，不能放进准入锁、槽位锁或高频轮询。
    pub(super) fn recheck_sandbox(&self) -> Result<(), DeclineReason> {
        let ready = self.engine.ready_for_claim();
        let mut state = lock(&self.admission);
        if state.sandbox_unavailable {
            return Err(DeclineReason::UnsupportedEnvironment);
        }
        if ready {
            return Ok(());
        }
        state.sandbox_unavailable = true;
        drop(state);
        log!("沙箱保护复查失败，已停止接新单。请查明原因后手动重新启动矿机。");
        Err(DeclineReason::UnsupportedEnvironment)
    }

    fn may_claim(&self) -> Result<(), DeclineReason> {
        self.check_admission()?;
        if !self.online.load(Ordering::SeqCst) {
            return Err(DeclineReason::DependencyUnavailable);
        }
        if self.host_hold().is_some() {
            return Err(DeclineReason::HostBusy);
        }
        Ok(())
    }

    pub(super) fn note_quarantine(&self, error: &CallError) {
        if matches!(error, CallError::Edge(EdgeErrorCode::WorkerQuarantined)) {
            lock(&self.admission).quarantined = true;
        }
    }

    fn host_hold(&self) -> Option<Hold> {
        let own_jobs = lock(&self.running).jobs > 0;
        self.host.hold(own_jobs)
    }

    pub(super) fn slot_loop(&self) {
        let mut backoff = self.backoff();
        while let Some(pending) = self.next_assignment(&mut backoff) {
            if self.run_job(pending) {
                backoff.reset();
            } else {
                // 拒单后立刻再领，多半还是同一个做不了的任务。
                self.pause(backoff.next());
            }
        }
    }

    /// 只允许一个槽位长轮询。取到许可后再检查停机、宿主机和可用资源。
    /// 领到任务后先预留内存，再交给下一槽位。取依赖、执行和退单都在领单锁之外。
    fn next_assignment(&self, backoff: &mut Backoff) -> Option<Pending<'_>> {
        let mut permit = lock(&self.claiming);
        let mut whole = false;
        while !self.stopping() {
            // 心跳先设置容量门控再发布上线。上线前只查标志，上线后再取槽位快照。
            if !self.online.load(Ordering::SeqCst) {
                self.pause(TICK);
                continue;
            }
            // 暂停补位，等已有槽位归还预留。这里只持有领单许可，执行和清理不需要它。
            let running = *lock(&self.running);
            if running.awaiting_capacity {
                self.pause(TICK);
                continue;
            }
            if running.partial_claims >= MAX_PARTIAL_CLAIMS {
                if running.jobs > 0 {
                    self.pause(TICK);
                    continue;
                }
                whole = true;
            }
            let mut capabilities = self.engine.capabilities();
            if capabilities.is_empty() || self.may_claim().is_err() {
                self.pause(self.settings.hold_poll);
                continue;
            }
            let offer = self.claim_offer(whole);
            if offer.cap_mb < MIN_ASSIGNMENT_MB {
                self.pause(self.settings.hold_poll.min(Duration::from_millis(200)));
                continue;
            }
            if self.recheck_sandbox().is_err() {
                self.pause(self.settings.hold_poll);
                continue;
            }
            // 换版与任务互斥：先占住守卫再领单。
            let guard = match self.gate.as_ref().map(ActivityGate::begin_task) {
                None => None,
                Some(Ok(Some(guard))) => Some(guard),
                Some(Ok(None)) => {
                    self.pause(self.settings.hold_poll);
                    continue;
                }
                Some(Err(error)) => {
                    log!("cannot take the activity lock: {error}");
                    self.pause(backoff.next());
                    continue;
                }
            };
            let wait_secs = if whole {
                // 旧中心忽略分槽请求头，仍按最短一秒处理整额探测。
                0
            } else if offer.split {
                self.settings.claim_wait_secs.min(SPLIT_CLAIM_WAIT_SECS)
            } else if self.settings.claim_wait_secs >= 10 {
                // Phase-desync jitter `[w-4, w]` breaks 200-worker 25.0s lockstep waves
                // hitting `BlockingGate(8)` with 0ms blind gap between long polls.
                let span = 5u64;
                let offset = (std::hash::BuildHasher::hash_one(
                    &std::collections::hash_map::RandomState::new(),
                    self.client.worker_id(),
                ) % span) as u8;
                self.settings.claim_wait_secs.saturating_sub(offset)
            } else {
                self.settings.claim_wait_secs
            };
            if capabilities.len() < 16 {
                capabilities.insert(LARGE_SOURCE_CAPABILITY.into());
            }
            let request = ClaimRequest {
                protocol_version: EDGE_PROTOCOL_VERSION,
                worker_id: self.client.worker_id().to_owned(),
                wait_secs,
                memory_tier: self.profile.memory_tier,
                free_ram_mb: offer.free_ram_mb,
                capabilities,
                toolchains: self.engine.toolchains(),
            };
            if self.check_admission().is_err() || lock(&self.running).awaiting_capacity {
                continue;
            }
            let began = Instant::now();
            let (claimed, guard) = self.claim(request, offer.memory_class, guard)?;
            match claimed {
                Ok(Some(assigned)) => {
                    // 响应可能跨过暂停或排空。拒单在领单锁外进行，且不占用槽位。
                    if let Err(reason) = self.may_claim().and_then(|()| self.recheck_sandbox()) {
                        drop(permit);
                        let lease = assigned.assignment.lease.lease_ref();
                        if let Err(error) = self.client.decline_promptly(&lease, reason) {
                            warn_return(&lease, &error);
                        }
                        drop(guard);
                        permit = lock(&self.claiming);
                        continue;
                    }
                    let cap = assigned.assignment.execution_spec.memory_cap_mb;
                    let reservation = if offer.split {
                        Some(MemoryClass::Split)
                    } else {
                        (cap >= offer.cap_mb).then_some(MemoryClass::Whole)
                    };
                    let slot = self.reserve_for_claim(cap, reservation);
                    if let Some(hint) = permit.note(true) {
                        log!("{hint}");
                    }
                    return Some(Pending {
                        assigned,
                        slot,
                        _guard: guard,
                    });
                }
                Ok(None) => {
                    drop(guard);
                    if let Some(hint) = permit.note(false) {
                        log!("{hint}");
                    }
                    if !offer.split {
                        lock(&self.running).partial_claims = 0;
                    }
                    whole = offer.split && lock(&self.running).jobs == 0;
                    backoff.reset();
                    self.pause(self.empty_claim_delay(wait_secs, began.elapsed()));
                }
                Err(error) => {
                    self.note_quarantine(&error);
                    drop(guard);
                    let wait = self.wait_after(&error, backoff);
                    log!(
                        "claim failed: {error}; retrying in {}s{}",
                        wait.as_secs(),
                        super::onboarding::refusal_hint(&error)
                    );
                    self.pause(wait);
                }
            }
        }
        None
    }

    /// 正常到期立即续领。连一半都没等到的空答只做一次基础退避，避免拖长后续重试。
    pub(super) fn empty_claim_delay(&self, wait_secs: u8, elapsed: Duration) -> Duration {
        let wait = Duration::from_secs(wait_secs.into());
        if elapsed < wait / 2 {
            self.backoff().next()
        } else {
            Duration::ZERO
        }
    }

    /// 单轮询许可的持有者负责等待后台线程。零容量通道保证只有一方接管租约。
    /// 停机时先断开接收端，再限时等待后台线程退租，避免主进程提前退出。
    #[allow(clippy::type_complexity)]
    fn claim(
        &self,
        request: ClaimRequest,
        memory_class: Option<MemoryClass>,
        guard: Option<TaskGuard>,
    ) -> Option<(Result<Option<Assigned>, CallError>, Option<TaskGuard>)> {
        let (sender, receiver) = mpsc::sync_channel(0);
        let client = Arc::clone(&self.client);
        let shutdown = Arc::<ClaimShutdown>::default();
        let progress = Arc::clone(&shutdown);
        let handle = thread::spawn(move || {
            let claimed = client.claim(&request, memory_class, &progress.abort);
            if let Err(mpsc::SendError((Ok(Some(assigned)), _guard))) =
                sender.send((claimed, guard))
            {
                progress.late_assignment.store(true, Ordering::SeqCst);
                let lease = assigned.assignment.lease.lease_ref();
                let returned = client.decline_promptly(&lease, DeclineReason::ShuttingDown);
                let _ = progress.return_confirmed.set(returned.is_ok());
            }
        });
        loop {
            match receiver.recv_timeout(TICK) {
                Ok(answer) => return Some(answer),
                Err(mpsc::RecvTimeoutError::Timeout) if !self.stopping() => {}
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    shutdown.abort.store(true, Ordering::SeqCst);
                    drop(receiver);
                    let until = Instant::now() + CLAIM_SHUTDOWN_TIMEOUT;
                    let timed_out = loop {
                        if handle.is_finished() {
                            let _ = handle.join();
                            break false;
                        }
                        let left = until.saturating_duration_since(Instant::now());
                        if left.is_zero() {
                            break true;
                        }
                        thread::sleep(left.min(TICK));
                    };
                    if let Some(message) = shutdown.warning(timed_out) {
                        log!("{message}");
                    }
                    return None;
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    let error = CallError::Protocol("claim thread failed".into());
                    return Some((Err(error), None));
                }
            }
        }
    }
}

#[test]
fn shutdown_warnings_distinguish_poll_and_late_assignment_return() {
    for confirmed in [false, true] {
        let state = ClaimShutdown::default();
        assert!(state.warning(false).is_none());
        assert!(state
            .warning(true)
            .unwrap()
            .contains("no assignment observed yet"));
        state.late_assignment.store(true, Ordering::SeqCst);
        assert!(state.warning(true).unwrap().contains("to be returned"));
        assert!(state
            .warning(false)
            .unwrap()
            .contains("return was not confirmed"));
        state.return_confirmed.set(confirmed).unwrap();
        for timed_out in [false, true] {
            let warning = state.warning(timed_out);
            if confirmed {
                assert!(warning.is_none());
            } else {
                assert!(warning.unwrap().contains("return was not confirmed"));
            }
        }
    }
}
