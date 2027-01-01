//! 任务控制、开工、执行、退单与续租。

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use pmev_contract::edge_v2::*;
use pmev_contract::pm_v1::FailureClass;
use pmev_sandbox::limits::MIB;

use super::{
    infra_fault, lock, Done, Hold, JobControl, JobEngine, Pending, QueuedRenewal, Runner, Stop,
    TICK,
};
use crate::client::{Assigned, CallError};
use crate::timing;

impl JobControl {
    pub fn new(deadline: Instant) -> Self {
        Self {
            cancel: Arc::new(AtomicBool::new(false)),
            stop: Mutex::default(),
            phase: Mutex::new(ExecutionPhase::FetchingDeps),
            compile: Default::default(),
            deadline: Mutex::new(deadline),
            lease_invalidated: Arc::new(AtomicBool::new(false)),
            queued_renewal: Mutex::new(QueuedRenewal::Idle),
            started: AtomicBool::new(false),
            done: AtomicBool::new(false),
        }
    }

    /// 交给沙箱和下载器检查。
    pub fn cancel_flag(&self) -> &Arc<AtomicBool> {
        &self.cancel
    }

    pub fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::SeqCst)
    }

    /// 保留首因，同时记住随后可能到达的取消或失租。
    pub fn stop(&self, reason: Stop) {
        if matches!(reason, Stop::LeaseLost | Stop::Cancelled) {
            // 后台上传不取 stop 锁，先通知它租约已失效。
            self.lease_invalidated.store(true, Ordering::SeqCst);
        }
        lock(&self.stop).record(reason);
        self.cancel.store(true, Ordering::SeqCst);
    }

    /// 只在尚未请求开工时停下。请求一旦发出，服务端可能已经计次。
    fn stop_before_start(&self, reason: Stop) {
        let mut stop = lock(&self.stop);
        if !self.started.load(Ordering::SeqCst) {
            stop.record(reason);
            self.cancel.store(true, Ordering::SeqCst);
        }
    }

    /// 发出开工请求之前调用。已经停下时返回 `false`。
    fn begin_start(&self) -> bool {
        // 与 `stop_before_start` 共用一把锁，两者只有一个生效。
        let stop = lock(&self.stop);
        if stop.first.is_none() {
            self.started.store(true, Ordering::SeqCst);
        }
        stop.first.is_none()
    }

    #[cfg(test)]
    pub fn stop_reason(&self) -> Option<Stop> {
        lock(&self.stop).first
    }

    /// 只在交卷和退单时优先看租约是否失效，诊断仍使用首因。
    fn delivery_stop(&self) -> Option<Stop> {
        let stop = lock(&self.stop);
        stop.terminal.or(stop.first)
    }

    pub fn set_phase(&self, phase: ExecutionPhase) {
        *lock(&self.phase) = phase;
    }

    fn phase(&self) -> ExecutionPhase {
        *lock(&self.phase)
    }

    pub(super) fn queued_renewal(&self) -> QueuedRenewal {
        *lock(&self.queued_renewal)
    }

    pub(super) fn deadline(&self) -> Instant {
        *lock(&self.deadline)
    }

    pub(super) fn lease_over(&self) -> bool {
        self.expired() || self.lease_invalidated.load(Ordering::SeqCst)
    }

    fn expired(&self) -> bool {
        *lock(&self.deadline) <= Instant::now()
    }

    // A local stop still needs a decline. Only a terminal signal or expiry
    // interrupts the backoff, including jobs with no watch thread.
    fn wait_to_retry_decline(&self, delay: Duration) -> bool {
        let until = Instant::now() + delay;
        while !self.lease_over() {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return true;
            }
            thread::sleep(left.min(TICK));
        }
        false
    }

    fn set_deadline(&self, deadline: Instant) {
        *lock(&self.deadline) = deadline;
    }

    fn renew_deadline(&self, deadline: Instant) {
        // 在同一把锁下检查旧期限和更新，迟到的成功回包不能复活已过期的任务。
        let mut current = lock(&self.deadline);
        if *current > Instant::now() && !self.lease_invalidated.load(Ordering::SeqCst) {
            *current = deadline;
        }
    }
}

impl<E: JobEngine> Runner<'_, E> {
    /// 返回 `false` 表示拒了单或没能开工。
    pub(super) fn run_job(&self, pending: Pending<'_>) -> bool {
        let Pending {
            assigned,
            slot,
            _guard,
        } = pending;
        let Assigned {
            assignment,
            deadline,
            r2_upload,
        } = assigned;
        let lease = assignment.lease.lease_ref();
        log!(
            "claimed {} ({})",
            lease.lease_id,
            assignment.execution_spec.capability
        );
        let control = JobControl::new(deadline);
        thread::scope(|scope| {
            let _done = Done(&control.done);
            let outcome = match self.check_admission() {
                Err(reason) => Err(reason),
                Ok(()) if slot.is_none() => Err(DeclineReason::InsufficientMemory),
                Ok(()) => {
                    scope.spawn(|| self.watch(&control));
                    scope.spawn(|| self.renew_loop(&lease, &control));
                    self.drive(&assignment, &lease, &control, r2_upload)
                }
            };
            // 退租不等待在途续租。先归还内存和槽位，换版守卫仍持有至退租结束。
            drop(slot);
            if let Err(reason) = outcome {
                self.give_back(&lease, &control, reason);
                return false;
            }
            true
        })
    }

    fn drive(
        &self,
        job: &ClaimAssignment,
        lease: &LeaseRef,
        control: &JobControl,
        r2_upload: bool,
    ) -> Result<(), DeclineReason> {
        let began = Instant::now();
        let preparing = timing::begin();
        let prepared = self.prepare(job, control);
        let status = match &prepared {
            Ok(_) => "ok",
            Err(_) if control.cancelled() => "cancel",
            Err(_) => "error",
        };
        timing::emit("prepare", Some(&lease.lease_id), preparing, status, None);
        let prepared = prepared?;
        self.start(lease, control)?;
        let exec_at = timing::begin();
        let submission = catch_unwind(AssertUnwindSafe(|| {
            // 开工请求在途时条件也可能改变。已计次的租约只能报故障。
            if self.recheck_sandbox().is_err() {
                return infra_fault(FailureClass::Environment, "sandbox recheck failed");
            }
            self.engine.execute(prepared, job, control)
        }))
        .unwrap_or_else(|_| infra_fault(FailureClass::Environment, "internal worker error"));
        let lean_ms = control.compile.get().map(|sample| sample.wall_ms);
        if let Some(stop @ (Stop::LeaseLost | Stop::Cancelled)) = control.delivery_stop() {
            timing::emit("execute", Some(&lease.lease_id), exec_at, "cancel", lean_ms);
            log!("{}: {}; result discarded", lease.lease_id, stop.as_str());
            return Ok(());
        }
        // 引擎不能替草稿声称正式通过，反之亦然。
        let submission = if submission
            .result
            .fits_capability(&job.execution_spec.capability)
        {
            submission
        } else {
            infra_fault(
                FailureClass::Environment,
                "result does not fit the capability",
            )
        };
        // 正常判定无论通过或拒绝都表示执行完成，不记录证明判定结果。
        let status = match &*submission.result {
            _ if control.cancelled() => "cancel",
            EdgeResult::OomExceededTier(_) | EdgeResult::InfraFault(_) => "error",
            _ => "ok",
        };
        timing::emit("execute", Some(&lease.lease_id), exec_at, status, lean_ms);
        self.timed_submit(lease, control, began, submission, r2_upload);
        Ok(())
    }

    fn timed_submit(
        &self,
        lease: &LeaseRef,
        control: &JobControl,
        began: Instant,
        submission: super::Submission,
        r2_upload: bool,
    ) {
        let start = timing::begin();
        self.submit(lease, control, began, submission, r2_upload);
        // 送达、拒绝和放弃都返回 ()。empty 只记录外层结束，送达须核对单次 submit。
        timing::emit("submit_all", Some(&lease.lease_id), start, "empty", None);
    }

    pub(super) fn prepare(
        &self,
        job: &ClaimAssignment,
        control: &JobControl,
    ) -> Result<E::Prepared, DeclineReason> {
        self.check_admission()?;
        if !self
            .engine
            .capabilities()
            .contains(&job.execution_spec.capability)
        {
            return Err(DeclineReason::UnsupportedEnvironment);
        }
        if job.execution_spec.zram_cap_mb > self.profile.zram_cap_mb {
            return Err(DeclineReason::InsufficientMemory);
        }
        let prepared = catch_unwind(AssertUnwindSafe(|| self.engine.prepare(job, control)))
            .unwrap_or(Err(DeclineReason::DependencyUnavailable));
        self.check_admission()?;
        let prepared = prepared?;
        // 下载可能花了很久，开工前再看一眼主人是否回来了。
        if self.host_hold_before_start() {
            control.stop(Stop::HostBusy);
        }
        if control.cancelled() {
            return Err(DeclineReason::HostBusy);
        }
        // 准备期间 cgroup 硬上限可能缩小。只复查档位和总内存，热缓存引起的
        // 可用内存波动由沙箱启动时按实时数值收紧，不因此退掉已准备好的任务。
        let host = self
            .memory_for_jobs()
            .ok_or(DeclineReason::InsufficientMemory)?;
        let reserved = u64::from(lock(&self.running).memory_mb) * MIB;
        if reserved > host.total_bytes / 2 {
            return Err(DeclineReason::InsufficientMemory);
        }
        Ok(prepared)
    }

    fn host_hold_before_start(&self) -> bool {
        // 自己已占着一个槽位，但还没有运行编译；只有别的任务才算自己的负载。
        let other_jobs = lock(&self.running).jobs > 1;
        self.host.hold(other_jobs).is_some()
    }

    /// 每次发请求前都复查。开工决策和暂停互斥，网络重试不持锁。
    pub(super) fn start(
        &self,
        lease: &LeaseRef,
        control: &JobControl,
    ) -> Result<(), DeclineReason> {
        let mut backoff = self.backoff();
        while !control.cancelled() {
            if self.host_hold_before_start() {
                return Err(DeclineReason::HostBusy);
            }
            self.recheck_sandbox()?;
            {
                let _admission = self.admission_guard()?;
                if !control.begin_start() {
                    break;
                }
            }
            match self.client.start(lease) {
                Ok(deadline) => {
                    control.set_deadline(deadline);
                    // 即使停止信号同时到达，也已经计次，按已开工处理。
                    return Ok(());
                }
                Err(error) if error.is_transient() => {
                    let until = Instant::now() + backoff.after(&error);
                    while Instant::now() < until && !control.cancelled() {
                        self.check_admission()?;
                        thread::sleep(TICK);
                    }
                }
                Err(CallError::Edge(EdgeErrorCode::StaleLease)) => control.stop(Stop::LeaseLost),
                Err(error) => {
                    self.note_quarantine(&error);
                    log!("{}: start refused: {error}", lease.lease_id);
                    break;
                }
            }
        }
        Err(DeclineReason::DependencyUnavailable)
    }

    /// 开工前放弃任务。
    fn give_back(&self, lease: &LeaseRef, control: &JobControl, reason: DeclineReason) {
        let reason = match control.delivery_stop() {
            Some(stop @ (Stop::LeaseLost | Stop::Cancelled)) => {
                log!("{}: {}", lease.lease_id, stop.as_str());
                return;
            }
            Some(Stop::Shutdown) => DeclineReason::ShuttingDown,
            Some(Stop::HostBusy | Stop::LowBattery) => DeclineReason::HostBusy,
            None => reason,
        };
        log!("{}: declining: {reason:?}", lease.lease_id);
        let mut backoff = self.backoff();
        for attempt in 1..=3 {
            let prompt = reason == DeclineReason::ShuttingDown || self.check_admission().is_err();
            if control.lease_over() {
                log!("{}: lease is over, skipping decline", lease.lease_id);
                return;
            }
            let reply = if prompt {
                self.client.decline_promptly(lease, reason)
            } else {
                self.client.decline(lease, reason)
            };
            match reply {
                Ok(()) => return,
                // `start` 其实成功了，只是响应丢失；此时只能如实报故障。
                Err(CallError::Edge(EdgeErrorCode::AlreadyStarted)) => {
                    let fault = infra_fault(
                        FailureClass::Environment,
                        "the node gave up before running the job",
                    );
                    self.timed_submit(lease, control, Instant::now(), fault, false);
                    return;
                }
                Err(error) => {
                    if !prompt
                        && attempt < 3
                        && error.is_transient()
                        && control.wait_to_retry_decline(backoff.next().min(Duration::from_secs(2)))
                    {
                        continue;
                    }
                    super::claim::warn_return(lease, &error);
                    return;
                }
            }
        }
    }

    /// 不做网络请求，所以断网时也能准时停下。
    fn watch(&self, control: &JobControl) {
        let mut next_host_check = Instant::now() + self.settings.hold_poll;
        while !control.done.load(Ordering::SeqCst) {
            if control.expired() {
                control.stop(Stop::LeaseLost);
            }
            if self.stopping() {
                control.stop(Stop::Shutdown);
            }
            if lock(&self.admission).quarantined && control.started.load(Ordering::SeqCst) {
                // 中心隔离时撤销存量租约，普通 drain 不影响已开工的任务。
                control.stop(Stop::LeaseLost);
            }
            if Instant::now() >= next_host_check {
                next_host_check = Instant::now() + self.settings.hold_poll;
                match self.host.hold(true) {
                    Some(Hold::LowBattery) => control.stop(Stop::LowBattery),
                    // 已开工的任务受内存上限约束，让它跑完，免得白费一次尝试。
                    Some(_) => control.stop_before_start(Stop::HostBusy),
                    None => {}
                }
            }
            thread::sleep(TICK);
        }
    }

    fn renew_loop(&self, lease: &LeaseRef, control: &JobControl) {
        let mut backoff = self.backoff();
        let mut last = Instant::now();
        let mut retry_at: Option<Instant> = None;
        while !control.done.load(Ordering::SeqCst)
            && !control.lease_invalidated.load(Ordering::SeqCst)
        {
            let now = Instant::now();
            // 租约比默认间隔短时，剩余时间过三分之一就续。
            let left = control.deadline().saturating_duration_since(last);
            let due = retry_at.unwrap_or(last + self.settings.renew_interval.min(left / 3));
            // 开工回包可能仍在刷新初始租期，由 watch 确认失租后再退出。
            if now < due || now >= control.deadline() {
                thread::sleep(TICK);
                continue;
            }
            let pressure = self.host.memory_pressure();
            let phase = control.phase();
            // 晋升后的提交线程也检查这把锁，不能在快照和标记之间开始读首块。
            let queued = {
                let mut state = lock(&control.queued_renewal);
                let header = self.client.queued_kproof_header(lease, phase);
                if header.is_some() {
                    *state = QueuedRenewal::InFlight;
                }
                header
            };
            match self.client.renew(lease, phase, pressure, queued.as_deref()) {
                Ok(renewed) if renewed.cancel => control.stop(Stop::Cancelled),
                Ok(renewed) => {
                    backoff.reset();
                    retry_at = None;
                    last = Instant::now();
                    control.renew_deadline(renewed.deadline);
                }
                Err(CallError::Edge(EdgeErrorCode::PayloadTooLarge)) if queued.is_some() => {
                    // 不续期，交给原提交线程按剩余租期上报。
                    *lock(&control.queued_renewal) = QueuedRenewal::TooLarge;
                    return;
                }
                Err(error) if error.is_transient() => {
                    let wait = backoff.after(&error).min(Duration::from_secs(10));
                    retry_at = Some(Instant::now() + wait);
                }
                Err(error) => {
                    self.note_quarantine(&error);
                    // 提交成功后租约随即失效，此时的拒绝不必记录。
                    if !control.done.load(Ordering::SeqCst) {
                        control.stop(Stop::LeaseLost);
                        log!("{}: renew refused: {error}", lease.lease_id);
                    }
                }
            }
            // 先发布取消、失租或新期限，再允许首块发送。临时错误不等退避。
            if control.expired() {
                control.stop(Stop::LeaseLost);
            }
            if queued.is_some() {
                *lock(&control.queued_renewal) = QueuedRenewal::Idle;
            }
        }
    }
}

#[test]
fn late_renewal_cannot_revive_an_expired_or_invalidated_lease() {
    let now = Instant::now();
    let initial = now + Duration::from_secs(60);
    let renewed = initial + Duration::from_secs(60);
    let expired = JobControl::new(now);
    expired.renew_deadline(renewed);
    assert_eq!(expired.deadline(), now);

    for terminal in [Stop::Cancelled, Stop::LeaseLost] {
        let control = JobControl::new(initial);
        control.stop(Stop::LowBattery);
        control.renew_deadline(renewed);
        assert_eq!(control.deadline(), renewed);
        control.stop(terminal);
        control.renew_deadline(renewed + Duration::from_secs(60));
        assert_eq!(control.deadline(), renewed);
        assert!(control.lease_over());
    }
}
