//! 心跳、准入状态同步和本地状态文件。

use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use pmev_cas::local_store::LocalStore;
use pmev_contract::edge_v2::*;

use super::cache::answer_custody;
use super::onboarding::{capacity_hint, HeartbeatNotices};
use super::{lock, CacheReporter, JobEngine, Runner, TICK};
use crate::client::system_now_ms;

/// 同一节点各槽共用一个提前报空闲的额度，失败尝试也计入。
const CAPACITY_REFRESH_INTERVAL: Duration = Duration::from_secs(15);

impl<E: JobEngine> Runner<'_, E> {
    pub(super) fn heartbeat_loop(&self) {
        let mut cache = CacheReporter::new(system_now_ms());
        let mut backoff = self.backoff();
        let mut send_profile = true;
        let mut custody: Option<CustodyResponse> = None;
        let mut answered_early = false;
        let mut confirmed = false;
        let mut notices = HeartbeatNotices::default();
        let mut refresh_after = Instant::now();
        let mut refresh = None;
        while !self.stopping() {
            let early = refresh.is_some();
            let mut capacity = refresh.take().unwrap_or_else(|| self.capacity_report());
            // 提前刷新也要复查。只在发心跳时探测，不在等待或写状态时重复调用。
            if !capacity.capabilities.is_empty() && self.recheck_sandbox().is_err() {
                capacity = self.capacity_report();
            }
            let negotiated = self.client.accepts_capacity_report();
            let busy = negotiated
                && capacity.capacity_reason == "slots_busy"
                && capacity.available_slots == 0;
            if busy {
                // 探测宿主机时不持锁。若期间已还槽，丢掉旧快照重采；否则先关领单口，
                // 再发请求，连忙回包在途期间的还槽也不会抢跑。
                let mut running = lock(&self.running);
                if running.jobs != capacity.active_slots
                    || (!running.exclusive && running.jobs < capacity.effective_slots)
                {
                    continue;
                }
                running.awaiting_capacity = true;
            }
            let request = HeartbeatRequest {
                protocol_version: EDGE_PROTOCOL_VERSION,
                worker_id: self.client.worker_id().to_owned(),
                free_ram_mb: self.free_memory_mb(),
                sandbox_slots_free: capacity.available_slots,
                p2p: self.engine.p2p_status(),
                cache: cache.next(self.engine.store()),
                profile: send_profile.then(|| self.profile.clone()),
                custody_response: custody.clone(),
                trust_root_version: self.engine.trust_root_version(),
            };
            if early {
                refresh_after = Instant::now() + CAPACITY_REFRESH_INTERVAL;
            }
            let wait = match self.client.heartbeat(&request, &capacity) {
                Ok(mut reply) => {
                    backoff.reset();
                    cache.acknowledged(reply.need_baseline);
                    send_profile = reply.need_profile;
                    let accepts = self.client.accepts_capacity_report();
                    let recovery = confirmed
                        && accepts
                        && capacity.capacity_reason == "heartbeat_failed"
                        && capacity.available_slots == 0;
                    // 先挡住已读到 online 的领单线程，再清失败标志。重协商时本跳
                    // 没有发出零报告，只安排补报，不新设门，也不撤掉原有的门。
                    if recovery && negotiated {
                        lock(&self.running).awaiting_capacity = true;
                    }
                    self.apply_heartbeat_admission(&reply);
                    // 首次成功才得知中心支持容量时，先挡住首领，再发布上线。
                    // 失败后的零报告可能掩盖满槽或宿主繁忙，解除失败状态后再核实。
                    let positive = capacity.capacity_reason == "ok" && capacity.available_slots > 0;
                    let startup = !confirmed
                        && accepts
                        && self.check_admission().is_ok()
                        && ((!negotiated && positive)
                            || (capacity.capacity_reason == "heartbeat_failed"
                                && self.capacity_report().available_slots > 0));
                    if startup {
                        lock(&self.running).awaiting_capacity = true;
                    } else if !accepts
                        || (negotiated
                            && positive
                            && !reply.need_profile
                            && self.check_admission().is_ok())
                    {
                        lock(&self.running).awaiting_capacity = false;
                    }
                    if !reply.prewarm_packs.is_empty() {
                        reply
                            .prewarm_packs
                            .retain(|pack| !pmev_cas::r2_fetcher::is_presigned_pack(pack));
                        let mut queue = lock(&self.prewarm_packs);
                        if *queue != reply.prewarm_packs {
                            self.prewarm_total
                                .store(reply.prewarm_packs.len(), Ordering::Relaxed);
                            *queue = reply.prewarm_packs.clone();
                        }
                    }
                    if !self.online.swap(true, Ordering::SeqCst) {
                        log!("online as {}", self.client.worker_id());
                        if confirmed {
                            log!("心跳已恢复。用 pmev-worker progress 查中心考核记录，接单条件仍需确认。");
                        }
                    }
                    if !confirmed {
                        confirmed = true;
                        if let Some(call) = &self.on_online {
                            call();
                        }
                    }
                    if let Some(hint) = notices.success(self.write_status(&reply)) {
                        log!("{hint}");
                    }
                    custody = reply
                        .custody_challenge
                        .map(|challenge| answer_custody(&challenge, self.engine.store()));
                    // 首次补报与质询共用下一跳，不占还槽刷新额度。质询不能连续提前。
                    answered_early = custody.is_some() && !answered_early;
                    if startup || answered_early {
                        TICK
                    } else {
                        let wait = Duration::from_secs(reply.next_heartbeat_secs.into());
                        // 连续质询仍等定时心跳，不能借恢复补报再提前一次。
                        if recovery && custody.is_none() && self.check_admission().is_ok() {
                            refresh = self.wait_after_recovery(wait, refresh_after);
                            continue;
                        }
                        if busy && accepts {
                            refresh =
                                self.wait_for_capacity(wait, refresh_after, capacity.active_slots);
                            continue;
                        }
                        wait
                    }
                }
                Err(error) => {
                    let wait = self.wait_after(&error, &mut backoff);
                    self.note_quarantine(&error);
                    lock(&self.admission).heartbeat_failed = true;
                    self.online.store(false, Ordering::SeqCst);
                    if let Some(hint) = notices.failure(&error) {
                        log!(
                            "heartbeat failed: {error}。暂停领新单，预计 {} 毫秒后重试。{hint}",
                            wait.as_millis()
                        );
                    }
                    wait
                }
            };
            self.pause(wait);
        }
    }

    /// 失败快照掩盖了真实空位。共用还槽额度，等到能补报时才重采一次。
    fn wait_after_recovery(
        &self,
        wait: Duration,
        refresh_after: Instant,
    ) -> Option<CapacityReport> {
        let due = Instant::now() + wait;
        let next = refresh_after.min(due);
        self.pause(next.saturating_duration_since(Instant::now()));
        if !self.stopping() && Instant::now() + TICK < due {
            let report = self.capacity_report();
            if report.capacity_reason == "ok" && report.available_slots > 0 {
                return Some(report);
            }
            if report.capacity_reason == "slots_busy" {
                return self.wait_for_capacity(
                    due.saturating_duration_since(Instant::now()),
                    refresh_after,
                    report.active_slots,
                );
            }
        }
        self.pause(due.saturating_duration_since(Instant::now()));
        None
    }

    /// 已确认满槽时，等还槽才重新探测，多个槽同时归还合并为一次。
    /// 临近定时心跳时直接用定时那一轮；质询和失败退避走原来的等待路径。
    pub(super) fn wait_for_capacity(
        &self,
        wait: Duration,
        refresh_after: Instant,
        mut jobs: u16,
    ) -> Option<CapacityReport> {
        let due = Instant::now() + wait;
        while !self.stopping() {
            let now = Instant::now();
            if now >= due {
                break;
            }
            if now >= refresh_after && now + TICK < due {
                let running = *lock(&self.running);
                if running.jobs < jobs {
                    jobs = running.jobs;
                    let report = self.capacity_snapshot(running).0;
                    if report.capacity_reason == "ok" && report.available_slots > 0 {
                        return Some(report);
                    }
                }
            }
            thread::sleep((due - now).min(TICK));
        }
        None
    }

    /// 同一次心跳的排空与信任根要求一起生效，避免解除排空时短暂放行旧版本。
    fn apply_heartbeat_admission(&self, reply: &HeartbeatResponse) {
        let current = self.engine.trust_root_version();
        let required = reply
            .min_trust_root_version
            .filter(|min| current.is_none_or(|version| version < *min));
        let was_outdated = {
            let mut state = lock(&self.admission);
            state.draining = reply.drain;
            state.heartbeat_failed = false;
            if !reply.drain {
                state.quarantined = false;
            }
            std::mem::replace(&mut state.trust_root_outdated, required.is_some())
        };
        let Some(min_ver) = required else {
            if was_outdated {
                log!("trust root requirement satisfied or cleared; resuming claims");
            }
            return;
        };
        // 网络和验签不持准入锁。同步失败时保持暂停。
        let announced_base_url = reply.trust_root_base_url.as_deref();
        let cancel = Arc::new(AtomicBool::new(self.stopping()));
        let finished = AtomicBool::new(false);
        let outcome = thread::scope(|scope| {
            let cancel_watch = Arc::clone(&cancel);
            let done_flag = &finished;
            scope.spawn(move || {
                while !done_flag.load(Ordering::Acquire) {
                    if self.stopping() {
                        cancel_watch.store(true, Ordering::SeqCst);
                        return;
                    }
                    thread::sleep(TICK);
                }
            });
            let result = self
                .engine
                .sync_trust_root(min_ver, announced_base_url, &cancel);
            finished.store(true, Ordering::Release);
            result
        });
        match outcome {
            Ok(version) if version >= min_ver => {
                lock(&self.admission).trust_root_outdated = false;
                log!("rotated trust root to v{version} (center requires >= v{min_ver})");
            }
            Ok(version) => {
                if !was_outdated {
                    log!("trust root at v{version} is below required v{min_ver}; pausing claims");
                }
            }
            Err(error) => {
                if !was_outdated {
                    log!(
                        "trust root sync to v{min_ver} failed ({error}); pausing claims until updated"
                    );
                }
            }
        }
    }

    /// 供 `status` 子命令读取。写失败不影响运行。
    fn write_status(&self, reply: &HeartbeatResponse) -> Option<&'static str> {
        let path = self.settings.status_file.as_ref()?;
        let usage = self.engine.store().map(LocalStore::usage);
        let p2p = self.engine.p2p_status();
        let running = *lock(&self.running);
        let (capacity, constraint) = self.capacity_snapshot(running);
        let hint = capacity_hint(&capacity.capacity_reason, reply.drain);
        let trust_root_outdated = lock(&self.admission).trust_root_outdated;
        let status = serde_json::json!({
            "worker_id": self.client.worker_id(),
            "updated_at_ms": system_now_ms(),
            "draining": reply.drain,
            "running_jobs": running.jobs,
            "reserved_memory_mb": running.memory_mb,
            "effective_slots": capacity.effective_slots,
            "lean_threads": self.settings.lean_threads,
            "resource_constraint": constraint,
            "sandbox_slots_free": capacity.available_slots,
            "capacity_reason": capacity.capacity_reason,
            "onboarding_hint": format!("上次心跳时，{hint}当前状态待确认。"),
            "slots": self.settings.slots,
            "total_ram_mb": self.profile.total_ram_mb,
            "sandbox_cap_ram_mb": self.profile.sandbox_cap_ram_mb,
            "cpu_logical_cores": self.profile.cpu_logical_cores,
            "memory_tier": self.profile.memory_tier,
            "capabilities": capacity.capabilities,
            "p2p_enabled": p2p.iroh_node_id.is_some(),
            "p2p_upload_limit_kbps": p2p.upload_limit_kbps,
            "trust_root_version": self.engine.trust_root_version(),
            "min_trust_root_version": reply.min_trust_root_version,
            "trust_root_outdated": trust_root_outdated,
            "prewarm_packs_done": self.prewarm_done.load(Ordering::Relaxed),
            "prewarm_packs_total": self.prewarm_total.load(Ordering::Relaxed),
            "cache_used_bytes": usage.map(|usage| usage.used),
            "cache_capacity_bytes": usage.map(|usage| usage.capacity),
        });
        let staged = path.with_extension("tmp");
        let _ = fs::write(&staged, status.to_string()).and_then(|()| fs::rename(&staged, path));
        // 正常工作时，槽位频繁占用、释放，只更新快照。空闲时才提示用户状态变化。
        (running.jobs == 0 || reply.drain).then_some(hint)
    }
}
