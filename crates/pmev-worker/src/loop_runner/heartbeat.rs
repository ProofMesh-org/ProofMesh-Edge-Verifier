//! 心跳、准入状态同步和本地状态文件。

use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use pmev_cas::local_store::LocalStore;
use pmev_contract::edge_v2::*;

use super::cache::answer_custody;
use super::memory_notice::{estimate, Estimate};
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
            let memory_epoch = lock(&self.memory_notices).epoch();
            let early = refresh.is_some();
            let capacity = refresh.take().unwrap_or_else(|| self.capacity_report());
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
            let (free_ram_mb, usable) = self.reported_memory();
            let request = HeartbeatRequest {
                protocol_version: EDGE_PROTOCOL_VERSION,
                worker_id: self.client.worker_id().to_owned(),
                free_ram_mb,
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
                    self.apply_heartbeat_admission(&reply);
                    // 心跳线程独占协商状态。先处理排空和信任根，再按本次确实发出的
                    // 容量报告解锁；中心撤销协商则恢复旧路径。
                    if !self.client.accepts_capacity_report()
                        || (negotiated
                            && capacity.capacity_reason == "ok"
                            && capacity.available_slots > 0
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
                    }
                    if !confirmed {
                        confirmed = true;
                        if let Some(call) = &self.on_online {
                            call();
                        }
                    }
                    self.write_status(
                        &reply,
                        memory_epoch,
                        &capacity,
                        usable.then_some(request.free_ram_mb),
                        &mut notices,
                    );
                    custody = reply
                        .custody_challenge
                        .map(|challenge| answer_custody(&challenge, self.engine.store()));
                    // 质询有时限，尽快答复；但不连续提前，否则一答一问会变成空转。
                    if custody.is_some() && !answered_early {
                        answered_early = true;
                        TICK
                    } else {
                        answered_early = false;
                        let wait = Duration::from_secs(reply.next_heartbeat_secs.into());
                        if busy && self.client.accepts_capacity_report() {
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
                    self.invalidate_memory_notice(false);
                    if let Some(hint) = notices.failure(&error) {
                        log!(
                            "heartbeat failed: {error}; retrying in {}s{hint}",
                            wait.as_secs()
                        );
                    }
                    wait
                }
            };
            self.pause(wait);
        }
    }

    /// 仅在成功上报满槽后使用。还槽才重新探测，多个槽同时归还合并为一次。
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

    /// 窗口提醒不依赖状态文件。用成功上报的读数计算，回包后核对当前报价是否仍在门槛同侧。
    fn write_status(
        &self,
        reply: &HeartbeatResponse,
        epoch: u64,
        reported: &CapacityReport,
        free_mb: Option<u32>,
        notices: &mut HeartbeatNotices,
    ) {
        let sample = free_mb
            .and_then(|free| estimate(&self.profile, self.settings.max_memory_mb, reported, free));
        let path = self.settings.status_file.as_ref();
        let running = *lock(&self.running);
        let (capacity, constraint, current_cap) = self.capacity_snapshot(running);
        let hint = capacity_hint(&capacity.capacity_reason, reply.drain);
        let confirmed = sample.filter(|s| {
            capacity.capacity_reason == reported.capacity_reason
                && s.still_applies(current_cap)
                && self.check_admission().is_ok()
                && running.jobs == 0
        });
        // 领取和暂停也会撤下提醒。只在提醒锁内排定输出次序，不持此锁探测宿主或写文件。
        let warning = {
            let mut state = lock(&self.memory_notices);
            let current = state.epoch() == epoch;
            let low = confirmed.filter(|s| current && s.is_low());
            let changed = state.observe(epoch, confirmed, Instant::now());
            let announce = reply.drain || (path.is_some() && current && running.jobs == 0);
            let fallback = notices.success(announce.then_some(hint));
            if let Some(message) = &changed {
                log!("{message}");
            }
            // 已解释额度、刚刚解除或读数矛盾时，不再报告“有接单余量”。
            let stale = sample.is_some() && confirmed.is_none();
            let skip_ok = capacity.capacity_reason == "ok" && (changed.is_some() || stale);
            if let Some(message) = fallback.filter(|_| low.is_none() && !skip_ok) {
                log!("{message}");
            }
            low.map(Estimate::warning)
        };
        let Some(path) = path else {
            return;
        };
        let usage = self.engine.store().map(LocalStore::usage);
        let p2p = self.engine.p2p_status();
        let snapshot = warning.as_deref().unwrap_or(hint);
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
            "onboarding_hint": format!("上次心跳时，{snapshot}当前状态待确认。"),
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
    }
}
