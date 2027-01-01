//! 可用容量、领单报价和槽位预留。

use pmev_contract::edge_v2::{CapacityReport, MemoryClass};
use pmev_contract::tier::{home_sandbox_cap_mb, MemoryTier, HOME_LEAF_ESTIMATE_MB};
use pmev_sandbox::limits::{reserve_memory_cap, HostMemory, MIB};

use super::{
    lock, ClaimOffer, JobEngine, ResourceConstraint, Runner, Running, Slot, MAX_PARTIAL_CLAIMS,
    MIN_ASSIGNMENT_MB,
};

const PREFERRED_SLOT_MB: u32 = 4 * 1024;

/// 领单报价和本机提醒都先留出 15% 余量，再按家用机上限计算。两步分别向下取整。
pub(super) fn steady_budget_mb(total: u32, free: u32) -> u32 {
    let steady = u32::try_from(u64::from(free) * 85 / 100).unwrap_or(0);
    home_sandbox_cap_mb(total, steady)
}

impl<E: JobEngine> Runner<'_, E> {
    /// 保留原心跳读数。只有同一次采样的总量和档位仍适用时，才据此提示额度。
    pub(super) fn reported_memory(&self) -> (u32, bool) {
        let Some(host) = self.host.memory() else {
            return (0, false);
        };
        let total = to_mb(host.total_bytes);
        let free = to_mb(host.available_bytes);
        let usable = free > 0
            && host.available_bytes <= host.total_bytes
            && total == self.profile.total_ram_mb
            && MemoryTier::from_total_ram_mb(total)
                .is_some_and(|tier| tier >= self.profile.memory_tier);
        (free, usable)
    }

    /// 运行中 cgroup 可能缩容。注册时的档位失效后，不再按旧档位领单或开工。
    pub(super) fn memory_for_jobs(&self) -> Option<HostMemory> {
        let host = self.host.memory()?;
        let tier = MemoryTier::from_total_ram_mb(to_mb(host.total_bytes))?;
        (tier >= self.profile.memory_tier).then_some(host)
    }

    pub(super) fn effective_slots(&self) -> u16 {
        self.settings
            .slots
            .min(self.profile.cpu_logical_cores.max(1) / self.settings.lean_threads.max(1))
    }

    fn reservation_limit_mb(&self) -> u32 {
        self.profile
            .sandbox_cap_ram_mb
            .min(self.settings.max_memory_mb.unwrap_or(u32::MAX))
    }

    /// 领单时上报的空闲内存。中心按它定任务的内存上限，而 [`Self::reserve`] 会在领到后按当时的
    /// 空闲内存复核；长轮询期间空闲内存常会少一些，所以先留出余量，否则领到的任务都得拒掉。
    pub(super) fn claim_offer(&self, whole: bool) -> ClaimOffer {
        let running = *lock(&self.running);
        self.offer_for(whole, running)
    }

    fn offer_for(&self, whole: bool, running: Running) -> ClaimOffer {
        if running.exclusive {
            return ClaimOffer::default();
        }
        let Some(host) = self.memory_for_jobs() else {
            return ClaimOffer::default();
        };
        let total = to_mb(host.total_bytes);
        // 对累计预留总和应用 min(空闲的 60%, 总内存 50%, max_memory_mb)（O3）。
        let budget =
            steady_budget_mb(total, to_mb(host.available_bytes)).min(self.reservation_limit_mb());
        let room = budget.saturating_sub(running.memory_mb);
        let slots = self.effective_slots();
        if slots > 1 && running.jobs > 0 && room < HOME_LEAF_ESTIMATE_MB {
            // 其余槽位暂时让出，避免持有领单权等待一次不能接普通任务的长轮询。
            return ClaimOffer::default();
        }
        let remaining = slots.saturating_sub(running.jobs);
        let parts = u32::from(remaining).min(room / HOME_LEAF_ESTIMATE_MB);
        let tier_cap = self.profile.memory_tier.sandbox_ram_mb();
        let full_cap = room.min(tier_cap);
        // Only an idle node can offer an exclusive sandbox. Small and single-slot
        // nodes keep accepting either class at the full live cap.
        let can_split = slots > 1 && budget >= 2 * HOME_LEAF_ESTIMATE_MB;
        let cap_mb = if can_split && parts >= 2 && !whole {
            // 优先给当前任务 4 GiB，同时为其余可用槽保留普通任务所需的额度。
            (room / parts)
                .max(PREFERRED_SLOT_MB)
                .min(room - (parts - 1) * HOME_LEAF_ESTIMATE_MB)
                .min(full_cap)
        } else {
            full_cap
        };
        let free_ram_mb = if self.profile.memory_tier == MemoryTier::T4_128G {
            // 中心对这一档直接用上报值作上限，不再乘 60%。
            cap_mb
        } else {
            // 中心向下取整，反推时须向上取整。4096 MiB 需上报 6827。
            u32::try_from((u64::from(cap_mb) * 100).div_ceil(60)).unwrap_or(u32::MAX)
        };
        let split = can_split && (!whole || running.jobs > 0);
        ClaimOffer {
            available_slots: if cap_mb < MIN_ASSIGNMENT_MB {
                0
            } else {
                remaining.min(u16::try_from(parts.max(1)).unwrap_or(u16::MAX))
            },
            cap_mb,
            free_ram_mb,
            split,
            memory_class: if split {
                Some(MemoryClass::Split)
            } else if can_split {
                Some(MemoryClass::Whole)
            } else {
                None
            },
        }
    }

    #[cfg(test)]
    pub(super) fn capacity(&self, running: Running) -> (u16, Option<ResourceConstraint>) {
        let (offer, constraint) = self.offered_capacity(running);
        (offer.available_slots, constraint)
    }

    /// Capacity for ordinary leaves. A smaller idle node can still take one narrow job.
    fn offered_capacity(&self, running: Running) -> (ClaimOffer, Option<ResourceConstraint>) {
        let slots = self.effective_slots();
        let offer = self.offer_for(false, running);
        let free = slots.saturating_sub(running.jobs);
        let reason = if offer.available_slots < free {
            Some(ResourceConstraint::MemoryBound)
        } else if slots < self.settings.slots {
            Some(ResourceConstraint::ThreadBound)
        } else if slots == 1 {
            Some(ResourceConstraint::SingleSlotWholeBudget)
        } else {
            None
        };
        (offer, reason)
    }

    pub(super) fn capacity_report(&self) -> CapacityReport {
        let running = *lock(&self.running);
        self.capacity_snapshot(running).0
    }

    pub(super) fn capacity_snapshot(
        &self,
        running: Running,
    ) -> (CapacityReport, Option<ResourceConstraint>, u32) {
        let capabilities = self.engine.capabilities();
        let toolchains = self.engine.toolchains();
        let effective_slots = self.effective_slots();
        let (offer, constraint) = self.offered_capacity(running);
        let mut available = offer.available_slots;
        let admission = *lock(&self.admission);
        let reason = if self.stopping() || admission.draining || admission.quarantined {
            "draining"
        } else if admission.updater_paused {
            "paused"
        } else if admission.trust_root_outdated {
            "trust_root"
        } else if admission.heartbeat_failed {
            "heartbeat_failed"
        } else if capabilities.is_empty() || toolchains.is_empty() {
            "no_capability"
        } else if self.host.hold(running.jobs > 0).is_some() {
            "host_busy"
        } else if running.partial_claims >= MAX_PARTIAL_CLAIMS && running.jobs > 0 {
            "draining"
        } else if running.exclusive || running.jobs >= effective_slots {
            "slots_busy"
        } else if available == 0 {
            "insufficient_memory"
        } else {
            "ok"
        };
        if reason != "ok" {
            available = 0;
        } else if running.partial_claims >= MAX_PARTIAL_CLAIMS {
            // 排空后先给一份整额任务报价。
            available = available.min(1);
        }
        let report = CapacityReport {
            configured_slots: self.settings.slots,
            effective_slots,
            active_slots: running.jobs,
            available_slots: available,
            capabilities,
            toolchains,
            private_packs: true,
            capacity_reason: reason.into(),
        };
        (report, constraint, offer.cap_mb)
    }

    #[cfg(test)]
    pub(super) fn reserve(&self, memory_mb: u32) -> Option<Slot<'_>> {
        self.reserve_for_claim(memory_mb, None)
    }

    /// 按任务要求的上限预留内存。给不出时拒绝，不会悄悄降低上限再跑：
    /// 那样触顶会被误当成任务需要更大的机器。
    ///
    /// 对累计预留总和同时应用空闲内存 60% 与总内存 50% 上限（审查发现 O3）。
    pub(super) fn reserve_for_claim(
        &self,
        memory_mb: u32,
        reservation: Option<MemoryClass>,
    ) -> Option<Slot<'_>> {
        let exclusive = reservation == Some(MemoryClass::Whole);
        let host = self.memory_for_jobs()?;
        let admission = self.admission_guard().ok()?;
        let mut running = lock(&self.running);
        if running.exclusive || (exclusive && running.jobs > 0) {
            return None;
        }
        let after = running.memory_mb.checked_add(memory_mb)?;
        if after > self.reservation_limit_mb()
            || memory_mb > self.profile.memory_tier.sandbox_ram_mb()
        {
            return None;
        }
        let requested = u64::from(memory_mb).checked_mul(MIB)?;
        let reserved = u64::from(running.memory_mb).checked_mul(MIB)?;
        let granted = reserve_memory_cap(host, reserved, requested)?;
        if granted < requested {
            return None;
        }
        // 预留成功与暂停补位同时生效，心跳不会看到第 16 单已接但仍可补位。
        running.partial_claims = if reservation == Some(MemoryClass::Split) {
            running.partial_claims + 1
        } else {
            0
        };
        running.exclusive = exclusive;
        running.memory_mb = after;
        running.jobs += 1;
        drop(running);
        drop(admission);
        self.interrupt_prewarm();
        Some(Slot {
            running: &self.running,
            memory_mb,
        })
    }
}

fn to_mb(bytes: u64) -> u32 {
    u32::try_from(bytes / MIB).unwrap_or(u32::MAX)
}
