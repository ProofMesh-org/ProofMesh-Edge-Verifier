//! 只解释本机单题额度，不推断中心未派单的原因，也不参与准入。

use pmev_contract::tier::HOME_SMALL_LEAF_ESTIMATE_MB;
use std::time::{Duration, Instant};

const UPDATE_INTERVAL: Duration = Duration::from_secs(30);
const WITHDRAWN: &str = "当前条件有变化，已撤下上次内存提醒。";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Estimate {
    pub(super) budget_mb: u32,
    pub(super) capped: bool,
}

impl Estimate {
    pub(super) fn is_low(self) -> bool {
        self.budget_mb < HOME_SMALL_LEAF_ESTIMATE_MB
    }

    pub(super) fn still_applies(self, current_cap: u32) -> bool {
        current_cap > 0 && self.is_low() == (current_cap < HOME_SMALL_LEAF_ESTIMATE_MB)
    }

    pub(super) fn warning(self) -> String {
        let budget = self.budget_mb;
        let gap = HOME_SMALL_LEAF_ESTIMATE_MB.saturating_sub(budget);
        let advice = if self.capped {
            "任务内存上限也低于要求，仅退出应用还不够。请核对矿机的内存设置。"
        } else {
            "实际要腾出的内存量可能不同。可先保存工作，退出闲置应用，矿机会自动重试。"
        };
        format!("本机估算，接 {HOME_SMALL_LEAF_ESTIMATE_MB} MiB 的草稿小题时，每题可用内存 {budget} MiB，额度还差 {gap} MiB。{advice}")
    }
}

#[derive(Default)]
pub(super) struct MemoryNotices {
    epoch: u64,
    visible: bool,
    last: Option<(Estimate, Instant)>,
}

impl MemoryNotices {
    pub(super) fn epoch(&self) -> u64 {
        self.epoch
    }

    #[cfg(test)]
    pub(super) fn active(&self) -> bool {
        self.visible
    }

    pub(super) fn observe(
        &mut self,
        epoch: u64,
        sample: Option<Estimate>,
        now: Instant,
    ) -> Option<String> {
        if epoch != self.epoch {
            return None;
        }
        let Some(sample) = sample else {
            return std::mem::take(&mut self.visible).then(|| WITHDRAWN.into());
        };
        if !sample.is_low() {
            self.last = None;
            return std::mem::take(&mut self.visible).then(|| format!("内存提醒已解除。本机估算已达到 {HOME_SMALL_LEAF_ESTIMATE_MB} MiB 的草稿小题要求，矿机会自动尝试接单。"));
        }
        // 按实际输出时间限频，持续波动也能更新。上限原因改变时立即给出新建议。
        if let Some((last, printed)) = self.last {
            if (self.visible && last == sample)
                || (last.capped == sample.capped
                    && now.saturating_duration_since(printed) < UPDATE_INTERVAL)
            {
                return None;
            }
        }
        self.visible = true;
        self.last = Some((sample, now));
        Some(sample.warning())
    }

    pub(super) fn invalidate(&mut self, assigned: bool) -> Option<&'static str> {
        // 即使尚未显示提醒，也要作废正在等待回复的旧心跳。
        self.epoch = self.epoch.wrapping_add(1);
        // 短时忙碌或收到更小的任务不会重置限频，否则每完成一题就可能刷屏。
        std::mem::take(&mut self.visible).then_some(if assigned {
            "已收到任务，已撤下上次内存提醒。"
        } else {
            WITHDRAWN
        })
    }
}

/// 仅估算空闲单槽的本机额度，不推断中心的考核或派单状态。
pub(super) fn estimate(
    profile: &pmev_contract::edge_v2::NodeProfile,
    max_memory_mb: Option<u32>,
    capacity: &pmev_contract::edge_v2::CapacityReport,
    free: u32,
) -> Option<Estimate> {
    use pmev_contract::{pm_v1::DRAFT_CAPABILITY, tier::MemoryTier};

    if capacity.effective_slots != 1
        || capacity.active_slots != 0
        || !capacity.capabilities.contains(DRAFT_CAPABILITY)
        || capacity.toolchains.is_empty()
        || profile.memory_tier == MemoryTier::T4_128G
        || !(1..=profile.total_ram_mb).contains(&free)
    {
        return None;
    }
    let limit = profile
        .sandbox_cap_ram_mb
        .min(profile.memory_tier.sandbox_ram_mb())
        .min(max_memory_mb.unwrap_or(u32::MAX));
    let budget_mb = super::capacity::steady_budget_mb(profile.total_ram_mb, free).min(limit);
    // 容量报告和心跳中的可用内存分两次采样。跨过最小领单门槛时等下一次心跳。
    let available = budget_mb >= super::MIN_ASSIGNMENT_MB;
    match (
        capacity.capacity_reason.as_str(),
        capacity.available_slots,
        available,
    ) {
        ("ok", 1, true) | ("insufficient_memory", 0, false) => Some(Estimate {
            budget_mb,
            capped: limit < HOME_SMALL_LEAF_ESTIMATE_MB,
        }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pmev_contract::{
        edge_v2::{CapacityReport, NodeProfile},
        pm_v1::DRAFT_CAPABILITY,
        tier::MemoryTier,
    };

    fn idle_home_slot() -> (NodeProfile, CapacityReport) {
        let profile = NodeProfile {
            total_ram_mb: 8033,
            memory_tier: MemoryTier::T1_16G,
            sandbox_cap_ram_mb: 2048,
            ..crate::loop_runner::tests::profile()
        };
        let capacity = CapacityReport {
            configured_slots: 1,
            effective_slots: 1,
            active_slots: 0,
            available_slots: 1,
            capabilities: [DRAFT_CAPABILITY.to_owned()].into(),
            toolchains: [crate::loop_runner::tests::TOOLCHAIN.to_owned()].into(),
            private_packs: true,
            capacity_reason: "ok".into(),
        };
        (profile, capacity)
    }

    #[test]
    fn estimate_rounds_each_step_and_distinguishes_fixed_limits() {
        let (mut p, c) = idle_home_slot();
        for (free, budget_mb) in [(503, 256), (3575, 1822), (4016, 2047), (4017, 2048)] {
            let expected = Estimate {
                budget_mb,
                capped: false,
            };
            assert_eq!(estimate(&p, None, &c, free), Some(expected), "free={free}");
        }
        let capped = Estimate {
            budget_mb: 1536,
            capped: true,
        };
        assert_eq!(estimate(&p, Some(1536), &c, 4500), Some(capped));
        p.sandbox_cap_ram_mb = 1536;
        assert_eq!(estimate(&p, None, &c, 4500), Some(capped));
        let both = estimate(&p, None, &c, 2000).unwrap();
        assert_eq!((both.budget_mb, both.capped), (1020, true));
    }

    #[test]
    fn estimate_requires_consistent_samples_even_below_the_smallest_offer() {
        let (p, mut c) = idle_home_slot();
        for free in [0, 502, 8034] {
            assert_eq!(estimate(&p, None, &c, free), None);
        }
        c.available_slots = 0;
        c.capacity_reason = "insufficient_memory".into();
        assert_eq!(estimate(&p, None, &c, 502).unwrap().budget_mb, 255);
        assert_eq!(estimate(&p, None, &c, 503), None);
        c.active_slots = 1;
        assert_eq!(estimate(&p, None, &c, 502), None);
        c.active_slots = 0;
        c.capacity_reason = "host_busy".into();
        assert_eq!(estimate(&p, None, &c, 502), None);
    }

    #[test]
    fn estimate_skips_other_workloads_and_unavailable_draft_environments() {
        let (mut p, c) = idle_home_slot();
        let mut other = c.clone();
        other.configured_slots = 2;
        other.effective_slots = 2;
        assert_eq!(estimate(&p, None, &other, 3575), None);
        let mut missing = c.clone();
        missing.toolchains.clear();
        assert_eq!(estimate(&p, None, &missing, 3575), None);
        let mut formal = c.clone();
        formal.capabilities = ["lean4:l2".into()].into();
        assert_eq!(estimate(&p, None, &formal, 3575), None);
        p.memory_tier = MemoryTier::T4_128G;
        p.total_ram_mb = 131_072;
        assert_eq!(estimate(&p, None, &c, 3575), None);
    }

    fn sample_mb(budget_mb: u32) -> Option<Estimate> {
        Some(Estimate {
            budget_mb,
            capped: false,
        })
    }

    #[test]
    fn memory_updates_are_timed_from_the_last_print_and_rearm_after_recovery() {
        let mut notices = MemoryNotices::default();
        let epoch = notices.epoch();
        let start = Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        assert!(notices.observe(epoch, sample_mb(2048), at(0)).is_none());
        let low = notices.observe(epoch, sample_mb(1822), at(1)).unwrap();
        assert!(low.contains("每题可用内存 1822 MiB，额度还差 226 MiB"));
        assert!(notices.observe(epoch, sample_mb(1822), at(15)).is_none());
        assert!(notices.observe(epoch, sample_mb(2000), at(30)).is_none());
        let changed = notices.observe(epoch, sample_mb(2047), at(31)).unwrap();
        assert!(changed.contains("额度还差 1 MiB"));
        let capped = Some(Estimate {
            budget_mb: 1536,
            capped: true,
        });
        let advice = notices.observe(epoch, capped, at(32)).unwrap();
        assert!(advice.contains("额度还差 512 MiB") && advice.contains("仅退出应用还不够"));
        assert_eq!(
            notices.observe(epoch, sample_mb(1822), at(33)),
            Some(low.clone())
        );
        assert!(notices.observe(epoch, sample_mb(1822), at(65)).is_none());
        let recovered = notices.observe(epoch, sample_mb(2048), at(68)).unwrap();
        assert!(recovered.contains("内存提醒已解除") && recovered.contains("自动尝试接单"));
        assert!(!notices.active());
        assert!(notices.observe(epoch, sample_mb(2048), at(69)).is_none());
        assert_eq!(notices.observe(epoch, sample_mb(1822), at(70)), Some(low));
    }

    #[test]
    fn discard_a_sample_when_the_offer_crossed_the_threshold_in_flight() {
        let low = sample_mb(2047).unwrap();
        let high = sample_mb(2048).unwrap();
        assert!(low.still_applies(1822) && high.still_applies(4096));
        assert!(!low.still_applies(0));
        assert!(!low.still_applies(2048));
        assert!(!high.still_applies(2047));
    }

    #[test]
    fn stale_heartbeats_cannot_restore_or_clear_a_newer_notice() {
        let now = Instant::now();
        let mut notices = MemoryNotices::default();
        for (assigned, now) in [(true, now), (false, now + UPDATE_INTERVAL)] {
            let old = notices.epoch();
            assert!(notices.invalidate(assigned).is_none());
            assert!(notices.observe(old, sample_mb(1822), now).is_none());
            assert!(!notices.active());
            let current = notices.epoch();
            assert!(notices.observe(current, sample_mb(1822), now).is_some());
            assert!(notices.observe(old, sample_mb(2048), now).is_none());
            assert!(notices.observe(old, None, now).is_none());
            assert!(notices.active());
            let message = notices.invalidate(assigned).unwrap();
            assert!(message.contains("已撤下") && !message.contains("已达到"));
            assert_eq!(message.contains("已收到任务"), assigned);
            assert!(notices.observe(current, sample_mb(1822), now).is_none());
            assert!(notices
                .observe(
                    notices.epoch(),
                    sample_mb(1822),
                    now + Duration::from_secs(1)
                )
                .is_none());
            assert!(!notices.active());
        }
        let epoch = notices.epoch();
        let now = now + 2 * UPDATE_INTERVAL;
        assert!(notices.observe(epoch, sample_mb(1822), now).is_some());
        let unknown = notices.observe(epoch, None, now).unwrap();
        assert!(unknown.contains("已撤下") && !unknown.contains("已达到"));
        assert!(!notices.active());
        assert!(notices.observe(epoch, None, now).is_none());
    }
}
