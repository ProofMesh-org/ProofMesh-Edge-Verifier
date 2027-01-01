use super::{below, CanaryJudgement, RandomSource, TrustState};
use serde::{Deserialize, Serialize};

/// 平均每多少单抽检一次；隔离的节点不派单。
pub fn canary_interval(state: TrustState) -> Option<u32> {
    match state {
        TrustState::Probation => Some(5),
        TrustState::Active => Some(15),
        TrustState::HighTrust => Some(40),
        TrustState::Quarantined => None,
    }
}

/// 晋级所需的金丝雀次数。首单可预测，所以比三次多要一次。
const ACTIVE_MIN_CANARIES: u32 = 4;
const HIGH_TRUST_MIN_CHECKS: u32 = 20;
/// 正面证据封顶，避免老节点靠积累的信用抵消近期的失败。
const MAX_GOOD_EVIDENCE: f64 = 60.0;

/// 节点信誉，计数与 `workers` 表的列对应。门限是工程取值，没有用线上数据校准过。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustRecord {
    pub state: TrustState,
    pub canary_passed: u32,
    pub canary_failed: u32,
    pub custody_passed: u32,
    pub custody_failed: u32,
    pub spot_audit_passed: u32,
    pub spot_audit_failed: u32,
    /// 已决定抽检但还没有得到结论。
    pub canary_due: bool,
    /// 隔离所依据的金丝雀。
    pub quarantined_by: Option<String>,
}

impl Default for TrustRecord {
    fn default() -> Self {
        Self {
            state: TrustState::Probation,
            canary_passed: 0,
            canary_failed: 0,
            custody_passed: 0,
            custody_failed: 0,
            spot_audit_passed: 0,
            spot_audit_failed: 0,
            canary_due: true,
            quarantined_by: None,
        }
    }
}

/// 状态变化。进入 `Quarantined` 时，调用方须立即吊销凭证、作废未复核的在途单并回调 Host。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Transition {
    pub from: TrustState,
    pub to: TrustState,
}

impl TrustRecord {
    /// Beta(1, 1) 先验下的诚实概率均值。
    pub fn score(&self) -> f64 {
        let good = f64::from(self.canary_passed)
            + f64::from(self.spot_audit_passed)
            + 0.2 * f64::from(self.custody_passed);
        let bad = 3.0 * f64::from(self.custody_failed) + 10.0 * f64::from(self.spot_audit_failed);
        let alpha = 1.0 + good.min(MAX_GOOD_EVIDENCE);
        alpha / (alpha + 1.0 + bad)
    }

    /// 每次领单时调用，决定这一单是否抽检。按 `1/间隔` 独立抽取，节点数单数也猜不到时机。
    /// 决定抽检后欠账一直保留，直到得到结论，拒单或报故障都躲不掉。
    pub fn wants_canary(&mut self, rng: &mut dyn RandomSource) -> bool {
        let Some(interval) = canary_interval(self.state) else {
            return false;
        };
        self.canary_due |= below(rng, interval as usize) == 0;
        self.canary_due
    }

    /// 记入金丝雀结论。只有 [`super::CanaryViolation`] 能导致隔离。
    pub fn record_canary(&mut self, judgement: &CanaryJudgement) -> Option<Transition> {
        if self.state == TrustState::Quarantined {
            return None;
        }
        match judgement {
            CanaryJudgement::Caught => {
                self.canary_due = false;
                self.canary_passed = self.canary_passed.saturating_add(1);
                self.reassess()
            }
            CanaryJudgement::FalsePass(violation) => {
                self.canary_failed = self.canary_failed.saturating_add(1);
                self.quarantined_by = Some(violation.canary_id.clone());
                self.move_to(TrustState::Quarantined)
            }
            CanaryJudgement::Inconclusive | CanaryJudgement::Void => None,
        }
    }

    pub fn record_custody(&mut self, passed: bool) -> Option<Transition> {
        let slot = if passed {
            &mut self.custody_passed
        } else {
            &mut self.custody_failed
        };
        *slot = slot.saturating_add(1);
        self.reassess()
    }

    /// 抽查结论，包括节点回报 `failed` 但独立复核通过的情形（记为未通过）。
    pub fn record_audit(&mut self, passed: bool) -> Option<Transition> {
        let slot = if passed {
            &mut self.spot_audit_passed
        } else {
            &mut self.spot_audit_failed
        };
        *slot = slot.saturating_add(1);
        self.reassess()
    }

    /// 事后发现某个金丝雀无效时，撤销它造成的隔离，节点回到观察期重新抽检。
    pub fn rescind(&mut self, canary_id: &str) -> Option<Transition> {
        if self.state != TrustState::Quarantined
            || self.quarantined_by.as_deref() != Some(canary_id)
        {
            return None;
        }
        self.canary_failed = self.canary_failed.saturating_sub(1);
        self.quarantined_by = None;
        self.canary_due = true;
        self.move_to(TrustState::Probation)
    }

    fn move_to(&mut self, to: TrustState) -> Option<Transition> {
        let from = std::mem::replace(&mut self.state, to);
        (from != to).then_some(Transition { from, to })
    }

    /// Shared minimum for a probation exit. This check does not grant a role.
    pub fn qualifies_for_active(&self) -> bool {
        self.canary_passed >= ACTIVE_MIN_CANARIES && self.score() >= 0.8
    }

    /// 一次最多变动一级，升降门限错开以免来回跳动。
    fn reassess(&mut self) -> Option<Transition> {
        let score = self.score();
        let checks = self.canary_passed.saturating_add(self.spot_audit_passed);
        let to = match self.state {
            TrustState::Probation if self.qualifies_for_active() => TrustState::Active,
            TrustState::Active if score < 0.75 => TrustState::Probation,
            TrustState::Active if checks >= HIGH_TRUST_MIN_CHECKS && score >= 0.95 => {
                TrustState::HighTrust
            }
            TrustState::HighTrust if score < 0.93 => TrustState::Active,
            state => state,
        };
        self.move_to(to)
    }
}
