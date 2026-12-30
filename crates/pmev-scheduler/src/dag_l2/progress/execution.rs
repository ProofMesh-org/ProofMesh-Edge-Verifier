//! 模块启动、中心重试计数、整体期限与失败详情。

use super::{MAX_DETAILS, MAX_DETAIL_BYTES};
use crate::dag_l2::{Plan, Progress, ProgressError, State};
use pmev_contract::pm_v1::FailureClass;

/// 中心自己的崩溃或断电不该立即断送整份提交，也不能让一份输入反复压垮中心。
const MAX_CENTRAL_ATTEMPTS: u32 = 3;

impl Progress {
    /// 已在运行的模块可重复调用。
    pub fn start(&mut self, plan: &Plan, name: &str) -> Result<(), ProgressError> {
        let i = Self::find(plan, name)?;
        match self.modules[i] {
            State::Building => Ok(()),
            State::Waiting if !self.stopped() && self.upstream_sealed(plan, i) => {
                self.modules[i] = State::Building;
                Ok(())
            }
            _ => Err(ProgressError::NotReady),
        }
    }

    /// 记下第一个模块实际开始执行的时刻。只有第一次调用有效。
    pub fn start_clock(&mut self, at_ms: u64) {
        self.started_at_ms.get_or_insert(at_ms);
    }

    pub fn started_at_ms(&self) -> Option<u64> {
        self.started_at_ms
    }

    /// 中心编译定义模块之前调用，存盘后再开工：让中心崩溃的那次也算在内。
    /// 次数用尽时返回 `false`，不再增加。
    pub fn begin_compile(&mut self, plan: &Plan, name: &str) -> Result<bool, ProgressError> {
        let i = Self::find(plan, name)?;
        if self.modules[i] != State::Building {
            return Err(ProgressError::NotRunning);
        }
        Ok(count(&mut self.central_attempts[i]))
    }

    /// 同 [`Progress::begin_compile`]，用于闭包复核。
    pub fn begin_closure(&mut self) -> Result<bool, ProgressError> {
        if !self.awaits_closure() {
            return Err(ProgressError::NotReady);
        }
        Ok(count(&mut self.closure_attempts))
    }

    /// 整体期限已到：不再派发，也不再等在途模块。已经定下的结局不变。
    pub fn expire(&mut self, plan: &Plan) {
        self.expired |= self.outcome(plan).is_none();
    }

    /// 记下模块的最终失败。节点侧的重试与升档在此之前已经用尽。
    /// `ProofRejected` 只能来自中心或经另一成员确认，不能照抄单个节点的说法（决策 D22）。
    /// `detail` 会截短，控制字符换成空格。
    pub fn fail(
        &mut self,
        plan: &Plan,
        name: &str,
        class: FailureClass,
        detail: &str,
    ) -> Result<(), ProgressError> {
        let i = Self::find(plan, name)?;
        match self.modules[i] {
            State::Building => {
                self.modules[i] = State::Failed(class);
                if !detail.is_empty() && self.details.len() < MAX_DETAILS {
                    self.details.insert(i, shorten(detail));
                }
                Ok(())
            }
            State::Failed(known) if known == class => Ok(()),
            State::Waiting => Err(ProgressError::NotRunning),
            State::Failed(_) | State::Sealed { .. } => Err(ProgressError::Conflict),
        }
    }

    /// 失败模块的说明。说明过多时后来的不留。
    pub fn detail(&self, plan: &Plan, name: &str) -> Option<&str> {
        self.details.get(plan.index.get(name)?).map(String::as_str)
    }
}

fn count(attempts: &mut u32) -> bool {
    let more = *attempts < MAX_CENTRAL_ATTEMPTS;
    *attempts += u32::from(more);
    more
}

fn shorten(detail: &str) -> String {
    let mut end = detail.len().min(MAX_DETAIL_BYTES);
    while !detail.is_char_boundary(end) {
        end -= 1;
    }
    detail[..end].replace(char::is_control, " ")
}
