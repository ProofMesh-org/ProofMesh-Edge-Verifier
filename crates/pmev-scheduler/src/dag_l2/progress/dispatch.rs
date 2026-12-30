//! 按拓扑序查询派发条件、依赖和模块状态。

#[cfg(doc)]
use crate::dag_l2::Certificate;
use crate::dag_l2::{plan::closure, ModuleStatus, Order, Plan, Progress, State};
use std::collections::BTreeMap;

impl Progress {
    fn names<'a>(&self, plan: &'a Plan, wanted: impl Fn(usize) -> bool) -> Vec<&'a str> {
        plan.order
            .iter()
            .filter(|&&i| wanted(i))
            .map(|&i| plan.manifest.modules[i].module_name.as_str())
            .collect()
    }

    /// 可以派发的模块，按拓扑序。出现任何失败或到期后为空。
    pub fn ready<'a>(&self, plan: &'a Plan) -> Vec<&'a str> {
        let failed = self.stopped();
        self.names(plan, |i| {
            !failed && self.modules[i] == State::Waiting && self.upstream_sealed(plan, i)
        })
    }

    /// 已派发、尚无结论的模块。重启后据此重新派发；任务编号不变，重复派发无害。
    /// 整体被拒后，据此取消。
    pub fn running<'a>(&self, plan: &'a Plan) -> Vec<&'a str> {
        self.names(plan, |i| self.modules[i] == State::Building)
    }

    /// 上游还没有全部封口时为 `None`。
    pub fn order(&self, plan: &Plan, name: &str) -> Option<Order> {
        let &i = plan.index.get(name)?;
        self.upstream_sealed(plan, i).then(|| Order {
            module_name: name.to_owned(),
            dependencies: self.artifacts(plan, i),
        })
    }

    /// 供合成器核对的上游封口命题及其完整类型摘要（决策 D39 第 2 条）。
    ///
    /// 这些命题在合成完整闭包时必须被替换为上游真实证明，不得残留在
    /// [`Certificate::assumed`] 中。上游还没有全部封口时为 `None`。
    pub fn assumptions<'a>(
        &'a self,
        plan: &Plan,
        name: &str,
    ) -> Option<BTreeMap<&'a str, &'a str>> {
        let &i = plan.index.get(name)?;
        if !self.upstream_sealed(plan, i) {
            return None;
        }
        let mut out = BTreeMap::new();
        for d in closure(&plan.deps, i) {
            if let State::Sealed { theorems, .. } = &self.modules[d] {
                out.extend(theorems.iter().map(|(n, t)| (n.as_str(), t.as_str())));
            }
        }
        Some(out)
    }

    /// 按拓扑序给出各模块的状态，供运维查看。
    pub fn statuses<'a>(&self, plan: &'a Plan) -> Vec<(&'a str, ModuleStatus)> {
        let failed = self.stopped();
        plan.order
            .iter()
            .map(|&i| {
                let status = match &self.modules[i] {
                    State::Building => ModuleStatus::Building,
                    State::Sealed { .. } => ModuleStatus::Sealed,
                    State::Failed(class) => ModuleStatus::Failed(*class),
                    State::Waiting if failed => ModuleStatus::Skipped,
                    State::Waiting if self.upstream_sealed(plan, i) => ModuleStatus::Ready,
                    State::Waiting => ModuleStatus::Blocked,
                };
                (plan.manifest.modules[i].module_name.as_str(), status)
            })
            .collect()
    }
}
