use super::{
    certificate::{only_kernel, states},
    plan::closure,
    Certificate, Closure, ClosureCertificate, DagOutcome, ModuleStatus, Order, Plan, Progress,
    ProgressError, Role, State, SCHEMA_VERSION,
};
use pmev_contract::pm_v1::{is_valid_sha256_hex, FailureClass};
use std::collections::BTreeMap;

/// 中心自己的崩溃或断电不该立即断送整份提交，也不能让一份输入反复压垮中心。
const MAX_CENTRAL_ATTEMPTS: u32 = 3;
const MAX_DETAIL_BYTES: usize = 256;
const MAX_DETAILS: usize = 64;

impl Progress {
    pub fn new(plan: &Plan) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            manifest_sha256: plan.sha256.clone(),
            modules: vec![State::Waiting; plan.manifest.modules.len()],
            closure: Closure::Pending,
            central_attempts: vec![0; plan.manifest.modules.len()],
            closure_attempts: 0,
            started_at_ms: None,
            expired: false,
            details: BTreeMap::new(),
        }
    }

    pub fn to_json(&self) -> String {
        // 只含整数、字符串和枚举，不会失败；万一失败，空串读回时报 Corrupt。
        serde_json::to_string(self).unwrap_or_default()
    }

    /// 读回时重查不变量，坏数据不会变成“已封口”。
    pub fn from_json(plan: &Plan, text: &str) -> Result<Self, ProgressError> {
        let progress: Self = serde_json::from_str(text).map_err(|_| ProgressError::Corrupt)?;
        let valid = progress.schema_version == SCHEMA_VERSION
            && progress.manifest_sha256 == plan.sha256
            && progress.modules.len() == plan.manifest.modules.len()
            && progress.central_attempts.len() == progress.modules.len()
            && progress.details.len() <= MAX_DETAILS
            && progress.details.iter().all(|(&i, detail)| {
                matches!(progress.modules.get(i), Some(State::Failed(_)))
                    && detail.len() <= MAX_DETAIL_BYTES
            })
            && (progress.closure == Closure::Pending || progress.all_sealed())
            && progress
                .modules
                .iter()
                .enumerate()
                .all(|(i, state)| match state {
                    State::Waiting => true,
                    State::Sealed { artifact, theorems } => {
                        is_valid_sha256_hex(artifact)
                            && states(&plan.manifest.modules[i], theorems)
                            && progress.upstream_sealed(plan, i)
                    }
                    State::Building | State::Failed(_) => progress.upstream_sealed(plan, i),
                });
        valid.then_some(progress).ok_or(ProgressError::Corrupt)
    }

    fn upstream_sealed(&self, plan: &Plan, i: usize) -> bool {
        plan.deps[i]
            .iter()
            .all(|&d| matches!(self.modules[d], State::Sealed { .. }))
    }

    fn all_sealed(&self) -> bool {
        self.modules
            .iter()
            .all(|s| matches!(s, State::Sealed { .. }))
    }

    /// 不再开始新的模块。
    fn stopped(&self) -> bool {
        self.expired || self.modules.iter().any(|s| matches!(s, State::Failed(_)))
    }

    pub(super) fn find(plan: &Plan, name: &str) -> Result<usize, ProgressError> {
        plan.index
            .get(name)
            .copied()
            .ok_or(ProgressError::UnknownModule)
    }

    fn artifacts(&self, plan: &Plan, i: usize) -> BTreeMap<String, String> {
        closure(&plan.deps, i)
            .into_iter()
            .filter_map(|d| match &self.modules[d] {
                State::Sealed { artifact, .. } => Some((
                    plan.manifest.modules[d].module_name.clone(),
                    artifact.clone(),
                )),
                _ => None,
            })
            .collect()
    }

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

    /// 记下中心的终审通过（决策 D39）。同一结论可重复提交。
    ///
    /// 按 D39，[`Certificate::assumed`] 必须为空，且允许的公理只有三个标准内核公理。
    /// 当被封口的是根模块且整体尚未到期时，根模块本身的完整闭包终审即直接关闭整体，
    /// 无需第二轮内核复核。
    pub fn seal(&mut self, plan: &Plan, certificate: &Certificate) -> Result<(), ProgressError> {
        let i = Self::find(plan, &certificate.module_name)?;
        if !is_valid_sha256_hex(&certificate.artifact_sha256)
            || !certificate
                .theorems
                .values()
                .all(|t| is_valid_sha256_hex(t))
        {
            return Err(ProgressError::InvalidCertificate);
        }
        if !states(&plan.manifest.modules[i], &certificate.theorems) {
            return Err(ProgressError::TheoremMismatch);
        }
        match &self.modules[i] {
            State::Waiting => return Err(ProgressError::NotRunning),
            State::Failed(_) => return Err(ProgressError::Conflict),
            State::Sealed { artifact, theorems }
                if *artifact != certificate.artifact_sha256
                    || *theorems != certificate.theorems =>
            {
                return Err(ProgressError::Conflict)
            }
            State::Sealed { .. } | State::Building => {}
        }
        if i == plan.root && matches!(self.closure, Closure::Failed(_)) {
            return Err(ProgressError::Conflict);
        }
        if certificate.dependencies != self.artifacts(plan, i) {
            return Err(ProgressError::DependencyMismatch);
        }
        if !only_kernel(&certificate.axioms) || !certificate.assumed.is_empty() {
            return Err(ProgressError::UnexpectedAxiom);
        }
        self.modules[i] = State::Sealed {
            artifact: certificate.artifact_sha256.clone(),
            theorems: certificate.theorems.clone(),
        };
        if i == plan.root && !self.expired && self.all_sealed() {
            self.closure = Closure::Reviewed;
        }
        Ok(())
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

    /// 只差闭包复核。按 D39 封口根模块后会直接完成闭环，这里仅在读回旧版未闭环快照时为真。
    pub fn awaits_closure(&self) -> bool {
        self.closure == Closure::Pending && self.all_sealed() && !self.expired
    }

    /// 整体已达成 [`DagOutcome::Complete`] 时，返回根模块完整闭包证书的 SHA-256，
    /// 供 `Store::complete_dag_passed` 落盘。
    pub fn closure_sha256(&self, plan: &Plan) -> Option<&str> {
        if self.outcome(plan) != Some(DagOutcome::Complete) {
            return None;
        }
        match &self.modules[plan.root] {
            State::Sealed { artifact, .. } => Some(artifact.as_str()),
            _ => None,
        }
    }

    /// 记下闭包复核通过。同一结论可重复提交（包括在根模块已按 D39 自动闭环之后）。
    pub fn close(
        &mut self,
        plan: &Plan,
        certificate: &ClosureCertificate,
    ) -> Result<(), ProgressError> {
        if !self.all_sealed() {
            return Err(ProgressError::NotReady);
        }
        if matches!(self.closure, Closure::Failed(_))
            || (self.expired && self.closure == Closure::Pending)
        {
            return Err(ProgressError::Conflict);
        }
        let mut definitions = self.artifacts(plan, plan.root);
        definitions.retain(|name, _| {
            plan.module(name)
                .is_some_and(|m| m.role == Role::Definitions)
        });
        if certificate.manifest_sha256 != plan.sha256 || certificate.definitions != definitions {
            return Err(ProgressError::DependencyMismatch);
        }
        match &self.modules[plan.root] {
            State::Sealed { theorems, .. } if *theorems == certificate.theorems => {}
            _ => return Err(ProgressError::TheoremMismatch),
        }
        if !only_kernel(&certificate.axioms) {
            return Err(ProgressError::UnexpectedAxiom);
        }
        self.closure = Closure::Reviewed;
        Ok(())
    }

    /// 按决策 D39 直接以根模块的完整闭包 [`Certificate`] 核验并闭环，无需第二轮内核复核。
    pub fn close_from_root(
        &mut self,
        plan: &Plan,
        certificate: &Certificate,
    ) -> Result<(), ProgressError> {
        let closure = ClosureCertificate::from_root(plan, certificate)?;
        if !self.all_sealed() {
            return Err(ProgressError::NotReady);
        }
        if certificate.dependencies != self.artifacts(plan, plan.root) {
            return Err(ProgressError::DependencyMismatch);
        }
        match &self.modules[plan.root] {
            State::Sealed { artifact, .. } if *artifact == certificate.artifact_sha256 => {}
            _ => return Err(ProgressError::Conflict),
        }
        self.close(plan, &closure)
    }

    /// 记下闭包复核没有完成。超出中心能力用 `ResourceLimit`。
    ///
    /// 各模块已分别通过，闭包却被拒，说明中心自己的两次检查互相矛盾，不能算作提交者的
    /// 证明有误，所以 `ProofRejected` 记为 `Environment`。
    pub fn fail_closure(&mut self, class: FailureClass) -> Result<(), ProgressError> {
        if !self.all_sealed() {
            return Err(ProgressError::NotReady);
        }
        let class = match class {
            FailureClass::ProofRejected => FailureClass::Environment,
            other => other,
        };
        match self.closure {
            Closure::Pending => {
                self.closure = Closure::Failed(class);
                Ok(())
            }
            Closure::Failed(known) if known == class => Ok(()),
            _ => Err(ProgressError::Conflict),
        }
    }

    /// 整体结局；还要等待时为 `None`。
    ///
    /// 证明被拒立即定局。只有环境类故障时，先等在途模块结束：其中若有被拒的，以被拒
    /// 为准，这样同一批结果不论先后到达，结局都相同。整体到期后不再等待。
    pub fn outcome(&self, plan: &Plan) -> Option<DagOutcome> {
        let mut fault = None;
        let mut open = false;
        for &i in &plan.order {
            let module = || plan.manifest.modules[i].module_name.clone();
            match self.modules[i] {
                State::Failed(FailureClass::ProofRejected) => {
                    return Some(DagOutcome::Rejected { module: module() })
                }
                State::Failed(class) if fault.is_none() => {
                    fault = Some(DagOutcome::Fault {
                        module: Some(module()),
                        class,
                    });
                }
                State::Building => open = true,
                _ => {}
            }
        }
        if open && !self.expired {
            return None;
        }
        fault.or(match self.closure {
            Closure::Pending => self.expired.then_some(DagOutcome::Fault {
                module: None,
                class: FailureClass::Timeout,
            }),
            Closure::Reviewed => Some(DagOutcome::Complete),
            Closure::Failed(class) => Some(DagOutcome::Fault {
                module: None,
                class,
            }),
        })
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
