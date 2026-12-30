//! 模块封口、闭包复核与整体结局。

use crate::dag_l2::{
    certificate::{only_kernel, states},
    Certificate, Closure, ClosureCertificate, DagOutcome, Plan, Progress, ProgressError, Role,
    State,
};
use pmev_contract::pm_v1::{is_valid_sha256_hex, FailureClass};

impl Progress {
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
}
