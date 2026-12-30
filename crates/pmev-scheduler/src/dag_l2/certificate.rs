use super::{Module, Plan, Progress, ProgressError, Role, KERNEL_AXIOMS};
use pmev_contract::pm_v1::is_valid_sha256_hex;
use std::collections::{BTreeMap, BTreeSet};

/// 中心对一个模块的终审结论（决策 D39：完整闭包双内核复核）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Certificate {
    pub module_name: String,
    /// 中心生成、供下游导入的产物摘要；对根模块而言即完整闭包 `.kproof` 的 SHA-256。
    pub artifact_sha256: String,
    /// 复核时实际装载的清单内产物，含间接上游。
    pub dependencies: BTreeMap<String, String>,
    /// 清单声明的每个定理及其完整类型的摘要，取自内核检查过的环境。
    pub theorems: BTreeMap<String, String>,
    /// 用到的内核公理（只允许三个标准内核公理）。
    pub axioms: BTreeSet<String>,
    /// 按决策 D39 必须恒为空；非空一律以 `UnexpectedAxiom` 拒绝。
    pub assumed: BTreeMap<String, String>,
}

/// 中心对整棵树完整闭包双内核复核的结论。
///
/// 按决策 D39，根模块的终审证书本身即覆盖完整闭包，可经 [`ClosureCertificate::from_root`]
/// 构造而无需第二轮内核复核；[`Progress::seal`] 在封口根模块时亦会直接完成闭环。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClosureCertificate {
    pub manifest_sha256: String,
    /// 复核时装载的定义模块产物。
    pub definitions: BTreeMap<String, String>,
    /// 根模块的定理及其完整类型的摘要。
    pub theorems: BTreeMap<String, String>,
    /// 闭包中剩下的全部公理。
    pub axioms: BTreeSet<String>,
}

impl ClosureCertificate {
    /// 从根模块的完整闭包 [`Certificate`] 派生 [`ClosureCertificate`]（决策 D39），
    /// 避免在根模块终审之后再跑第二轮内核。
    pub fn from_root(plan: &Plan, certificate: &Certificate) -> Result<Self, ProgressError> {
        let i = Progress::find(plan, &certificate.module_name)?;
        if i != plan.root {
            return Err(ProgressError::InvalidCertificate);
        }
        if !is_valid_sha256_hex(&certificate.artifact_sha256)
            || !certificate
                .theorems
                .values()
                .all(|t| is_valid_sha256_hex(t))
        {
            return Err(ProgressError::InvalidCertificate);
        }
        if !states(plan.root(), &certificate.theorems) {
            return Err(ProgressError::TheoremMismatch);
        }
        if !only_kernel(&certificate.axioms) || !certificate.assumed.is_empty() {
            return Err(ProgressError::UnexpectedAxiom);
        }
        let mut definitions = BTreeMap::new();
        for module in plan.modules() {
            if module.role != Role::Definitions {
                continue;
            }
            let Some(digest) = certificate.dependencies.get(&module.module_name) else {
                return Err(ProgressError::DependencyMismatch);
            };
            if !is_valid_sha256_hex(digest) {
                return Err(ProgressError::InvalidCertificate);
            }
            definitions.insert(module.module_name.clone(), digest.clone());
        }
        Ok(Self {
            manifest_sha256: plan.sha256.clone(),
            definitions,
            theorems: certificate.theorems.clone(),
            axioms: certificate.axioms.clone(),
        })
    }
}

/// 恰好是清单为该模块声明的定理，且摘要格式正确。
pub(super) fn states(module: &Module, theorems: &BTreeMap<String, String>) -> bool {
    let declared: BTreeSet<&str> = module.constants().collect();
    declared
        .iter()
        .copied()
        .eq(theorems.keys().map(String::as_str))
        && theorems.values().all(|t| is_valid_sha256_hex(t))
}

pub(super) fn only_kernel(axioms: &BTreeSet<String>) -> bool {
    axioms.iter().all(|a| KERNEL_AXIOMS.contains(&a.as_str()))
}
