//! 进度快照的初始化、读写与共享不变量。

mod dispatch;
mod execution;
mod review;

use super::{
    certificate::states, plan::closure, Closure, Plan, Progress, ProgressError, State,
    SCHEMA_VERSION,
};
use pmev_contract::pm_v1::is_valid_sha256_hex;
use std::collections::BTreeMap;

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
}
