//! 金丝雀：检验半信任节点是否真的执行了验证。
//!
//! 从真实任务克隆上下文，在证明体内做一处词法感知的微扰，经中心可信环境确认必败后才可下发。
//! 节点对必败任务回报通过，即说明它没有如实执行。
//!
//! # 为什么必须先确认
//!
//! 微扰后的命题未必为假，证明也未必失败（例如 `omega` 对 `≤` 和 `<` 可能都能证出）。
//! 因此类型上分三步：[`CanaryCandidate`] 不能下发；只有 [`confirm`] 能把它变成
//! [`ConfirmedCanary`]；只有 [`DispatchedCanary::judge`] 能产生 [`CanaryViolation`]，
//! 而隔离节点必须出示 [`CanaryViolation`]。落库记录带封印，手工拼出的记录无法还原。
//! 封印没有密钥，防的是误用和损坏，不防能改写中心数据库的人。
//!
//! # 剩余的可区分性
//!
//! 已消除：固定的 project/work 标识、ID 之间的推导关系不符、签名与同版本题面不符、
//! `sorry`/`axiom` 等显眼标记、重复下发同一 `content_sha256`、固定间隔抽检。
//!
//! 仍然存在，调用方需要知道：
//!
//! - 串通的节点若见过原任务，可发现两份源码只差一处。这里只排除提交过或执行过同一
//!   work 的成员，管不到串通的其他账号。
//! - 作业标识是伪造的。`request_id` 为 `pmjob-H` 时可推出 `vj_H`，节点拿它查询 Host 会得到 404，
//!   而查询他人的真实作业得到 403。根治办法是边缘协议对所有任务都只给不透明句柄。
//! - 心跳会告知信誉状态。若一单刚回报失败就升级，节点事后可推断那一单是金丝雀，
//!   所以状态变化应延迟并批量告知。
//! - 资源上限、依赖计划、派单等待和提交后的响应由 server 填写，必须与真实任务走同一条路径。
//! - 克隆自已完成的任务。若题目状态公开，节点可发现该 work 已经通过。
//! - 新节点首单必测，因此首单可预测，它只作准入，不足以晋级。
//! - 如实运行 Lean 后可试着撤销微扰来识别金丝雀，但那时节点已经付出了执行成本。
//! - 必败金丝雀查不出一律回报失败的节点，那要靠对 `failed` 的异构复核。

mod confirmation;
mod identity;
mod inventory;
mod lexer;
mod mutations;
mod trust;

pub use confirmation::{
    confirm, forge, verify_baseline, CanaryCandidate, CanaryRecord, CheckVerdict, ConfirmedCanary,
    TrustedChecker, Unconfirmed, VerifiedBaseline,
};
pub use inventory::{
    dispatch, CanaryJudgement, CanaryStore, CanaryViolation, DispatchTarget, DispatchedCanary,
    HostDemotion,
};
pub use lexer::LexError;
pub use mutations::{enumerate_mutations, Mutation, MutationKind};
pub use pmev_contract::edge_v2::TrustState;
pub use trust::{canary_interval, Transition, TrustRecord};

use pmev_contract::{
    lane::{valid_module_name, valid_required_modules, LeanLane},
    pm_v1::{valid_signature_sizes, Request},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, fmt};

const MAX_SOURCE_BYTES: usize = 2 * 1024 * 1024;
const MAX_ALLOWED_IMPORTS: usize = 256;

/// 由调用方注入的随机源。生产环境必须接操作系统的密码学随机数，否则抽检时机可被预测。
pub trait RandomSource {
    fn next_u64(&mut self) -> u64;
}

/// `[0, n)` 内的取值；`n == 0` 时返回 0。乘法取高位，偏差小于 `n / 2^64`。
pub(crate) fn below(rng: &mut dyn RandomSource, n: usize) -> usize {
    ((u128::from(rng.next_u64()) * n as u128) >> 64) as usize
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

// ---------------------------------------------------------------------------
// 任务
// ---------------------------------------------------------------------------

/// 下发给节点的任务内容。真实任务与金丝雀共用这一个类型，没有任何字段能标出金丝雀，
/// 也没有提交者字段。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EdgeTask {
    pub request: Request,
    pub source: String,
    pub signatures: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_imports: Option<BTreeSet<String>>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub required_modules: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_module: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_sorry: bool,
}

impl EdgeTask {
    fn validate(&self) -> Result<LeanLane, ForgeError> {
        let invalid = ForgeError::InvalidTask;
        self.request.validate().map_err(|_| invalid("request"))?;
        let lane = LeanLane::from_scope(&self.request.capability, &self.request.environment_id)
            .filter(|lane| lane.is_l1_family())
            .ok_or(ForgeError::UnsupportedLane)?;
        if self.allow_sorry && !lane.is_draft() {
            return Err(invalid("allow_sorry"));
        }
        if self.source.is_empty()
            || self.source.len() > MAX_SOURCE_BYTES
            || self.source.as_bytes().contains(&0)
        {
            return Err(invalid("source"));
        }
        if sha256_hex(self.source.as_bytes()) != self.request.content_sha256 {
            return Err(invalid("content_sha256"));
        }
        if !lane.valid_target(self.target_module.as_deref(), &self.signatures)
            || !valid_signature_sizes(
                &self.signatures,
                &self.request.capability,
                self.target_module.as_deref(),
            )
            || self.signatures.iter().any(|s| s.trim().is_empty())
        {
            return Err(invalid("signatures"));
        }
        if self.allowed_imports.as_ref().is_some_and(|set| {
            set.len() > MAX_ALLOWED_IMPORTS || !set.iter().all(|m| valid_module_name(m))
        }) || !valid_required_modules(&self.required_modules)
        {
            return Err(invalid("imports"));
        }
        Ok(lane)
    }
}

/// 真实任务的只读快照。提交者只用于中心侧排除派单对象，不会进入 [`EdgeTask`]。
#[derive(Debug, Clone)]
pub struct TaskSnapshot {
    pub task: EdgeTask,
    /// 合并、重规划和 v4 交付不带提交者，此时为 `None`，无法据此排除提交者本人。
    pub submitter_member_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForgeError {
    UnsupportedLane,
    InvalidTask(&'static str),
    /// 源码有未闭合的注释、字符串等，无法可靠定位代码。
    Lex(LexError),
    /// 找不到唯一的冻结签名，无法确定哪些部分可以改。
    NoProofBody,
    NoMutationSite,
    /// 标识符形式不认识，仿造会留下破绽。
    UnsupportedIdentity,
    /// 原任务在中心环境没有通过，失败不能归因于微扰。
    BaselineNotAccepted,
    /// 试过的变体都没有确认必败。
    NoneConfirmed {
        tried: usize,
    },
}

impl fmt::Display for ForgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedLane => f.write_str("lane is not supported for canaries"),
            Self::InvalidTask(field) => write!(f, "invalid task field: {field}"),
            Self::Lex(e) => write!(f, "lean source cannot be tokenized: {e}"),
            Self::NoProofBody => f.write_str("frozen signature and proof body not found"),
            Self::NoMutationSite => f.write_str("no mutation site in proof body"),
            Self::UnsupportedIdentity => f.write_str("identifier shape cannot be reproduced"),
            Self::BaselineNotAccepted => f.write_str("original task was not accepted centrally"),
            Self::NoneConfirmed { tried } => write!(f, "no variant confirmed after {tried} tries"),
        }
    }
}

impl std::error::Error for ForgeError {}
