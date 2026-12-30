//! 超大证明的异构盲投与抽查（Quorum-DAS）。
//!
//! 流程：中心给出准入依据，随机抽取互异的投票节点；全体提交承诺后名单封定；全体揭示；
//! 票一致时才产生抽查种子，每个节点交出指定的 16 KiB 组；最后进入终态。
//!
//! # 终态不是证明
//!
//! 抽查只说明节点拿得出与承诺根哈希相符的若干组字节，不说明这些字节是正确的证明，
//! 也不说明节点运行过内核。`ReceiptSummary` 的内容可由题面推出，不验证也能填对。
//! 因此本模块没有任何路径给出 `Passed`：[`Terminal::OUTCOME`] 是常量 `InfraFault`，
//! 最好的结果 [`Endorsement`] 也只是一份供人工或更强的中心机器参考的记录（决策 D21）。
//! 概率分析见 `docs/QUORUM_THREAT_MODEL.md`。
//!
//! # 为什么要求全体一致
//!
//! 对错误证明，唯一有用的信号是诚实节点的反对。2-of-3 会让两个串通者压过这个信号，
//! 所以任何反对都停止流程，不靠加票表决。
//!
//! # 调用方须保证
//!
//! - 随机源是操作系统的密码学随机数。
//! - 只有名单内的节点能领到这一单。若改由先到先得，节点可靠抢单提高入选率。
//! - 每次状态变化先落库再对外应答，否则重启会重抽名单或种子。
//! - `machine_id`、`os`、`kernel_build` 是节点自报的，只能防无意的同源，防不了说谎。
//!   `machine_id` 不得公开，否则提交者可冒用它把诚实节点关联到自己名下而排除掉。

mod admission;
mod audit;
mod ballot;
mod round;
mod selection;

pub use admission::{Admission, CenterLimit, JobBinding, Policy};
pub use audit::{audit_groups, AuditChallenge};
pub use ballot::{commitment, Ballot, Checker, Opening};
pub use selection::{Candidate, Exclusions};

use crate::stealth_canary::RandomSource;
use pmev_contract::pm_v1::{FailureClass, Outcome};
use serde::{Deserialize, Serialize};
use std::fmt;

pub const MIN_VOTERS: usize = 3;
pub const MAX_VOTERS: usize = 8;
pub const MAX_AUDIT_GROUPS: usize = 1_024;
/// 种子已定，重试不会增加造假者的机会，只用来容忍传输损坏。
pub const MAX_AUDIT_ATTEMPTS: u8 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuorumError {
    /// 胶水任务不走 Quorum（决策 D11）。
    GlueJob,
    /// 中心并没有超限。
    WithinCenterLimits,
    InvalidPolicy(&'static str),
    InvalidJob(&'static str),
    /// 找不到满足互异要求的名单。要求不会自动放宽。
    NotEnoughDiverseVoters,
    NotAVoter,
    WrongPhase,
    /// 同一节点交了不同的承诺，保留第一份。
    CommitmentConflict,
    /// 揭示内容与承诺不符。
    BadOpening,
    /// 抽查材料与承诺的根哈希不符。
    AuditMismatch,
}

impl fmt::Display for QuorumError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::GlueJob => "glue jobs may not use a quorum",
            Self::WithinCenterLimits => "the center did not exceed its limits",
            Self::InvalidPolicy(why) | Self::InvalidJob(why) => why,
            Self::NotEnoughDiverseVoters => "not enough diverse voters",
            Self::NotAVoter => "not a voter of this quorum",
            Self::WrongPhase => "not possible in the current phase",
            Self::CommitmentConflict => "a different commitment was already recorded",
            Self::BadOpening => "the opening does not match the commitment",
            Self::AuditMismatch => "the audit material does not match the committed root",
        })
    }
}

impl std::error::Error for QuorumError {}

fn put(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    hasher.update(&(bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

fn random_32(rng: &mut dyn RandomSource) -> [u8; 32] {
    let mut out = [0; 32];
    for word in out.as_chunks_mut::<8>().0 {
        word.copy_from_slice(&rng.next_u64().to_le_bytes());
    }
    out
}

// ---------------------------------------------------------------------------
// 终态与状态机
// ---------------------------------------------------------------------------

/// 全体一致且抽查答对。这不是证明，也不能换成可签的 `passed`；见模块说明。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Endorsement {
    pub job: JobBinding,
    pub admission: Admission,
    /// `(worker_id, 选票)`。
    pub ballots: Vec<(String, Ballot)>,
    pub audit_seed: [u8; 32],
    pub distinct_os: usize,
    pub distinct_kernels: usize,
    pub replacements: u8,
    /// 为假时无法排除提交者自己参加了投票。
    pub submitter_known: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Terminal {
    Endorsed(Endorsement),
    /// 全体反对。仍只是节点的说法，判 `proof_rejected` 要由中心确认。
    RejectedByAll,
    /// 有人反对、有票不成立或接受票互不一致。两个列表都空表示最后一种。
    /// 无法由票数判断谁在说谎，查明之前不得处罚任何一方。
    Disputed {
        rejecting: Vec<String>,
        invalid: Vec<String>,
    },
    /// 名单封定后有人不揭示。此时不能换人，否则新人的承诺会晚于他人的揭示。
    Incomplete {
        missing: Vec<String>,
    },
    /// 未能在期限内交出与承诺相符的字节。只追究列出的节点，不连坐。
    AuditFailed {
        mismatched: Vec<String>,
        unanswered: Vec<String>,
    },
    /// 换人次数、候补或时间用尽。
    Unavailable,
}

impl Terminal {
    /// 所有终态共用，与 [`crate::escalation::Terminal`] 的做法相同。
    pub const OUTCOME: Outcome = Outcome::InfraFault;
    pub const FAILURE_CLASS: FailureClass = FailureClass::Environment;
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Seat {
    node: Candidate,
    commit_by_ms: u64,
    commitment: Option<[u8; 32]>,
    ballot: Option<Ballot>,
    audit_attempts: u8,
    audited: bool,
}

impl Seat {
    fn new(node: Candidate, commit_by_ms: u64) -> Self {
        Self {
            node,
            commit_by_ms,
            commitment: None,
            ballot: None,
            audit_attempts: 0,
            audited: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum State {
    Commit,
    Reveal { by_ms: u64 },
    Audit { by_ms: u64, seed: [u8; 32] },
    Done(Terminal),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Commit,
    Reveal,
    Audit,
    Done,
}

/// 一场投票。可序列化以便落库；只能从中心自己的数据库还原。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Quorum {
    id: [u8; 32],
    job: JobBinding,
    admission: Admission,
    policy: Policy,
    deadline_ms: u64,
    submitter_known: bool,
    seats: Vec<Seat>,
    reserve: Vec<Candidate>,
    /// 被换下的节点。候补不得与它们有关联。
    replaced: Vec<Candidate>,
    state: State,
}
