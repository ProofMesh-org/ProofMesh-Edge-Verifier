use super::{QuorumError, MAX_AUDIT_GROUPS, MAX_VOTERS, MIN_VOTERS};
use pmev_contract::{edge_v2::MAX_TARGET_CONSTANTS, pm_v1::is_valid_sha256_hex};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

const MAX_REPLACEMENTS: u8 = 8;
const MAX_FIELD_LEN: usize = 512;

// ---------------------------------------------------------------------------
// 准入与配置
// ---------------------------------------------------------------------------

/// 中心自己运行时测得的超限事实。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CenterLimit {
    Memory {
        limit_bytes: u64,
        observed_bytes: u64,
    },
    Time {
        limit_ms: u64,
        observed_ms: u64,
    },
}

/// 进入 Quorum 的许可。依据只能来自中心的运行；节点上报的证明大小不能作为依据，
/// 否则节点谎报一个大尺寸就能把任务引到较弱的路径上。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Admission(CenterLimit);

impl Admission {
    pub fn new(measured: CenterLimit, is_glue: bool) -> Result<Self, QuorumError> {
        if is_glue {
            return Err(QuorumError::GlueJob);
        }
        let (limit, observed) = match measured {
            CenterLimit::Memory {
                limit_bytes,
                observed_bytes,
            } => (limit_bytes, observed_bytes),
            CenterLimit::Time {
                limit_ms,
                observed_ms,
            } => (limit_ms, observed_ms),
        };
        if limit == 0 || observed < limit {
            return Err(QuorumError::WithinCenterLimits);
        }
        Ok(Self(measured))
    }
}

/// 投票针对的冻结任务。承诺绑定全部字段。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobBinding {
    pub lane_id: String,
    pub request_id: String,
    pub content_sha256: String,
    pub environment_id: String,
    /// 中心独立求得的目标类型摘要，顺序同 `target_constants`。
    pub target_type_sha256: Vec<String>,
}

impl JobBinding {
    pub(super) fn validate(&self) -> Result<(), QuorumError> {
        let text = |s: &String| (1..=MAX_FIELD_LEN).contains(&s.len());
        if ![&self.lane_id, &self.request_id, &self.environment_id]
            .into_iter()
            .all(text)
        {
            return Err(QuorumError::InvalidJob("invalid job identifier"));
        }
        if !is_valid_sha256_hex(&self.content_sha256)
            || !(1..=MAX_TARGET_CONSTANTS).contains(&self.target_type_sha256.len())
            || !self
                .target_type_sha256
                .iter()
                .all(|h| is_valid_sha256_hex(h))
        {
            return Err(QuorumError::InvalidJob("invalid job digest"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    pub voters: usize,
    /// 成员、机器、网络总是两两不同；系统与内核构建至少要有这么多种。默认等于票数。
    pub min_distinct_os: usize,
    pub min_distinct_kernels: usize,
    /// 封定名单前最多换几次人。每次换人都给了阻断诚实节点的攻击者多一次机会。
    pub max_replacements: u8,
    /// 每个节点抽查的组数，另外总是加上最后一组以核对长度。
    pub audit_groups: usize,
    pub commit_window_ms: u64,
    pub reveal_window_ms: u64,
    pub audit_window_ms: u64,
    /// 认可的 sieve 提交，40 位小写十六进制。
    pub sieve_revisions: BTreeSet<String>,
    /// 认可的官方 Lean 提交，40 位小写十六进制。
    pub lean_commits: BTreeSet<String>,
}

impl Policy {
    pub fn new(sieve_revisions: BTreeSet<String>, lean_commits: BTreeSet<String>) -> Self {
        Self {
            voters: 3,
            min_distinct_os: 3,
            min_distinct_kernels: 3,
            max_replacements: 2,
            audit_groups: 64,
            commit_window_ms: 15 * 60 * 1_000,
            reveal_window_ms: 2 * 60 * 1_000,
            audit_window_ms: 10 * 60 * 1_000,
            sieve_revisions,
            lean_commits,
        }
    }

    pub(super) fn validate(&self) -> Result<(), QuorumError> {
        let ensure = |ok, why| {
            if ok {
                Ok(())
            } else {
                Err(QuorumError::InvalidPolicy(why))
            }
        };
        ensure(
            (MIN_VOTERS..=MAX_VOTERS).contains(&self.voters),
            "invalid number of voters",
        )?;
        ensure(
            (1..=self.voters).contains(&self.min_distinct_os)
                && (1..=self.voters).contains(&self.min_distinct_kernels),
            "invalid diversity requirement",
        )?;
        ensure(
            self.max_replacements <= MAX_REPLACEMENTS,
            "too many replacements",
        )?;
        ensure(
            (1..=MAX_AUDIT_GROUPS).contains(&self.audit_groups),
            "invalid number of audit groups",
        )?;
        ensure(
            self.commit_window_ms > 0 && self.reveal_window_ms > 0 && self.audit_window_ms > 0,
            "empty time window",
        )?;
        let revisions = |set: &BTreeSet<String>| {
            !set.is_empty()
                && set.iter().all(|r| {
                    r.len() == 40 && r.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                })
        };
        ensure(
            revisions(&self.sieve_revisions) && revisions(&self.lean_commits),
            "invalid checker revision",
        )
    }
}
