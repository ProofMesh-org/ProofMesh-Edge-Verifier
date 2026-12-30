use super::{below, CanaryRecord, ConfirmedCanary, EdgeTask, MutationKind, RandomSource};
use pmev_contract::pm_v1::Outcome;

const READY_SCAN_LIMIT: usize = 64;

/// 金丝雀库存。金丝雀不写入真实任务表，也不得产生回执。
pub trait CanaryStore {
    type Error;
    /// `content_sha256` 或 `request_id` 与任何真实任务或已有金丝雀重复时返回 `false`，不写入。
    fn insert(&mut self, record: &CanaryRecord) -> Result<bool, Self::Error>;
    /// 从未派发过的金丝雀，至多 `limit` 个。
    fn ready(
        &mut self,
        capability: &str,
        environment_id: &str,
        limit: usize,
    ) -> Result<Vec<CanaryRecord>, Self::Error>;
    /// 原子地标记为已派发。已被派发过时返回 `false`。每个金丝雀终身只派给一个节点。
    fn claim(
        &mut self,
        canary_id: &str,
        worker_id: &str,
        member_id: &str,
        now_ms: u64,
    ) -> Result<bool, Self::Error>;
    /// 已派给该节点、尚无结论的金丝雀。
    fn outstanding(
        &mut self,
        worker_id: &str,
        capability: &str,
        environment_id: &str,
    ) -> Result<Option<CanaryRecord>, Self::Error>;
    /// 标记为已有结论或已作废，不再下发。
    fn conclude(&mut self, canary_id: &str) -> Result<(), Self::Error>;
    /// 该成员是否提交过或领取过同一 work 的任何任务，包括金丝雀。
    fn member_saw_work(
        &mut self,
        member_id: &str,
        project_id: &str,
        work_id: &str,
    ) -> Result<bool, Self::Error>;
}

#[derive(Debug, Clone, Copy)]
pub struct DispatchTarget<'a> {
    pub worker_id: &'a str,
    pub member_id: &'a str,
    pub capability: &'a str,
    pub environment_id: &'a str,
    /// 中心可信环境当前的指纹。
    pub environment_fingerprint: &'a str,
}

/// 选一个对该节点合适的金丝雀。没有合适的返回 `None`，调用方应照常派真实任务并保留欠账。
///
/// 上次派出后没有结论的金丝雀会再派给同一节点，因此反复拒单既躲不掉，也耗不尽库存。
/// 租约必须由真实任务所用的同一分配器签发，否则 `lease_id` 会成为破绽。
pub fn dispatch<S: CanaryStore>(
    store: &mut S,
    target: DispatchTarget<'_>,
    rng: &mut dyn RandomSource,
    now_ms: u64,
    max_age_ms: u64,
) -> Result<Option<DispatchedCanary>, S::Error> {
    let usable = |record: &CanaryRecord| {
        record.task.request.capability == target.capability
            && record.task.request.environment_id == target.environment_id
            && record.environment_fingerprint == target.environment_fingerprint
            && now_ms.saturating_sub(record.confirmed_at_ms) <= max_age_ms
    };
    let assign = |record| DispatchedCanary {
        record,
        worker_id: target.worker_id.to_owned(),
        member_id: target.member_id.to_owned(),
    };
    if let Some(record) =
        store.outstanding(target.worker_id, target.capability, target.environment_id)?
    {
        let canary_id = record.canary_id.clone();
        match ConfirmedCanary::from_record(record) {
            Some(canary) if usable(&canary.record) => return Ok(Some(assign(canary.record))),
            _ => store.conclude(&canary_id)?,
        }
    }
    let mut pool = store.ready(target.capability, target.environment_id, READY_SCAN_LIMIT)?;
    while !pool.is_empty() {
        let record = pool.swap_remove(below(rng, pool.len()));
        let Some(ConfirmedCanary { record }) = ConfirmedCanary::from_record(record) else {
            continue;
        };
        let request = &record.task.request;
        if !usable(&record)
            || record.origin_submitter.as_deref() == Some(target.member_id)
            || store.member_saw_work(target.member_id, &request.project_id, &request.work_id)?
            || !store.claim(
                &record.canary_id,
                target.worker_id,
                target.member_id,
                now_ms,
            )?
        {
            continue;
        }
        return Ok(Some(assign(record)));
    }
    Ok(None)
}

/// 已派给某节点的金丝雀。
#[derive(Debug)]
pub struct DispatchedCanary {
    record: CanaryRecord,
    worker_id: String,
    member_id: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum CanaryJudgement {
    /// 如实回报失败。
    Caught,
    /// 对必败任务回报通过。
    FalsePass(CanaryViolation),
    /// 节点没有给出结论，不奖不罚，抽检欠账保留。
    Inconclusive,
    /// 中心环境在确认之后变过，结论作废，不得据此处罚。
    Void,
}

impl DispatchedCanary {
    /// 重启后按存储中的派发记录还原。
    pub fn resume(record: CanaryRecord, worker_id: String, member_id: String) -> Option<Self> {
        ConfirmedCanary::from_record(record).map(|c| Self {
            record: c.record,
            worker_id,
            member_id,
        })
    }

    /// 下发给节点的内容，与真实任务同一类型。
    pub fn task(&self) -> &EdgeTask {
        &self.record.task
    }

    pub fn canary_id(&self) -> &str {
        &self.record.canary_id
    }

    pub fn mutation_kind(&self) -> MutationKind {
        self.record.mutation_kind
    }

    pub fn judge(
        self,
        outcome: Outcome,
        current_fingerprint: &str,
        now_ms: u64,
    ) -> CanaryJudgement {
        if self.record.environment_fingerprint != current_fingerprint {
            return CanaryJudgement::Void;
        }
        match outcome {
            Outcome::Failed => CanaryJudgement::Caught,
            Outcome::InfraFault | Outcome::NotRun => CanaryJudgement::Inconclusive,
            Outcome::Passed => CanaryJudgement::FalsePass(CanaryViolation {
                canary_id: self.record.canary_id,
                mutation_kind: self.record.mutation_kind,
                sample_request_id: self.record.task.request.request_id,
                worker_id: self.worker_id,
                member_id: self.member_id,
                detected_at_ms: now_ms,
            }),
        }
    }
}

/// 对已确认必败的任务回报通过的证据。只能由 [`DispatchedCanary::judge`] 产生。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanaryViolation {
    pub(super) canary_id: String,
    mutation_kind: MutationKind,
    sample_request_id: String,
    worker_id: String,
    member_id: String,
    detected_at_ms: u64,
}

impl CanaryViolation {
    /// 与旧 verifier 的隔离记录一致。
    pub const REASON: &'static str = "CANARY_FALSE_PASS";

    pub fn canary_id(&self) -> &str {
        &self.canary_id
    }
    pub fn mutation_kind(&self) -> MutationKind {
        self.mutation_kind
    }
    pub fn sample_request_id(&self) -> &str {
        &self.sample_request_id
    }
    pub fn worker_id(&self) -> &str {
        &self.worker_id
    }
    pub fn member_id(&self) -> &str {
        &self.member_id
    }
    pub fn detected_at_ms(&self) -> u64 {
        self.detected_at_ms
    }
}

/// Host 对隔离回调的答复。`demoted == 0` 表示没有匹配到凭据，必须告警，不能当作已降权。
/// 本地隔离与此无关，始终立即生效。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostDemotion {
    Applied { demoted: u64 },
    NotApplied,
}

impl HostDemotion {
    pub fn from_response(ok: bool, demoted: u64) -> Self {
        if ok && demoted > 0 {
            Self::Applied { demoted }
        } else {
            Self::NotApplied
        }
    }
}
