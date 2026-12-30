use super::{
    below, enumerate_mutations,
    identity::{mint_identity, random_hex},
    sha256_hex, EdgeTask, ForgeError, Mutation, MutationKind, RandomSource, TaskSnapshot,
};
use pmev_contract::pm_v1::is_valid_sha256_hex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// 未确认的变体。没有取出任务内容的公开方法，不能下发，也不能用于处罚。
#[derive(Debug)]
pub struct CanaryCandidate {
    task: EdgeTask,
    mutation: Mutation,
    canary_id: String,
    origin_source_sha256: String,
    origin_request_id: String,
    origin_submitter: Option<String>,
}

impl CanaryCandidate {
    /// `mutation` 必须来自对同一任务的 [`enumerate_mutations`]。
    pub fn new(
        origin: &TaskSnapshot,
        mutation: Mutation,
        rng: &mut dyn RandomSource,
    ) -> Result<Self, ForgeError> {
        let mut task = origin.task.clone();
        let (request_id, delivery_id) =
            mint_identity(&task.request, rng).ok_or(ForgeError::UnsupportedIdentity)?;
        if task.source.get(mutation.span.clone()).is_none() {
            return Err(ForgeError::NoMutationSite);
        }
        task.source
            .replace_range(mutation.span.clone(), &mutation.replacement);
        task.request.request_id = request_id;
        task.request.delivery_id = delivery_id;
        task.request.content_sha256 = sha256_hex(task.source.as_bytes());
        task.validate()?;
        Ok(Self {
            task,
            mutation,
            canary_id: random_hex(rng, 32),
            origin_source_sha256: origin.task.request.content_sha256.clone(),
            origin_request_id: origin.task.request.request_id.clone(),
            origin_submitter: origin.submitter_member_id.clone(),
        })
    }

    pub fn mutation(&self) -> &Mutation {
        &self.mutation
    }
}

/// 中心可信环境的裁决。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckVerdict {
    Accepted,
    /// 内核或前端拒绝，附逐条错误信息。
    Rejected {
        errors: Vec<String>,
    },
    /// 超时、内存不足、环境故障等。
    Inconclusive,
}

/// 中心可信环境。实现必须走与正式终审相同的守卫，且不得把任务交给半信任节点。
pub trait TrustedChecker {
    /// 工具链与依赖快照的指纹。依赖有任何变化都必须改变。
    fn environment_fingerprint(&self) -> String;
    fn check(&mut self, task: &EdgeTask) -> CheckVerdict;
}

/// 这些错误随机器或环境变化，不能证明必败。
const VOLATILE_ERRORS: [&str; 10] = [
    "maximum number of heartbeats",
    "timeout",
    "maximum recursion depth",
    "stack overflow",
    "out of memory",
    "memory",
    "unknown module prefix",
    "object file",
    "failed to open",
    "interrupted",
];

fn is_stable_rejection(errors: &[String]) -> bool {
    !errors.is_empty()
        && errors.iter().all(|e| {
            let e = e.to_lowercase();
            !e.trim().is_empty() && !VOLATILE_ERRORS.iter().any(|v| e.contains(v))
        })
}

/// 原任务已在当前中心环境通过的凭据。没有它，变体失败可能只是环境坏了。
#[derive(Debug)]
pub struct VerifiedBaseline {
    source_sha256: String,
    fingerprint: String,
}

pub fn verify_baseline(
    origin: &TaskSnapshot,
    checker: &mut dyn TrustedChecker,
) -> Result<VerifiedBaseline, ForgeError> {
    origin.task.validate()?;
    let fingerprint = checker.environment_fingerprint();
    if checker.check(&origin.task) != CheckVerdict::Accepted {
        return Err(ForgeError::BaselineNotAccepted);
    }
    Ok(VerifiedBaseline {
        source_sha256: origin.task.request.content_sha256.clone(),
        fingerprint,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unconfirmed {
    /// 微扰后仍然通过。下发它会冤枉诚实节点。
    StillPasses,
    /// 失败原因可能随机器变化，或检查没有结论。
    NotDeterministic,
    /// 基线属于另一份源码或另一个环境。
    BaselineMismatch,
}

/// 由中心可信环境确认必败。这是得到 [`ConfirmedCanary`] 的唯一途径。
pub fn confirm(
    candidate: CanaryCandidate,
    baseline: &VerifiedBaseline,
    checker: &mut dyn TrustedChecker,
    now_ms: u64,
) -> Result<ConfirmedCanary, Unconfirmed> {
    if candidate.origin_source_sha256 != baseline.source_sha256
        || checker.environment_fingerprint() != baseline.fingerprint
    {
        return Err(Unconfirmed::BaselineMismatch);
    }
    match checker.check(&candidate.task) {
        CheckVerdict::Accepted => return Err(Unconfirmed::StillPasses),
        CheckVerdict::Rejected { errors } if is_stable_rejection(&errors) => {}
        _ => return Err(Unconfirmed::NotDeterministic),
    }
    let mut record = CanaryRecord {
        canary_id: candidate.canary_id,
        task: candidate.task,
        mutation_kind: candidate.mutation.kind,
        origin_request_id: candidate.origin_request_id,
        origin_submitter: candidate.origin_submitter,
        environment_fingerprint: baseline.fingerprint.clone(),
        confirmed_at_ms: now_ms,
        seal: String::new(),
    };
    record.seal = seal(&record);
    Ok(ConfirmedCanary { record })
}

/// 取一个真实任务，随机挑选微扰并逐个确认，最多试 `max_tries` 个。
/// 开销是一次基线检查加上每个变体一次检查，应在后台补充库存，不要放在派单路径上。
pub fn forge(
    origin: &TaskSnapshot,
    checker: &mut dyn TrustedChecker,
    rng: &mut dyn RandomSource,
    now_ms: u64,
    max_tries: usize,
) -> Result<ConfirmedCanary, ForgeError> {
    let mut sites = enumerate_mutations(&origin.task)?;
    if sites.is_empty() {
        return Err(ForgeError::NoMutationSite);
    }
    if mint_identity(&origin.task.request, rng).is_none() {
        return Err(ForgeError::UnsupportedIdentity);
    }
    let baseline = verify_baseline(origin, checker)?;
    let mut tried = 0;
    while tried < max_tries && !sites.is_empty() {
        // 先均匀选种类再选位置，避免常数微调因数量多而占绝大部分。
        let kinds: BTreeSet<MutationKind> = sites.iter().map(|m| m.kind).collect();
        let Some(kind) = kinds.iter().nth(below(rng, kinds.len())).copied() else {
            break;
        };
        let of_kind: Vec<usize> = (0..sites.len())
            .filter(|i| sites[*i].kind == kind)
            .collect();
        let mutation = sites.swap_remove(of_kind[below(rng, of_kind.len())]);
        tried += 1;
        let candidate = CanaryCandidate::new(origin, mutation, rng)?;
        if let Ok(canary) = confirm(candidate, &baseline, checker, now_ms) {
            return Ok(canary);
        }
    }
    Err(ForgeError::NoneConfirmed { tried })
}

/// 已确认金丝雀的落库形式，只存在中心侧。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanaryRecord {
    pub canary_id: String,
    pub task: EdgeTask,
    pub mutation_kind: MutationKind,
    pub origin_request_id: String,
    pub origin_submitter: Option<String>,
    pub environment_fingerprint: String,
    pub confirmed_at_ms: u64,
    pub seal: String,
}

/// 覆盖除 `seal` 以外的全部字段。
fn seal(record: &CanaryRecord) -> String {
    let mut unsealed = record.clone();
    unsealed.seal.clear();
    // 这些字段的序列化不会失败；万一失败则返回空串，`from_record` 不接受空封印。
    let Ok(body) = serde_json::to_vec(&unsealed) else {
        return String::new();
    };
    let mut bytes = b"pmev-canary-record-v1\n".to_vec();
    bytes.extend_from_slice(&body);
    sha256_hex(&bytes)
}

/// 已由中心环境确认必败的金丝雀。
#[derive(Debug)]
pub struct ConfirmedCanary {
    pub(super) record: CanaryRecord,
}

impl ConfirmedCanary {
    /// 从存储还原。封印不符或任务内容与摘要不符时返回 `None`。
    pub fn from_record(record: CanaryRecord) -> Option<Self> {
        (is_valid_sha256_hex(&record.seal)
            && record.seal == seal(&record)
            && record.task.validate().is_ok())
        .then_some(Self { record })
    }

    pub fn record(&self) -> &CanaryRecord {
        &self.record
    }
}
