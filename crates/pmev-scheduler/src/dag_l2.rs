//! 模块依赖图任务 `lean4:dag-l2` 的纯逻辑：清单校验、拓扑序、就绪推进与失败传播。
//!
//! 设计与信任论证见 `docs/DAG_L2.md` 及决策 D30、D39。要点：
//!
//! - 边缘节点编译出的 `.olean` 不会交给下游。下游只导入中心生成的封口模块，其中只有
//!   冻结的命题；定义模块只由中心从冻结源码编译。
//! - 按决策 D39，每个模块终审时由合成器把封口公理换成上游真实证明，对“该模块加全部上游”
//!   的完整闭包执行题面锁和双内核复核。因此 [`Certificate::assumed`] 必须恒为空，
//!   允许的公理只有三个标准内核公理。
//! - 根模块的终审就是整棵树的完整闭包复核：封口根模块时直接闭环，不再另跑一遍内核。
//!
//! 本模块不做 I/O，也不判断证书真伪：证书只能由中心终审的结果构造，
//! 边缘上报的任何内容都不得直接填进来。

mod certificate;
mod manifest;
mod plan;
mod progress;
mod task;

pub use certificate::{Certificate, ClosureCertificate};
pub use manifest::{Manifest, ManifestError, Module, Role};
pub use task::{module_payload, module_task_id};

use pmev_contract::pm_v1::FailureClass;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap},
    fmt,
};

pub const DAG_CAPABILITY: &str = "lean4:dag-l2";
/// 单个模块的内部任务。它的回执只在上游封口成立的前提下有效。
pub const MODULE_CAPABILITY: &str = "lean4:dag-module";

/// 清单原文大小上限保持 `2 MiB`。
pub const MAX_MANIFEST_BYTES: usize = 2 * 1024 * 1024;
/// 用户可见单次多文件最大模块数（`64` 个用户模块）。
pub const MAX_USER_MODULES: usize = 64;
/// 为 `pm-host` 追加的中心封口根模块 `PmSeal.Anchor` 预留的受控模块槽位（`+1`）。
pub const MAX_HOST_ANCHOR_MODULES: usize = 1;
/// 灰测多文件清单最大总模块数（`64 + 1 = 65`）。
pub const MAX_MODULES: usize = MAX_USER_MODULES + MAX_HOST_ANCHOR_MODULES;
/// 灰测多文件单个模块源码大小上限（`4 MiB`，倒逼模块化并行并匹配 `.kproof` 免分片快车道）。
pub const MAX_DAG_MODULE_SOURCE_BYTES: usize = 4 * 1024 * 1024;
/// 灰测多文件 `Role::Definitions` 定义模块源码总预算上限（`2 MiB`，保护中心 `SandboxDagCompiler`）。
pub const MAX_DEFINITIONS_SOURCE_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_EDGES: usize = 8_192;
/// 整份清单的定理数。进度要为每个定理存类型摘要，由此保证它不超过 2 MiB。
pub const MAX_THEOREMS: usize = 4_096;
/// 用户可见多文件总源码大小上限（`16 MiB`）。
pub const MAX_USER_TOTAL_SOURCE_BYTES: usize = 16 * 1024 * 1024;
/// 为 `pm-host` 追加的中心封口根模块 `PmSeal.Anchor` 预留的源码字节余量（`+64 KiB`）。
pub const MAX_HOST_ANCHOR_HEADROOM_BYTES: usize = 64 * 1024;
/// 灰测多文件所有模块总源码大小上限（`16 MiB + 64 KiB`）。
pub const MAX_TOTAL_SOURCE_BYTES: usize =
    MAX_USER_TOTAL_SOURCE_BYTES + MAX_HOST_ANCHOR_HEADROOM_BYTES;

const SCHEMA_VERSION: u32 = 1;
const KERNEL_AXIOMS: [&str; 3] = ["Classical.choice", "Quot.sound", "propext"];

/// 校验过的清单。只能由 [`Plan::parse`] 得到。
#[derive(Clone, Debug)]
pub struct Plan {
    manifest: Manifest,
    sha256: String,
    root: usize,
    index: HashMap<String, usize>,
    deps: Vec<Vec<usize>>,
    order: Vec<usize>,
    seals: Vec<[u8; 32]>,
}

fn put(h: &mut blake3::Hasher, bytes: &[u8]) {
    h.update(&(bytes.len() as u64).to_le_bytes());
    h.update(bytes);
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

// ---------------------------------------------------------------------------
// 进度
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProgressError {
    UnknownModule,
    /// 上游还没有全部封口，或整体已经失败。
    NotReady,
    NotRunning,
    /// 证书所用的上游产物不是已封口的那些。
    DependencyMismatch,
    /// 用到了不允许的公理，或上游命题的类型与封口时不同。
    UnexpectedAxiom,
    /// 复核到的定理不是清单声明的那些，或根命题的类型变了。
    TheoremMismatch,
    InvalidCertificate,
    /// 同一模块已有不同的结论，保留第一份。
    Conflict,
    /// 存下的进度读不懂，或与清单不符。
    Corrupt,
}

impl fmt::Display for ProgressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnknownModule => "unknown module",
            Self::NotReady => "the module may not start now",
            Self::NotRunning => "the module was not started",
            Self::DependencyMismatch => "the review used other dependencies than the sealed ones",
            Self::UnexpectedAxiom => "the review found an axiom that is not allowed",
            Self::TheoremMismatch => "the reviewed theorems are not the sealed ones",
            Self::InvalidCertificate => "the certificate is malformed",
            Self::Conflict => "the module already has another result",
            Self::Corrupt => "the stored progress is unreadable",
        })
    }
}

impl std::error::Error for ProgressError {}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum State {
    Waiting,
    Building,
    Sealed {
        artifact: String,
        theorems: BTreeMap<String, String>,
    },
    Failed(FailureClass),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Closure {
    Pending,
    Reviewed,
    Failed(FailureClass),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModuleStatus {
    Blocked,
    Ready,
    Building,
    Sealed,
    Failed(FailureClass),
    /// 整体已不会成功，不再派发。
    Skipped,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DagOutcome {
    /// 每个模块都已封口，且闭包通过了复核。
    Complete,
    /// 某个模块的证明被拒，整份提交不成立。
    Rejected { module: String },
    /// 没有数学结论。`module` 为空表示故障出在闭包复核，或整体到期。
    Fault {
        module: Option<String>,
        class: FailureClass,
    },
}

/// 交给执行方的一个模块。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Order {
    pub module_name: String,
    /// 必须装载的清单内产物，含间接上游。
    pub dependencies: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Progress {
    schema_version: u32,
    manifest_sha256: String,
    /// 与清单同序。
    modules: Vec<State>,
    closure: Closure,
    /// 中心对各模块开工的次数，与清单同序。只计中心自己编译的定义模块。
    central_attempts: Vec<u32>,
    closure_attempts: u32,
    /// 第一个模块实际开始执行的时刻，整体期限从此算起（决策 D29）。
    started_at_ms: Option<u64>,
    expired: bool,
    /// 失败模块的说明，按清单中的序号。只留前若干条，进度不会因此超出存储上限。
    details: BTreeMap<usize, String>,
}
