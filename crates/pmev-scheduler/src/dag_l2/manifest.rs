use super::{MAX_DEFINITIONS_SOURCE_BYTES, MAX_EDGES, MAX_MODULES, MAX_THEOREMS};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, fmt};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ManifestError {
    TooLarge,
    Malformed,
    UnsupportedVersion,
    ModuleCount,
    TooManyEdges,
    TooManyTheorems,
    InvalidName,
    /// 与已部署的库或外部 import 同一首段。
    ReservedName(String),
    /// 不区分大小写比较：在 Windows 和 macOS 上会落到同一个文件。
    DuplicateModule(String),
    DuplicateConstant(String),
    InvalidDigest(String),
    InvalidImports(String),
    InvalidSignatures(String),
    /// 列出同一依赖两次，或依赖自己。
    InvalidDependency(String),
    MissingDependency {
        module: String,
        dependency: String,
    },
    /// 定义模块依赖了证明模块。
    DefinitionNeedsProof(String),
    Cycle,
    MissingRoot,
    RootIsNotAProof,
    /// 根模块用不到它。
    Unreachable(String),
    MissingSource(String),
    UnusedSource,
    SourceMismatch,
    SourceTooLarge,
    /// `Role::Definitions` 模块源码总和超过 `MAX_DEFINITIONS_SOURCE_BYTES` (`2 MiB`)。
    DefinitionsBudgetExceeded,
    /// 源码自带 import；头部只能由清单生成。
    ImportInSource(String),
}

impl ManifestError {
    /// 稳定协议错误码。`DefinitionsBudgetExceeded` 返回契约规定的 `"definitions_budget_exceeded"`。
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::DefinitionsBudgetExceeded => "definitions_budget_exceeded",
            _ => "manifest_rejected",
        }
    }
}

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => f.write_str("the manifest is too large"),
            Self::Malformed => f.write_str("the manifest is malformed"),
            Self::UnsupportedVersion => f.write_str("unsupported manifest version"),
            Self::ModuleCount => write!(f, "a manifest holds 1 to {MAX_MODULES} modules"),
            Self::TooManyEdges => write!(f, "more than {MAX_EDGES} dependencies"),
            Self::TooManyTheorems => write!(f, "more than {MAX_THEOREMS} theorems"),
            Self::InvalidName => f.write_str("invalid module name"),
            Self::ReservedName(m) => write!(f, "module {m} uses the name of a library"),
            Self::DuplicateModule(m) => write!(f, "module {m} is listed twice"),
            Self::DuplicateConstant(c) => write!(f, "theorem {c} is already stated elsewhere"),
            Self::InvalidDigest(m) => write!(f, "module {m} has an invalid source digest"),
            Self::InvalidImports(m) => write!(f, "module {m} has invalid imports"),
            Self::InvalidSignatures(m) => write!(f, "module {m} has invalid signatures"),
            Self::InvalidDependency(m) => {
                write!(f, "module {m} repeats a dependency or depends on itself")
            }
            Self::MissingDependency { module, dependency } => {
                write!(f, "module {module} needs {dependency}, which is not listed")
            }
            Self::DefinitionNeedsProof(m) => {
                write!(f, "definitions module {m} depends on a proof module")
            }
            Self::Cycle => f.write_str("the dependencies form a cycle"),
            Self::MissingRoot => f.write_str("the root module is not listed"),
            Self::RootIsNotAProof => f.write_str("the root module must be a proof module"),
            Self::Unreachable(m) => write!(f, "the root does not need module {m}"),
            Self::MissingSource(m) => write!(f, "the source of module {m} is missing"),
            Self::UnusedSource => f.write_str("a source belongs to no module"),
            Self::SourceMismatch => f.write_str("a source does not match its digest"),
            Self::SourceTooLarge => f.write_str("a source is empty or the sources are too large"),
            Self::DefinitionsBudgetExceeded => write!(
                f,
                "definitions_budget_exceeded: definitions modules exceed {MAX_DEFINITIONS_SOURCE_BYTES} bytes"
            ),
            Self::ImportInSource(m) => {
                write!(f, "the source of module {m} contains the word import")
            }
        }
    }
}

impl std::error::Error for ManifestError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// 含定义。只由中心编译，产物原样供下游导入。
    Definitions,
    /// 只对外提供签名中的定理。可交给边缘节点编译，封口后供下游导入。
    Proof,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Module {
    pub module_name: String,
    pub role: Role,
    pub source_sha256: String,
    /// 清单内的直接依赖。
    #[serde(default)]
    pub deps: Vec<String>,
    /// 清单外、已部署在执行环境中的模块。
    #[serde(default)]
    pub imports: BTreeSet<String>,
    /// 形如 `theorem 全限定名 ...`。定义模块没有签名。
    #[serde(default)]
    pub signatures: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema_version: u32,
    pub root: String,
    pub modules: Vec<Module>,
}
