//! Sub-DAG 数据包：`.lcas` 数据、`.ltoc` 签名清单、Zstd 共享字典与信任根轮转。
//!
//! `.lcas` 是各文件的压缩帧（或原文），按 4 KiB 页对齐首尾相接，空隙填零。它没有自己的头部，
//! 布局全部写在 `.ltoc` 里，整体由清单中的 bao 根绑定。
//!
//! `.ltoc` 与信任根共用一种信封（整数均为小端）：
//! `magic[8] | sig_count:u16 | body_len:u32 | (pubkey[32] | sig[64])* | body`。
//! 签名覆盖 `域前缀 || body`，两种文档的域前缀不同。
//!
//! 清单逐模块列出应有的全部文件，并写明模块有没有侧车（docs/DECISIONS.md D7），
//! 使用方不得从“文件不存在”推断布局。
//!
//! 全项目的包签名只有这一种格式（D13），worker 与 server 都用 [`TrustStore::verify_manifest`] 核对。

use std::io;
use std::ops::{Deref, Range};

use blake3::Hash;
use ed25519_dalek::VerifyingKey;

use crate::bao_verify::{BaoError, Outboard};

mod build;
mod delta;
mod envelope;
mod ledger;
mod manifest;
mod trust;
mod unpack;

#[cfg(any(test, feature = "publisher"))]
pub mod signing;

pub use build::{build_pack, build_pack_with_compression, plan_packs};
pub(crate) use delta::{delta_group_id, delta_members};
pub(crate) use envelope::open_toc_envelope;
use envelope::{open_envelope, SignatureRecord};
#[cfg(any(test, feature = "publisher"))]
use envelope::{seal_envelope, write_envelope};
#[cfg(any(test, feature = "publisher"))]
pub use envelope::{sign_manifest, sign_trust_root};
pub(crate) use ledger::open_no_follow;
pub use ledger::{TrustRootLedger, TrustRootLedgerError};

pub const PAGE: u64 = 4096;
/// 计划书给出的共享字典大小。
pub const DICTIONARY_LEN: usize = 112 * 1024;
pub const MAX_DICTIONARY_LEN: usize = 1024 * 1024;
pub const MAX_TOC_LEN: usize = 8 * 1024 * 1024;
pub const MAX_TRUST_ROOT_LEN: usize = 8192;
pub const MAX_LCAS_LEN: u64 = 512 * 1024 * 1024;
/// 单个文件解压后的上限。
pub const MAX_FILE_LEN: u64 = 256 * 1024 * 1024;
/// 单个模块同族存储组（`.olean*` 或 `.ir*`）解压后的总上限。
pub const MAX_GROUP_RAW_LEN: u64 = crate::oleanz::MAX_GROUP_RAW_LEN;
/// 一个包全部文件解压后的总上限。
pub const MAX_PACK_RAW_LEN: u64 = 2 * 1024 * 1024 * 1024;
/// x86_64 与 39-bit ARM64 共有的虚存窗。
pub const BASE_WINDOW: Range<u64> = 0x10_0000_0000..0x70_0000_0000;
/// Windows 映射粒度，Lean 写出的基址也都是它的倍数。
pub const BASE_ALIGN: u64 = 64 * 1024;

const TOC_MAGIC: [u8; 8] = *b"PMLTOC\0\x01";
const TOC_MAGIC_V2: [u8; 8] = *b"PMLTOC\0\x02";
const ROOT_MAGIC: [u8; 8] = *b"PMROOT\0\x01";
const TOC_DOMAIN: &[u8] = b"pmev-ltoc-v1\n";
const TOC_DOMAIN_V2: &[u8] = b"pmev-ltoc-v2\n";
const ROOT_DOMAIN: &[u8] = b"pmev-trust-root-v1\n";
const MAX_KEYS: usize = 16;
/// 无论信任根怎么写，扩展密钥都不得签发的命名空间。
pub const BASE_NAMESPACES: [&str; 5] = ["Init", "Std", "Lean", "Lake", "Mathlib"];
const MAX_NAMESPACES: usize = 32;
const MAX_MODULE_NAME: usize = 256;
const FILE_RECORD: usize = 1 + 1 + 8 + 8 + 8 + 32 + 8;
const MIN_MODULE_RECORD: usize = 2 + 1 + 1 + 1 + FILE_RECORD;

#[derive(Debug, thiserror::Error)]
pub enum PackError {
    #[error("malformed document: {0}")]
    Malformed(&'static str),
    #[error("{valid} valid trusted signatures, {needed} required")]
    Untrusted { valid: usize, needed: usize },
    #[error("invalid trust root: {0}")]
    BadTrustRoot(&'static str),
    #[error("trust root version {got} does not directly follow {current}")]
    RootVersion { current: u64, got: u64 },
    #[error("signing keys are not allowed to issue base module {0}")]
    OutOfScope(String),
    #[error("signed manifest does not match the task: {0}")]
    Mismatch(&'static str),
    #[error("signed manifest does not contain module {0}")]
    MissingModule(String),
    #[error("dictionary does not match the signed manifest")]
    WrongDictionary,
    #[error("verified bytes do not cover the requested file")]
    NotCovered,
    #[error("decompressed content does not match the signed manifest")]
    ContentMismatch,
    #[error("cannot sign or release: {0}")]
    Signing(&'static str),
    #[error("zstd: {0}")]
    Zstd(#[source] io::Error),
    #[error("oleanz: {0}")]
    Oleanz(#[from] crate::oleanz::OleanzError),
    #[error("unpack limit exceeded: {0}")]
    LimitExceeded(&'static str),
    #[error(transparent)]
    Bao(#[from] BaoError),
}

use PackError::Malformed;

// ---------------------------------------------------------------- 有界读取

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], PackError> {
        let (head, rest) = self
            .0
            .split_at_checked(len)
            .ok_or(Malformed("unexpected end"))?;
        self.0 = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], PackError> {
        let mut out = [0; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    fn u8(&mut self) -> Result<u8, PackError> {
        Ok(self.array::<1>()?[0])
    }

    fn u16(&mut self) -> Result<u16, PackError> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    fn u32(&mut self) -> Result<u32, PackError> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64, PackError> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    fn text(&mut self, len: usize) -> Result<String, PackError> {
        std::str::from_utf8(self.take(len)?)
            .map(str::to_owned)
            .map_err(|_| Malformed("text is not UTF-8"))
    }

    fn end(&self) -> Result<(), PackError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Malformed("trailing bytes"))
        }
    }
}

// ---------------------------------------------------------------- 信任根

/// 信任根的内容。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrustRootSpec {
    pub version: u64,
    /// 离线的基座密钥，可签发任何模块，也只有它们能轮转信任根。
    pub base_keys: Vec<[u8; 32]>,
    pub base_threshold: u8,
    /// 在线的扩展密钥，不能签发 `reserved_namespaces` 中的模块。
    pub extension_keys: Vec<[u8; 32]>,
    /// 不含基座模块的清单需要多少个不同密钥签名；基座密钥也计入。
    pub extension_threshold: u8,
    /// 模块名的首个分量，必须包含 [`BASE_NAMESPACES`]。
    pub reserved_namespaces: Vec<String>,
}

/// 一版校验过的信任根。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustRoot {
    spec: TrustRootSpec,
    base: Vec<VerifyingKey>,
    extension: Vec<VerifyingKey>,
}

/// 任务对包的要求，全部来自中心派单。
#[derive(Clone, Copy, Debug)]
pub struct ExpectedPack<'a> {
    pub pack_id: &'a str,
    pub bao_root: Hash,
    /// `.lcas` 的字节数。
    pub lcas_len: u64,
    pub toolchain: &'a str,
    /// 任务要用到的模块，清单必须全部包含。
    pub modules: &'a [&'a str],
}

/// 当前信任根。创世根随二进制内置，之后只能逐版轮转。
///
/// 重启后从创世根依次重放已接受的轮转文档即可恢复；信任根没有过期时间，
/// 防止有人扣留轮转文档要靠中心派单给出的最新版本号。
#[derive(Clone, Debug)]
pub struct TrustStore {
    root: TrustRoot,
}

// Optional public distribution metadata, deliberately outside PackRef and .ltoc.
// Signature covers a fixed-width body followed by exactly the two Bao edges.
// Only the target's authenticated range determines the split of those bytes.
const DELTA_MAGIC: [u8; 8] = *b"PMDLTA\0\x01";
const DELTA_DOMAIN: &[u8] = b"pmev.public.s11.delta.v1\0";
pub(crate) const MAX_DELTA_OFFER: usize = 36 << 10;
const MAX_DELTA_BYTES: u64 = 16 << 20;

pub(crate) struct DeltaOffer<'a> {
    pub base_root: Hash,
    pub base_group: Hash,
    pub delta_root: Hash,
    pub len: u64,
    pub crc: u32,
    pub level: i32,
    pub before: &'a [u8],
    pub after: &'a [u8],
}

// ---------------------------------------------------------------- 清单

/// 模块产物的种类，顺序即清单内的规定顺序。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FileKind {
    Olean,
    OleanServer,
    OleanPrivate,
    Ir,
    IrSig,
}

impl FileKind {
    pub const ALL: [Self; 5] = [
        Self::Olean,
        Self::OleanServer,
        Self::OleanPrivate,
        Self::Ir,
        Self::IrSig,
    ];

    pub fn extension(self) -> &'static str {
        match self {
            Self::Olean => ".olean",
            Self::OleanServer => ".olean.server",
            Self::OleanPrivate => ".olean.private",
            Self::Ir => ".ir",
            Self::IrSig => ".ir.sig",
        }
    }

    /// 压缩区域家族：`0` = `.olean*` 三件套，`1` = `.ir`/`.ir.sig` 对。
    pub(crate) fn family(self) -> u8 {
        match self {
            Self::Olean | Self::OleanServer | Self::OleanPrivate => 0,
            Self::Ir | Self::IrSig => 1,
        }
    }
}

/// 模块是否带 `.olean.server` 与 `.olean.private`。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModuleLayout {
    /// 源文件没有 `module` 头，本来就没有侧车。
    Plain,
    /// module 化的模块，两个侧车缺一不可。
    WithSidecars,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Codec {
    Raw,
    Zstd,
    ZstdDictionary,
    /// 模块同族 `PMOZ\x01` 结构化压缩领队帧（S11 模式），覆盖本文件及紧随其后的同族成员。
    OleanzS11,
    /// 模块同族 `PMOZ\x01` 结构化压缩领队帧（S4 模式，解压更快）。
    OleanzS4,
    /// 打包在前驱 `OleanzS11`/`OleanzS4` 领队帧内的同族成员文件（`stored_len == 0`）。
    OleanzGroupMember,
}

impl Codec {
    pub fn is_oleanz_leader(self) -> bool {
        matches!(self, Self::OleanzS11 | Self::OleanzS4)
    }

    pub fn oleanz_mode(self) -> Option<crate::oleanz::TransformMode> {
        match self {
            Self::OleanzS11 => Some(crate::oleanz::TransformMode::S11),
            Self::OleanzS4 => Some(crate::oleanz::TransformMode::S4),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileEntry {
    pub kind: FileKind,
    pub codec: Codec,
    /// 在 `.lcas` 中的偏移，4 KiB 对齐。
    pub offset: u64,
    pub stored_len: u64,
    pub raw_len: u64,
    /// 解压后内容的 BLAKE3，也是本地 CAS 的键。
    pub hash: Hash,
    pub target_base_addr: u64,
}

impl FileEntry {
    pub fn stored_range(&self) -> Range<u64> {
        self.offset..self.offset.saturating_add(self.stored_len)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModuleEntry {
    pub name: String,
    pub layout: ModuleLayout,
    /// 该模块应有的全部文件，按 [`FileKind`] 升序。
    pub files: Vec<FileEntry>,
}

impl ModuleEntry {
    /// 文件在 `LEAN_PATH` 下的相对路径，用 `/` 分隔。
    pub fn relative_path(&self, kind: FileKind) -> String {
        format!("{}{}", self.name.replace('.', "/"), kind.extension())
    }

    /// 按 `.lcas` 物理存储帧分组：单文件编码各自成组，`OleanzS11`/`OleanzS4` 领队与其紧随的
    /// 同族 `OleanzGroupMember` 共享同一帧。
    pub fn storage_groups(&self) -> Vec<&[FileEntry]> {
        let mut groups = Vec::with_capacity(self.files.len());
        let mut i = 0;
        while i < self.files.len() {
            let start = i;
            i += 1;
            if self.files[start].codec.is_oleanz_leader() {
                while i < self.files.len() && self.files[i].codec == Codec::OleanzGroupMember {
                    i += 1;
                }
            }
            groups.push(&self.files[start..i]);
        }
        groups
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DictionaryRef {
    pub hash: Hash,
    pub len: u32,
}

/// `.ltoc` 正文。经 [`TrustStore::verify_manifest`] 得到的 [`VerifiedManifest`] 才可用于解包。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub pack_id: String,
    pub toolchain: String,
    pub epoch: u64,
    pub lcas_len: u64,
    pub lcas_root: Hash,
    pub dictionary: Option<DictionaryRef>,
    pub modules: Vec<ModuleEntry>,
}

/// 签名已达到当前信任根门限的清单，内容不可变。
#[derive(Clone, Debug)]
pub struct VerifiedManifest(Manifest);

impl Deref for VerifiedManifest {
    type Target = Manifest;
    fn deref(&self) -> &Manifest {
        &self.0
    }
}

// ---------------------------------------------------------------- 字典

#[derive(Clone, Debug)]
pub struct Dictionary {
    bytes: Vec<u8>,
    hash: Hash,
}

impl Dictionary {
    /// 发布端：用样本训练不超过 [`DICTIONARY_LEN`] 的字典。样本过少时 zstd 会报错。
    pub fn train<S: AsRef<[u8]>>(samples: &[S]) -> Result<Self, PackError> {
        let bytes = zstd::dict::from_samples(samples, DICTIONARY_LEN).map_err(PackError::Zstd)?;
        Ok(Self {
            hash: blake3::hash(&bytes),
            bytes,
        })
    }

    /// 接受下载到的字典，长度与哈希必须和签名清单一致。
    pub fn open(manifest: &VerifiedManifest, bytes: Vec<u8>) -> Result<Self, PackError> {
        let expected = manifest.dictionary.ok_or(PackError::WrongDictionary)?;
        let hash = blake3::hash(&bytes);
        if bytes.len() != expected.len as usize || hash != expected.hash {
            return Err(PackError::WrongDictionary);
        }
        Ok(Self { bytes, hash })
    }

    pub fn hash(&self) -> Hash {
        self.hash
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

// ---------------------------------------------------------------- 打包

pub struct FileInput<'a> {
    pub kind: FileKind,
    /// 已重定位的文件内容，基址取自其头部偏移 80。
    pub data: &'a [u8],
}

pub struct ModuleInput<'a> {
    pub name: &'a str,
    pub layout: ModuleLayout,
    pub files: Vec<FileInput<'a>>,
}

pub struct PackSpec<'a> {
    pub pack_id: &'a str,
    pub toolchain: &'a str,
    pub epoch: u64,
    pub zstd_level: i32,
}

#[derive(Debug)]
pub struct BuiltPack {
    pub lcas: Vec<u8>,
    pub outboard: Outboard,
    pub manifest: Manifest,
}

/// Lean 4.36 的 `.olean` 系列与 `.ir` 系列共用同一头部，基址在偏移 80。
fn header_base_addr(data: &[u8]) -> Option<u64> {
    if !data.starts_with(b"olean") {
        return None;
    }
    let bytes = data.get(80..88)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

/// 打包时选择的压缩后端。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PackCompression {
    /// 逐文件 zstd（或带共享字典的 zstd），不可压缩时回退 raw；产物使用 `.ltoc` v1。
    Zstd,
    /// 同族模块组帧 `PMOZ\x01`（`OleanzS11`）+ O(1) 结构预筛与自动回退；含 oleanz 帧时自动升级 `.ltoc` v2。
    OleanzS11,
    /// 同族模块组帧 `PMOZ\x01`（`OleanzS4`，更快解压）+ O(1) 结构预筛与自动回退；含 oleanz 帧时自动升级 `.ltoc` v2。
    OleanzS4,
}

/// 将存储组内的文件索引重排为 Lean 指针依赖序：
/// - `[Olean, OleanServer, OleanPrivate]` 原本即满足依赖序 `[0, 1, 2]`；
/// - `[Ir, IrSig]` 在清单中 `.ir` 在前而指针指向 `.ir.sig`，帧内按 `[IrSig, Ir]`（`[1, 0]`）编码。
pub(crate) fn oleanz_dep_order(kinds: &[FileKind]) -> Vec<usize> {
    if kinds == [FileKind::Ir, FileKind::IrSig] {
        vec![1, 0]
    } else {
        (0..kinds.len()).collect()
    }
}

// ---------------------------------------------------------------- 解包

/// 解包器内存与防炸弹配额（解包前基于签名清单的 `raw_len` 严格准入）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnpackerLimits {
    /// 允许解压的单个文件原始上限（默认 [`MAX_FILE_LEN`] = 256 MiB）。
    pub max_file_len: u64,
    /// 允许解压的单个存储组总原始上限（默认 [`MAX_GROUP_RAW_LEN`] = 256 MiB）。
    pub max_group_raw_len: u64,
    /// 允许的 zstd 最大解码窗口对数（默认 24 = 16 MiB）。
    pub max_zstd_window_log: u32,
    /// 创建共享准入门时的建议并发原始字节上限。
    pub max_inflight_raw_bytes: u64,
}

/// 从已通过 bao 校验的 `.lcas` 片段中还原文件。
pub struct Unpacker {
    lcas_root: Hash,
    limits: UnpackerLimits,
    dictionary: Option<zstd::dict::DecoderDictionary<'static>>,
}

/// 本 crate 各模块测试共用的小数据包。
#[cfg(test)]
pub(crate) mod testing;

#[cfg(test)]
mod tests;
