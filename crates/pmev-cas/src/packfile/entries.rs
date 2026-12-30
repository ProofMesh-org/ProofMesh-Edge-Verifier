//! 清单中的文件、模块布局与存储组。

use std::ops::Range;

use blake3::Hash;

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
