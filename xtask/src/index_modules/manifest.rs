mod decode;
mod validation;

pub(super) use decode::open_toc_envelope;
use std::ops::Range;

pub(super) const TOC_MAGIC: [u8; 8] = *b"PMLTOC\0\x01";
const TOC_MAGIC_V2: [u8; 8] = *b"PMLTOC\0\x02";
pub(super) const TOC_DOMAIN: &[u8] = b"pmev-ltoc-v1\n";
const TOC_DOMAIN_V2: &[u8] = b"pmev-ltoc-v2\n";

pub(super) const PAGE: u64 = 4096;
const MAX_DICTIONARY_LEN: usize = 1024 * 1024;
const MAX_LCAS_LEN: u64 = 512 * 1024 * 1024;
const MAX_FILE_LEN: u64 = 256 * 1024 * 1024;
pub(super) const MAX_GROUP_RAW_LEN: u64 = MAX_FILE_LEN;
const MAX_PACK_RAW_LEN: u64 = 2 * 1024 * 1024 * 1024;
const MAX_OLEANZ_GROUP_SEGS: usize = 3;
pub(super) const BASE_WINDOW: Range<u64> = 0x10_0000_0000..0x70_0000_0000;
const BASE_ALIGN: u64 = 64 * 1024;
pub(super) const FILE_RECORD: usize = 1 + 1 + 8 + 8 + 8 + 32 + 8;

pub(super) type SignatureRecord = ([u8; 32], [u8; 64]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum FileKind {
    Olean,
    OleanServer,
    OleanPrivate,
    Ir,
    IrSig,
}

impl FileKind {
    const ALL: [Self; 5] = [
        Self::Olean,
        Self::OleanServer,
        Self::OleanPrivate,
        Self::Ir,
        Self::IrSig,
    ];

    pub(super) fn extension(self) -> &'static str {
        match self {
            Self::Olean => ".olean",
            Self::OleanServer => ".olean.server",
            Self::OleanPrivate => ".olean.private",
            Self::Ir => ".ir",
            Self::IrSig => ".ir.sig",
        }
    }

    fn family(self) -> u8 {
        match self {
            Self::Olean | Self::OleanServer | Self::OleanPrivate => 0,
            Self::Ir | Self::IrSig => 1,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ModuleLayout {
    Plain,
    WithSidecars,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Codec {
    Raw,
    Zstd,
    ZstdDictionary,
    OleanzS11,
    OleanzS4,
    OleanzGroupMember,
}

impl Codec {
    fn is_oleanz_leader(self) -> bool {
        matches!(self, Self::OleanzS11 | Self::OleanzS4)
    }
}

pub(super) struct FileEntry {
    pub(super) kind: FileKind,
    codec: Codec,
    pub(super) offset: u64,
    stored_len: u64,
    pub(super) raw_len: u64,
    pub(super) hash: [u8; 32],
    target_base_addr: u64,
}

pub(super) struct ModuleEntry {
    pub(super) name: String,
    pub(super) layout: ModuleLayout,
    pub(super) files: Vec<FileEntry>,
}

struct DictionaryRef {
    _hash: [u8; 32],
    len: u32,
}

pub(super) struct ParsedManifest {
    pub(super) pack_id: String,
    pub(super) toolchain: String,
    pub(super) epoch: u64,
    pub(super) lcas_len: u64,
    pub(super) lcas_root: [u8; 32],
    dictionary: Option<DictionaryRef>,
    pub(super) modules: Vec<ModuleEntry>,
}

impl ParsedManifest {
    pub(super) fn uses_oleanz(&self) -> bool {
        self.modules
            .iter()
            .flat_map(|m| &m.files)
            .any(|f| f.codec.is_oleanz_leader())
    }
}
