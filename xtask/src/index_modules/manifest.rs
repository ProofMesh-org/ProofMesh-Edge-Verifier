use super::{Result, MAX_KEYS, MAX_MODULE_NAME, MAX_TOC_LEN};
use std::collections::HashSet;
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
const MIN_MODULE_RECORD: usize = 2 + 1 + 1 + 1 + FILE_RECORD;

pub(super) type SignatureRecord = ([u8; 32], [u8; 64]);

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let (head, rest) = self
            .0
            .split_at_checked(len)
            .ok_or_else(|| "malformed .ltoc: unexpected end".to_owned())?;
        self.0 = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }

    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    fn text(&mut self, len: usize) -> Result<String> {
        std::str::from_utf8(self.take(len)?)
            .map(str::to_owned)
            .map_err(|_| "malformed .ltoc: text is not UTF-8".to_owned())
    }

    fn end(&self) -> Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err("malformed .ltoc: trailing bytes".into())
        }
    }
}

type TocEnvelope<'a> = (Vec<SignatureRecord>, &'a [u8], &'static [u8], bool);

pub(super) fn open_toc_envelope(bytes: &[u8]) -> Result<TocEnvelope<'_>> {
    if bytes.len() > MAX_TOC_LEN {
        return Err("malformed .ltoc: document too large".into());
    }
    let mut reader = Reader(bytes);
    let magic = reader.array::<8>()?;
    let (domain, is_v2) = if magic == TOC_MAGIC {
        (TOC_DOMAIN, false)
    } else if magic == TOC_MAGIC_V2 {
        (TOC_DOMAIN_V2, true)
    } else {
        return Err("malformed .ltoc: unknown magic or version".into());
    };
    let count = usize::from(reader.u16()?);
    if count > MAX_KEYS {
        return Err("malformed .ltoc: too many signatures".into());
    }
    let body_len = reader.u32()? as usize;
    let mut signatures = Vec::with_capacity(count);
    for _ in 0..count {
        signatures.push((reader.array::<32>()?, reader.array::<64>()?));
    }
    let body = reader.take(body_len)?;
    reader.end()?;
    Ok((signatures, body, domain, is_v2))
}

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

fn is_label(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 128
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-/:+".contains(&b))
}

fn is_pack_id(text: &str) -> bool {
    (1..=128).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_:.-".contains(&b))
}

fn is_ltoc_module_name(name: &str) -> bool {
    name.len() <= MAX_MODULE_NAME
        && name.split('.').all(|part| {
            !part.is_empty()
                && part.trim() == part
                && !part
                    .chars()
                    .any(|c| c.is_control() || "/\\:*?\"<>|«»~".contains(c))
        })
}

impl ParsedManifest {
    pub(super) fn uses_oleanz(&self) -> bool {
        self.modules
            .iter()
            .flat_map(|m| &m.files)
            .any(|f| f.codec.is_oleanz_leader())
    }

    pub(super) fn decode(body: &[u8], is_v2: bool) -> Result<Self> {
        let mut reader = Reader(body);
        let len = usize::from(reader.u8()?);
        let pack_id = reader.text(len)?;
        let len = usize::from(reader.u8()?);
        let toolchain = reader.text(len)?;
        let epoch = reader.u64()?;
        let lcas_len = reader.u64()?;
        let lcas_root = reader.array::<32>()?;
        let dictionary = match reader.u8()? {
            0 => None,
            1 => Some(DictionaryRef {
                _hash: reader.array::<32>()?,
                len: reader.u32()?,
            }),
            _ => return Err("malformed .ltoc: bad dictionary flag".into()),
        };
        let count = reader.u32()? as usize;
        if count > reader.0.len() / MIN_MODULE_RECORD {
            return Err("malformed .ltoc: module count exceeds the document".into());
        }
        let mut modules = Vec::with_capacity(count);
        for _ in 0..count {
            let len = usize::from(reader.u16()?);
            let name = reader.text(len)?;
            let layout = match reader.u8()? {
                0 => ModuleLayout::Plain,
                1 => ModuleLayout::WithSidecars,
                _ => return Err("malformed .ltoc: bad module layout".into()),
            };
            let file_count = usize::from(reader.u8()?);
            if file_count > FileKind::ALL.len() {
                return Err("malformed .ltoc: too many files in a module".into());
            }
            let mut files = Vec::with_capacity(file_count);
            for _ in 0..file_count {
                files.push(FileEntry {
                    kind: *FileKind::ALL
                        .get(usize::from(reader.u8()?))
                        .ok_or_else(|| "malformed .ltoc: bad file kind".to_owned())?,
                    codec: match reader.u8()? {
                        0 => Codec::Raw,
                        1 => Codec::Zstd,
                        2 => Codec::ZstdDictionary,
                        3 => Codec::OleanzS11,
                        4 => Codec::OleanzS4,
                        5 => Codec::OleanzGroupMember,
                        _ => return Err("malformed .ltoc: bad codec".into()),
                    },
                    offset: reader.u64()?,
                    stored_len: reader.u64()?,
                    raw_len: reader.u64()?,
                    hash: reader.array::<32>()?,
                    target_base_addr: reader.u64()?,
                });
            }
            modules.push(ModuleEntry {
                name,
                layout,
                files,
            });
        }
        reader.end()?;
        let manifest = Self {
            pack_id,
            toolchain,
            epoch,
            lcas_len,
            lcas_root,
            dictionary,
            modules,
        };
        manifest.validate()?;
        if manifest.uses_oleanz() != is_v2 {
            return Err(if is_v2 {
                "malformed .ltoc: v2 manifest requires at least one oleanz frame".into()
            } else {
                "malformed .ltoc: oleanz codec requires .ltoc v2".into()
            });
        }
        Ok(manifest)
    }

    fn validate(&self) -> Result<()> {
        // v1 base snapshots may start at zero. open_manifest checks key scope.
        if (self.epoch == 0 && self.uses_oleanz())
            || !is_pack_id(&self.pack_id)
            || !is_label(&self.toolchain)
        {
            return Err("malformed .ltoc: bad epoch, pack id or toolchain".into());
        }
        if self.lcas_len == 0 || self.lcas_len > MAX_LCAS_LEN {
            return Err("malformed .ltoc: bad pack length".into());
        }
        if let Some(dict) = &self.dictionary {
            if dict.len == 0 || dict.len as usize > MAX_DICTIONARY_LEN {
                return Err("malformed .ltoc: bad dictionary length".into());
            }
        }
        if self.modules.is_empty() {
            return Err("malformed .ltoc: no modules".into());
        }
        let mut names = HashSet::with_capacity(self.modules.len());
        let mut next_offset = 0u64;
        let mut raw_total = 0u64;
        let mut slots = Vec::new();
        for module in &self.modules {
            if !is_ltoc_module_name(&module.name) {
                return Err("malformed .ltoc: bad module name".into());
            }
            if !names.insert(module.name.as_str()) {
                return Err("malformed .ltoc: duplicate module".into());
            }
            if !module.files.windows(2).all(|w| w[0].kind < w[1].kind) {
                return Err("malformed .ltoc: module files out of order".into());
            }
            let has = |kind| module.files.iter().any(|f| f.kind == kind);
            let sidecars = (has(FileKind::OleanServer), has(FileKind::OleanPrivate));
            let expected = match module.layout {
                ModuleLayout::Plain => (false, false),
                ModuleLayout::WithSidecars => (true, true),
            };
            if !has(FileKind::Olean) || sidecars != expected {
                return Err("malformed .ltoc: module files do not match its D7 layout".into());
            }
            // Validate each physical frame once. A structured frame must
            // cover its entire contiguous family in signed order.
            let mut idx = 0;
            while idx < module.files.len() {
                let leader = &module.files[idx];
                if leader.offset != next_offset || leader.stored_len == 0 {
                    return Err("malformed .ltoc: invalid frame offset or length".to_owned());
                }
                let count = if leader.codec.is_oleanz_leader() {
                    let family = leader.kind.family();
                    if idx > 0 && module.files[idx - 1].kind.family() == family {
                        return Err("malformed .ltoc: partial oleanz family group".to_owned());
                    }
                    module.files[idx..]
                        .iter()
                        .take_while(|f| f.kind.family() == family)
                        .count()
                } else {
                    1
                };
                if count > MAX_OLEANZ_GROUP_SEGS {
                    return Err("malformed .ltoc: oleanz group has too many members".to_owned());
                }
                let mut group_raw = 0u64;
                for (pos, file) in module.files[idx..idx + count].iter().enumerate() {
                    if pos > 0
                        && (file.codec != Codec::OleanzGroupMember
                            || file.offset != leader.offset
                            || file.stored_len != 0)
                    {
                        return Err("malformed .ltoc: bad oleanz group member layout".to_owned());
                    }
                    if file.raw_len == 0 || file.raw_len > MAX_FILE_LEN {
                        return Err("malformed .ltoc: bad file length".to_owned());
                    }
                    group_raw = group_raw
                        .checked_add(file.raw_len)
                        .filter(|&n| n <= MAX_GROUP_RAW_LEN)
                        .ok_or_else(|| {
                            "malformed .ltoc: group expands beyond the limit".to_owned()
                        })?;
                    let base = file.target_base_addr;
                    if !BASE_WINDOW.contains(&base)
                        || file.raw_len > BASE_WINDOW.end - base
                        || base % BASE_ALIGN != 0
                    {
                        return Err(
                            "malformed .ltoc: base address outside the shared window".to_owned()
                        );
                    }
                    slots.push((base, base + file.raw_len));
                }
                let length_ok = match leader.codec {
                    Codec::Raw => leader.stored_len == group_raw,
                    Codec::OleanzGroupMember => {
                        return Err("malformed .ltoc: orphan oleanz group member".to_owned())
                    }
                    Codec::ZstdDictionary if self.dictionary.is_none() => {
                        return Err(
                            "malformed .ltoc: file needs a dictionary the pack lacks".to_owned()
                        )
                    }
                    _ => leader.stored_len < group_raw,
                };
                if !length_ok {
                    return Err("malformed .ltoc: stored length does not fit the codec".to_owned());
                }
                raw_total = raw_total
                    .checked_add(group_raw)
                    .filter(|&n| n <= MAX_PACK_RAW_LEN)
                    .ok_or_else(|| "malformed .ltoc: pack expands beyond the limit".to_owned())?;
                let end = leader
                    .offset
                    .checked_add(leader.stored_len)
                    .filter(|&n| n <= self.lcas_len)
                    .ok_or_else(|| "malformed .ltoc: file extends past the pack".to_owned())?;
                next_offset = end.next_multiple_of(PAGE);
                idx += count;
            }
        }
        if next_offset != self.lcas_len {
            return Err("malformed .ltoc: pack length does not match its files".into());
        }
        slots.sort_unstable();
        if slots.windows(2).any(|w| w[0].1 > w[1].0) {
            return Err("malformed .ltoc: base address ranges overlap".into());
        }
        Ok(())
    }
}
