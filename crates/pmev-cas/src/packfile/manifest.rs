//! 清单的格式校验和版本化编解码。

use std::collections::HashSet;

use blake3::Hash;

use super::{
    open_toc_envelope, Codec, DictionaryRef, FileEntry, FileKind, Malformed, Manifest, ModuleEntry,
    ModuleLayout, PackError, Reader, BASE_ALIGN, BASE_WINDOW, MAX_DICTIONARY_LEN, MAX_FILE_LEN,
    MAX_GROUP_RAW_LEN, MAX_LCAS_LEN, MAX_MODULE_NAME, MAX_PACK_RAW_LEN, MIN_MODULE_RECORD, PAGE,
};
#[cfg(any(test, feature = "publisher"))]
use super::{TOC_DOMAIN, TOC_DOMAIN_V2, TOC_MAGIC, TOC_MAGIC_V2};

fn is_label(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 128
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-/:+".contains(&b))
}

/// 与边缘协议的标识符字符集一致。
fn is_pack_id(text: &str) -> bool {
    (1..=128).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_:.-".contains(&b))
}

/// 模块名会变成文件路径，因此拒绝空分量、分隔符、控制字符和 Windows 不允许的字符。
/// `~` 也拒绝，否则 NTFS 短名 `MATHLI~1` 会指向 `Mathlib` 目录。
fn is_module_name(name: &str) -> bool {
    name.len() <= MAX_MODULE_NAME
        && name.split('.').all(|part| {
            !part.is_empty()
                && part.trim() == part
                && !part
                    .chars()
                    .any(|c| c.is_control() || "/\\:*?\"<>|«»~".contains(c))
        })
}

impl Manifest {
    pub fn module(&self, name: &str) -> Option<&ModuleEntry> {
        self.modules.iter().find(|module| module.name == name)
    }

    /// 打包端与解析端共用的完整不变量检查。
    pub(super) fn validate(&self) -> Result<(), PackError> {
        // The v1 base cooker accepts snapshot zero. Only the trust check
        // can determine whether a v1 document reached the base threshold.
        if (self.epoch == 0 && self.uses_oleanz())
            || !is_pack_id(&self.pack_id)
            || !is_label(&self.toolchain)
        {
            return Err(Malformed("bad epoch, pack id or toolchain"));
        }
        if self.lcas_len == 0 || self.lcas_len > MAX_LCAS_LEN {
            return Err(Malformed("bad pack length"));
        }
        if let Some(dictionary) = &self.dictionary {
            if dictionary.len == 0 || dictionary.len as usize > MAX_DICTIONARY_LEN {
                return Err(Malformed("bad dictionary length"));
            }
        }
        if self.modules.is_empty() {
            return Err(Malformed("no modules"));
        }
        let mut names = HashSet::with_capacity(self.modules.len());
        let mut next_offset = 0u64;
        let mut raw_total = 0u64;
        let mut slots = Vec::new();
        for module in &self.modules {
            if !is_module_name(&module.name) {
                return Err(Malformed("bad module name"));
            }
            if !names.insert(module.name.as_str()) {
                return Err(Malformed("duplicate module"));
            }
            if !module.files.windows(2).all(|w| w[0].kind < w[1].kind) {
                return Err(Malformed("module files out of order"));
            }
            let has = |kind| module.files.iter().any(|file| file.kind == kind);
            let sidecars = (has(FileKind::OleanServer), has(FileKind::OleanPrivate));
            let expected = match module.layout {
                ModuleLayout::Plain => (false, false),
                ModuleLayout::WithSidecars => (true, true),
            };
            if !has(FileKind::Olean) || sidecars != expected {
                return Err(Malformed("module files do not match its layout"));
            }
            // Validate each physical frame once. A structured frame must
            // cover its entire contiguous family in signed order.
            let mut idx = 0;
            while idx < module.files.len() {
                let leader = &module.files[idx];
                if leader.offset != next_offset || leader.stored_len == 0 {
                    return Err(Malformed("invalid frame offset or length"));
                }
                let count = if leader.codec.is_oleanz_leader() {
                    let family = leader.kind.family();
                    if idx > 0 && module.files[idx - 1].kind.family() == family {
                        return Err(Malformed("partial oleanz family group"));
                    }
                    module.files[idx..]
                        .iter()
                        .take_while(|f| f.kind.family() == family)
                        .count()
                } else {
                    1
                };
                if count > crate::oleanz::MAX_GROUP_SEGS {
                    return Err(Malformed("oleanz group has too many members"));
                }
                let mut group_raw = 0u64;
                for (pos, file) in module.files[idx..idx + count].iter().enumerate() {
                    if pos > 0
                        && (file.codec != Codec::OleanzGroupMember
                            || file.offset != leader.offset
                            || file.stored_len != 0)
                    {
                        return Err(Malformed("bad oleanz group member layout"));
                    }
                    if file.raw_len == 0 || file.raw_len > MAX_FILE_LEN {
                        return Err(Malformed("bad file length"));
                    }
                    group_raw = group_raw
                        .checked_add(file.raw_len)
                        .filter(|&n| n <= MAX_GROUP_RAW_LEN)
                        .ok_or(Malformed("group expands beyond the limit"))?;
                    let base = file.target_base_addr;
                    if !BASE_WINDOW.contains(&base)
                        || file.raw_len > BASE_WINDOW.end - base
                        || base % BASE_ALIGN != 0
                    {
                        return Err(Malformed("base address outside the shared window"));
                    }
                    slots.push((base, base + file.raw_len));
                }
                let length_ok = match leader.codec {
                    Codec::Raw => leader.stored_len == group_raw,
                    Codec::OleanzGroupMember => {
                        return Err(Malformed("orphan oleanz group member"))
                    }
                    Codec::ZstdDictionary if self.dictionary.is_none() => {
                        return Err(Malformed("file needs a dictionary the pack lacks"))
                    }
                    _ => leader.stored_len < group_raw,
                };
                if !length_ok {
                    return Err(Malformed("stored length does not fit the codec"));
                }
                raw_total = raw_total
                    .checked_add(group_raw)
                    .filter(|&n| n <= MAX_PACK_RAW_LEN)
                    .ok_or(Malformed("pack expands beyond the limit"))?;
                let end = leader
                    .offset
                    .checked_add(leader.stored_len)
                    .filter(|&n| n <= self.lcas_len)
                    .ok_or(Malformed("file extends past the pack"))?;
                next_offset = end.next_multiple_of(PAGE);
                idx += count;
            }
        }
        if next_offset != self.lcas_len {
            return Err(Malformed("pack length does not match its files"));
        }
        slots.sort_unstable();
        if slots.windows(2).any(|w| w[0].1 > w[1].0) {
            return Err(Malformed("base address ranges overlap"));
        }
        Ok(())
    }

    #[cfg(any(test, feature = "publisher"))]
    pub(super) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        // validate() 已限定各长度，下面的窄化不会截断。
        for label in [&self.pack_id, &self.toolchain] {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.extend_from_slice(&self.epoch.to_le_bytes());
        out.extend_from_slice(&self.lcas_len.to_le_bytes());
        out.extend_from_slice(self.lcas_root.as_bytes());
        match &self.dictionary {
            None => out.push(0),
            Some(dictionary) => {
                out.push(1);
                out.extend_from_slice(dictionary.hash.as_bytes());
                out.extend_from_slice(&dictionary.len.to_le_bytes());
            }
        }
        out.extend_from_slice(&(self.modules.len() as u32).to_le_bytes());
        for module in &self.modules {
            out.extend_from_slice(&(module.name.len() as u16).to_le_bytes());
            out.extend_from_slice(module.name.as_bytes());
            out.push(match module.layout {
                ModuleLayout::Plain => 0,
                ModuleLayout::WithSidecars => 1,
            });
            out.push(module.files.len() as u8);
            for file in &module.files {
                out.push(match file.kind {
                    FileKind::Olean => 0,
                    FileKind::OleanServer => 1,
                    FileKind::OleanPrivate => 2,
                    FileKind::Ir => 3,
                    FileKind::IrSig => 4,
                });
                out.push(match file.codec {
                    Codec::Raw => 0,
                    Codec::Zstd => 1,
                    Codec::ZstdDictionary => 2,
                    Codec::OleanzS11 => 3,
                    Codec::OleanzS4 => 4,
                    Codec::OleanzGroupMember => 5,
                });
                out.extend_from_slice(&file.offset.to_le_bytes());
                out.extend_from_slice(&file.stored_len.to_le_bytes());
                out.extend_from_slice(&file.raw_len.to_le_bytes());
                out.extend_from_slice(file.hash.as_bytes());
                out.extend_from_slice(&file.target_base_addr.to_le_bytes());
            }
        }
        out
    }

    /// 清单是否使用了 `Oleanz*` 模块组帧编解码（决定信封使用 `.ltoc` v2 还是 v1）。
    pub fn uses_oleanz(&self) -> bool {
        self.modules
            .iter()
            .flat_map(|m| &m.files)
            .any(|f| f.codec.is_oleanz_leader())
    }

    #[cfg(any(test, feature = "publisher"))]
    pub(crate) fn toc_envelope_spec(&self) -> ([u8; 8], &'static [u8]) {
        if self.uses_oleanz() {
            (TOC_MAGIC_V2, TOC_DOMAIN_V2)
        } else {
            (TOC_MAGIC, TOC_DOMAIN)
        }
    }

    /// 不验签直接解析已签名的清单，只能用于统计，不得据此信任内容。
    pub(crate) fn decode_unverified(signed: &[u8]) -> Result<Self, PackError> {
        let (_, body, _, is_v2) = open_toc_envelope(signed)?;
        Self::decode_for_version(body, is_v2)
    }

    pub(crate) fn decode_for_version(body: &[u8], is_v2: bool) -> Result<Self, PackError> {
        let manifest = Self::decode(body)?;
        if manifest.uses_oleanz() != is_v2 {
            return Err(Malformed(if is_v2 {
                "ltoc v2 requires at least one oleanz frame"
            } else {
                "oleanz codec requires ltoc v2"
            }));
        }
        Ok(manifest)
    }

    pub(super) fn decode(body: &[u8]) -> Result<Self, PackError> {
        let mut reader = Reader(body);
        let len = usize::from(reader.u8()?);
        let pack_id = reader.text(len)?;
        let len = usize::from(reader.u8()?);
        let toolchain = reader.text(len)?;
        let epoch = reader.u64()?;
        let lcas_len = reader.u64()?;
        let lcas_root = Hash::from_bytes(reader.array()?);
        let dictionary = match reader.u8()? {
            0 => None,
            1 => Some(DictionaryRef {
                hash: Hash::from_bytes(reader.array()?),
                len: reader.u32()?,
            }),
            _ => return Err(Malformed("bad dictionary flag")),
        };
        let count = reader.u32()? as usize;
        // 预分配以剩余字节数为界，声明再多模块也不会放大内存。
        if count > reader.0.len() / MIN_MODULE_RECORD {
            return Err(Malformed("module count exceeds the document"));
        }
        let mut modules = Vec::with_capacity(count);
        for _ in 0..count {
            let len = usize::from(reader.u16()?);
            let name = reader.text(len)?;
            let layout = match reader.u8()? {
                0 => ModuleLayout::Plain,
                1 => ModuleLayout::WithSidecars,
                _ => return Err(Malformed("bad module layout")),
            };
            let file_count = usize::from(reader.u8()?);
            if file_count > FileKind::ALL.len() {
                return Err(Malformed("too many files in a module"));
            }
            let mut files = Vec::with_capacity(file_count);
            for _ in 0..file_count {
                files.push(FileEntry {
                    kind: *FileKind::ALL
                        .get(usize::from(reader.u8()?))
                        .ok_or(Malformed("bad file kind"))?,
                    codec: match reader.u8()? {
                        0 => Codec::Raw,
                        1 => Codec::Zstd,
                        2 => Codec::ZstdDictionary,
                        3 => Codec::OleanzS11,
                        4 => Codec::OleanzS4,
                        5 => Codec::OleanzGroupMember,
                        _ => return Err(Malformed("bad codec")),
                    },
                    offset: reader.u64()?,
                    stored_len: reader.u64()?,
                    raw_len: reader.u64()?,
                    hash: Hash::from_bytes(reader.array()?),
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
        Ok(manifest)
    }
}
