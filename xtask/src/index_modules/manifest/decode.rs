//! Binary reader for signed .ltoc envelopes and manifest bodies.

use super::{
    Codec, DictionaryRef, FileEntry, FileKind, ModuleEntry, ModuleLayout, ParsedManifest,
    SignatureRecord, FILE_RECORD, TOC_DOMAIN, TOC_DOMAIN_V2, TOC_MAGIC, TOC_MAGIC_V2,
};
use crate::index_modules::{Result, MAX_KEYS, MAX_TOC_LEN};

const MIN_MODULE_RECORD: usize = 2 + 1 + 1 + 1 + FILE_RECORD;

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

pub(in crate::index_modules) fn open_toc_envelope(bytes: &[u8]) -> Result<TocEnvelope<'_>> {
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

impl ParsedManifest {
    pub(in crate::index_modules) fn decode(body: &[u8], is_v2: bool) -> Result<Self> {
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
}
