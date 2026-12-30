//! Manifest invariants for module layouts, frame lengths and address ranges.

use super::{
    Codec, FileKind, ModuleLayout, ParsedManifest, BASE_ALIGN, BASE_WINDOW, MAX_DICTIONARY_LEN,
    MAX_FILE_LEN, MAX_GROUP_RAW_LEN, MAX_LCAS_LEN, MAX_OLEANZ_GROUP_SEGS, MAX_PACK_RAW_LEN, PAGE,
};
use crate::index_modules::{Result, MAX_MODULE_NAME};
use std::collections::HashSet;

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
    pub(super) fn validate(&self) -> Result<()> {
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
