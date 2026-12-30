//! 拓扑分包、压缩和页对齐。

use std::io;
use std::ops::Range;

use super::{
    header_base_addr, oleanz_dep_order, BuiltPack, Codec, Dictionary, DictionaryRef, FileEntry,
    FileKind, Malformed, Manifest, ModuleEntry, ModuleInput, PackCompression, PackError, PackSpec,
    MAX_FILE_LEN, MAX_GROUP_RAW_LEN, MAX_LCAS_LEN, PAGE,
};
use crate::bao_verify::Outboard;

/// 按给定的拓扑序打包（默认逐文件 zstd，产出 `.ltoc` v1）。相同输入与 zstd 版本得到相同字节。
pub fn build_pack(
    spec: &PackSpec<'_>,
    modules: &[ModuleInput<'_>],
    dictionary: Option<&Dictionary>,
) -> Result<BuiltPack, PackError> {
    build_pack_with_compression(spec, modules, dictionary, PackCompression::Zstd)
}

/// 按给定的拓扑序与压缩后端打包。
///
/// 当 `compression` 为 [`PackCompression::OleanzS11`] 或 [`PackCompression::OleanzS4`] 时，
/// 对每个模块的 `.olean*` 与 `.ir*` 家族分别尝试结构化组帧；若触发 O(1) 预筛
/// (`(MPZ + ScalarArray) > 50%` 或 `< 1 KiB`)、遇到未来版本格式漂移、或压缩后未明显优于
/// 逐文件 zstd（仅压缩比低于 2x 时比较），则确定性降级为逐文件 zstd/raw。
pub fn build_pack_with_compression(
    spec: &PackSpec<'_>,
    modules: &[ModuleInput<'_>],
    dictionary: Option<&Dictionary>,
    compression: PackCompression,
) -> Result<BuiltPack, PackError> {
    let (mut compressor, fallback_codec) = match dictionary {
        Some(dictionary) => (
            zstd::bulk::Compressor::with_dictionary(spec.zstd_level, &dictionary.bytes),
            Codec::ZstdDictionary,
        ),
        None => (zstd::bulk::Compressor::new(spec.zstd_level), Codec::Zstd),
    };
    let compressor = compressor
        .as_mut()
        .map_err(|error| PackError::Zstd(io::Error::new(error.kind(), error.to_string())))?;
    // Levels 20+ can otherwise emit fallback frames that exceed the
    // reader's 16 MiB window. Keep the legacy cooker (level 19) byte-exact.
    if spec.zstd_level >= 20 {
        compressor
            .window_log(crate::oleanz::MAX_ZSTD_WINDOW_LOG)
            .map_err(PackError::Zstd)?;
    }
    let mut lcas: Vec<u8> = Vec::new();
    let mut entries = Vec::with_capacity(modules.len());
    let oleanz_cfg = match compression {
        PackCompression::Zstd => None,
        PackCompression::OleanzS11 => Some((Codec::OleanzS11, crate::oleanz::TransformMode::S11)),
        PackCompression::OleanzS4 => Some((Codec::OleanzS4, crate::oleanz::TransformMode::S4)),
    };

    for module in modules {
        let mut files = Vec::with_capacity(module.files.len());
        if !module
            .files
            .windows(2)
            .all(|pair| pair[0].kind < pair[1].kind)
        {
            return Err(Malformed("module files out of order"));
        }
        for group in module
            .files
            .chunk_by(|a, b| a.kind.family() == b.kind.family())
        {
            let mut bases = Vec::with_capacity(group.len());
            let mut group_raw = 0u64;
            for file in group {
                if file.data.len() as u64 > MAX_FILE_LEN {
                    return Err(Malformed("bad file length"));
                }
                let base = header_base_addr(file.data)
                    .ok_or(Malformed("file has no Lean object header"))?;
                bases.push(base);
                group_raw = group_raw
                    .checked_add(file.data.len() as u64)
                    .ok_or(Malformed("group expands beyond the limit"))?;
            }
            if let Some((leader_codec, mode)) =
                oleanz_cfg.filter(|_| group_raw <= MAX_GROUP_RAW_LEN)
            {
                let kinds: Vec<FileKind> = group.iter().map(|f| f.kind).collect();
                let order = oleanz_dep_order(&kinds);
                let ordered_segs: Vec<&[u8]> = order.iter().map(|&i| group[i].data).collect();
                if let Some(frame) =
                    crate::oleanz::compress_group(&ordered_segs, &[], mode, spec.zstd_level, true)?
                {
                    let frame_len = frame.len() as u64;
                    let mut use_oleanz = frame_len < group_raw;
                    // 若 oleanz 压缩比低于 2x，额外核对逐文件 zstd，保证单调不劣化。
                    if use_oleanz && frame_len.saturating_mul(2) > group_raw {
                        let mut zstd_total = 0u64;
                        for file in group {
                            let c = compressor.compress(file.data).map_err(PackError::Zstd)?;
                            zstd_total =
                                zstd_total.saturating_add(c.len().min(file.data.len()) as u64);
                        }
                        use_oleanz = frame_len < zstd_total;
                    }
                    if use_oleanz {
                        let offset = lcas.len() as u64;
                        for (pos, (file, &target_base_addr)) in group.iter().zip(&bases).enumerate()
                        {
                            files.push(FileEntry {
                                kind: file.kind,
                                codec: if pos == 0 {
                                    leader_codec
                                } else {
                                    Codec::OleanzGroupMember
                                },
                                offset,
                                stored_len: if pos == 0 { frame_len } else { 0 },
                                raw_len: file.data.len() as u64,
                                hash: blake3::hash(file.data),
                                target_base_addr,
                            });
                        }
                        lcas.extend_from_slice(&frame);
                        lcas.resize(lcas.len().next_multiple_of(PAGE as usize), 0);
                        if lcas.len() as u64 > MAX_LCAS_LEN {
                            return Err(Malformed("bad pack length"));
                        }
                        continue;
                    }
                }
            }
            // 回退：本族各文件走逐文件 zstd/raw。
            for (file, &target_base_addr) in group.iter().zip(&bases) {
                let compressed = compressor.compress(file.data).map_err(PackError::Zstd)?;
                let (codec, stored) = if compressed.len() < file.data.len() {
                    (fallback_codec, compressed.as_slice())
                } else {
                    (Codec::Raw, file.data)
                };
                files.push(FileEntry {
                    kind: file.kind,
                    codec,
                    offset: lcas.len() as u64,
                    stored_len: stored.len() as u64,
                    raw_len: file.data.len() as u64,
                    hash: blake3::hash(file.data),
                    target_base_addr,
                });
                lcas.extend_from_slice(stored);
                lcas.resize(lcas.len().next_multiple_of(PAGE as usize), 0);
                if lcas.len() as u64 > MAX_LCAS_LEN {
                    return Err(Malformed("bad pack length"));
                }
            }
        }
        entries.push(ModuleEntry {
            name: module.name.to_owned(),
            layout: module.layout,
            files,
        });
    }
    if lcas.is_empty() {
        return Err(Malformed("no modules"));
    }
    let outboard = Outboard::create(&lcas)?;
    let manifest = Manifest {
        pack_id: spec.pack_id.to_owned(),
        toolchain: spec.toolchain.to_owned(),
        epoch: spec.epoch,
        lcas_len: lcas.len() as u64,
        lcas_root: outboard.root(),
        dictionary: dictionary.map(|dictionary| DictionaryRef {
            hash: dictionary.hash,
            // train 与 open 都把长度限制在 u32 之内。
            len: dictionary.bytes.len() as u32,
        }),
        modules: entries,
    };
    manifest.validate()?;
    Ok(BuiltPack {
        lcas,
        outboard,
        manifest,
    })
}

/// 把拓扑序的模块切成连续的若干包，每包不超过 `max_len`；单个超大模块独占一包。
pub fn plan_packs(module_lens: &[u64], max_len: u64) -> Vec<Range<usize>> {
    let mut packs = Vec::new();
    let mut start = 0;
    let mut total = 0u64;
    for (index, len) in module_lens.iter().enumerate() {
        // 溢出的和必然超限，不能饱和到恰好等于 max_len。
        total = match total.checked_add(*len) {
            Some(sum) if index == start || sum <= max_len => sum,
            _ => {
                packs.push(start..index);
                start = index;
                *len
            }
        };
    }
    if start < module_lens.len() {
        packs.push(start..module_lens.len());
    }
    packs
}
