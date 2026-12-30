use std::fs;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

use super::files::open_regular_nofollow;

/// 105 字节 `.olean` v2 二进制 `isModule` 批量探测结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportProbeVerdict {
    /// 头内全部导入模块均已在磁盘定位且 `isModule == 0x01`（兼容已剥离 `.olean.private` 的 1-part 包）。
    AllModule,
    /// 至少一个导入模块为 Classic (`0x00`) 或畸形/截断/符号链接 `.olean`（fail-closed 拒开 T1）。
    HasClassicOrInvalid,
    /// 至少一个导入模块在搜索路径中未找到实体 `.olean`（如单元测试假工具链），交由保守规则兜底。
    Unresolved,
}

/// 零依赖 O(1) 105 字节 `.olean` v2 二进制 `ModuleData.isModule` 探针。
///
/// 通过读取 96 字节头部 + `seek(root_off)` 读 8 字节紧凑根对象头 + `seek(scalar_off)` 读 1 字节
/// 标量标志（`0x00 = Classic`, `0x01 = module`），即便 1-part 包已删除 `.olean.private` 也能在
/// 微秒级 100% 精准识别；对截断、非 v2 魔数、越界指针、符号链接或非法布尔值严格 fail-closed 返回 `Err`。
pub fn probe_olean_is_module(path: &Path) -> io::Result<bool> {
    let invalid = |msg: &'static str| io::Error::new(io::ErrorKind::InvalidData, msg);
    let mut file = open_regular_nofollow(path)?;
    let file_len = file.metadata()?.len();
    if file_len < 112 {
        return Err(invalid("olean shorter than 112-byte minimum header"));
    }
    let mut hdr = [0u8; 96];
    file.read_exact(&mut hdr)?;
    if &hdr[0..5] != b"olean" || hdr[5] != 2 {
        return Err(invalid("not a Lean 4 olean v2 artifact"));
    }
    let base_addr = u64::from_le_bytes(hdr[80..88].try_into().map_err(|_| invalid("base_addr"))?);
    let root_ptr = u64::from_le_bytes(hdr[88..96].try_into().map_err(|_| invalid("root_ptr"))?);
    let root_off = root_ptr
        .checked_sub(base_addr)
        .ok_or_else(|| invalid("root_ptr precedes base_addr"))?;
    if root_off < 88 || root_off.checked_add(16).is_none_or(|end| end > file_len) {
        return Err(invalid("compacted root offset out of bounds"));
    }
    file.seek(SeekFrom::Start(root_off))?;
    let mut obj_hdr = [0u8; 8];
    file.read_exact(&mut obj_hdr)?;
    let rc = u32::from_le_bytes(obj_hdr[0..4].try_into().map_err(|_| invalid("rc"))?);
    let num_objs = u64::from(obj_hdr[6]);
    let tag = obj_hdr[7];
    // Lean 4.36.0 紧凑区 `ModuleData` 构造子：rc == 0, tag == 0, num_objs ∈ [5, 10]。
    if rc != 0 || tag != 0 || !(5..=10).contains(&num_objs) {
        return Err(invalid("unexpected compacted ModuleData header"));
    }
    let scalar_off = root_off
        .checked_add(8)
        .and_then(|o| o.checked_add(num_objs.checked_mul(8)?))
        .ok_or_else(|| invalid("scalar offset overflow"))?;
    if scalar_off.checked_add(1).is_none_or(|end| end > file_len) {
        return Err(invalid("isModule scalar offset out of bounds"));
    }
    file.seek(SeekFrom::Start(scalar_off))?;
    let mut flag = [0u8; 1];
    file.read_exact(&mut flag)?;
    match flag[0] {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(invalid("invalid ModuleData.isModule flag byte")),
    }
}

/// 按 `LEAN_PATH` 优先级目录逐一探测 `header_text` 实际导入的全部 `.olean` 是否均为 `module`。
pub fn probe_header_imports_are_module(
    search_roots: &[&Path],
    header_text: &str,
) -> ImportProbeVerdict {
    let mut count = 0usize;
    let mut any_unresolved = false;
    for line in header_text.lines() {
        if line == "module" {
            continue;
        }
        let Some(module) = line.split_whitespace().last() else {
            return ImportProbeVerdict::HasClassicOrInvalid;
        };
        count += 1;
        let rel = format!("{}.olean", module.replace('.', "/"));
        let located = search_roots
            .iter()
            .map(|root| root.join(&rel))
            .find(|candidate| fs::symlink_metadata(candidate).is_ok());
        match located {
            Some(path) => match probe_olean_is_module(&path) {
                Ok(true) => {}
                Ok(false) | Err(_) => return ImportProbeVerdict::HasClassicOrInvalid,
            },
            None => any_unresolved = true,
        }
    }
    if count == 0 {
        ImportProbeVerdict::HasClassicOrInvalid
    } else if any_unresolved {
        ImportProbeVerdict::Unresolved
    } else {
        ImportProbeVerdict::AllModule
    }
}
