//! 按解压配额从已校验区间提取文件和存储组。

use std::io;

use blake3::Hash;

use super::{
    header_base_addr, oleanz_dep_order, Codec, Dictionary, FileEntry, FileKind, Malformed,
    PackError, Unpacker, UnpackerLimits, VerifiedManifest, MAX_FILE_LEN, MAX_GROUP_RAW_LEN,
};
use crate::bao_verify::VerifiedRange;

impl Default for UnpackerLimits {
    fn default() -> Self {
        Self {
            max_file_len: MAX_FILE_LEN,
            max_group_raw_len: MAX_GROUP_RAW_LEN,
            max_zstd_window_log: crate::oleanz::MAX_ZSTD_WINDOW_LOG,
            max_inflight_raw_bytes: crate::inflight_gate::DEFAULT_MAX_INFLIGHT_RAW_BYTES,
        }
    }
}

impl UnpackerLimits {
    fn add_member(&self, group_raw: u64, raw_len: u64) -> Result<u64, PackError> {
        if raw_len == 0 || raw_len > MAX_FILE_LEN {
            return Err(Malformed("bad file length"));
        }
        if raw_len > self.max_file_len {
            return Err(PackError::LimitExceeded("file exceeds unpacker limit"));
        }
        group_raw
            .checked_add(raw_len)
            .filter(|&n| n <= self.max_group_raw_len.min(MAX_GROUP_RAW_LEN))
            .ok_or(PackError::LimitExceeded("group exceeds unpacker limit"))
    }

    /// 4–6 GiB 低内存边缘节点推荐配额：限制单文件 256 MiB / 单组 256 MiB / 并发在途 128 MiB，
    /// 防止 2x–3.4x 解压尖峰 OOM。
    pub const fn constrained_edge() -> Self {
        Self {
            max_file_len: 256 * 1024 * 1024,
            max_group_raw_len: MAX_GROUP_RAW_LEN,
            max_zstd_window_log: crate::oleanz::MAX_ZSTD_WINDOW_LOG,
            max_inflight_raw_bytes: crate::inflight_gate::CONSTRAINED_EDGE_MAX_INFLIGHT_RAW_BYTES,
        }
    }
}

impl Unpacker {
    pub fn new(
        manifest: &VerifiedManifest,
        dictionary: Option<&Dictionary>,
    ) -> Result<Self, PackError> {
        Self::with_limits(manifest, dictionary, UnpackerLimits::default())
    }

    pub fn with_limits(
        manifest: &VerifiedManifest,
        dictionary: Option<&Dictionary>,
        limits: UnpackerLimits,
    ) -> Result<Self, PackError> {
        if manifest.dictionary.map(|d| d.hash) != dictionary.map(|d| d.hash) {
            return Err(PackError::WrongDictionary);
        }
        Self::from_root_with_limits(manifest.lcas_root, dictionary, limits)
    }

    pub(crate) fn from_root_with_limits(
        lcas_root: Hash,
        dictionary: Option<&Dictionary>,
        limits: UnpackerLimits,
    ) -> Result<Self, PackError> {
        Ok(Self {
            lcas_root,
            limits,
            dictionary: dictionary
                .map(|d| zstd::dict::DecoderDictionary::try_copy(&d.bytes))
                .transpose()
                .map_err(PackError::Zstd)?,
        })
    }

    /// 解包 [`super::ModuleEntry::storage_groups`] 返回的整个存储组（1..=3 个文件）。
    ///
    /// - 对单文件编码（`Raw`/`Zstd`/`ZstdDictionary`）直接还原单个文件；
    /// - 对 `OleanzS11`/`OleanzS4` 领队组帧，先依据签名清单校验每个成员的 `raw_len` 配额，
    ///   按依赖序解码 `PMOZ\x01`，再对**每一个输出成员**分别核对精确长度与 BLAKE3 哈希。
    pub fn extract_group(
        &mut self,
        group: &[FileEntry],
        range: &VerifiedRange,
    ) -> Result<Vec<Vec<u8>>, PackError> {
        let Some(leader) = group.first() else {
            return Err(Malformed("empty storage group"));
        };
        if !leader.codec.is_oleanz_leader() {
            if group.len() != 1 {
                return Err(Malformed("non-oleanz group must contain one file"));
            }
            return Ok(vec![self.extract(leader, range)?]);
        }
        if range.root() != self.lcas_root {
            return Err(PackError::Mismatch("bao_root"));
        }
        if group.len() > crate::oleanz::MAX_GROUP_SEGS
            || !group.windows(2).all(|w| w[0].kind < w[1].kind)
        {
            return Err(Malformed("bad oleanz group size or order"));
        }
        let family = leader.kind.family();
        let mut group_raw = 0u64;
        for (pos, entry) in group.iter().enumerate() {
            if pos > 0
                && (entry.codec != Codec::OleanzGroupMember
                    || entry.kind.family() != family
                    || entry.offset != leader.offset
                    || entry.stored_len != 0)
            {
                return Err(Malformed("bad oleanz group member layout"));
            }
            group_raw = self.limits.add_member(group_raw, entry.raw_len)?;
        }
        let stored = range
            .slice(leader.stored_range())
            .ok_or(PackError::NotCovered)?;
        let kinds: Vec<FileKind> = group.iter().map(|f| f.kind).collect();
        let order = oleanz_dep_order(&kinds);
        let expected_lens: Vec<u64> = order.iter().map(|&i| group[i].raw_len).collect();
        let mode = leader.codec.oleanz_mode();
        let decoded_dep = crate::oleanz::decompress_group(
            stored,
            mode,
            Some(&expected_lens),
            &[],
            crate::oleanz::DecodeLimits {
                max_segment_bytes: self.limits.max_file_len,
                max_group_bytes: self.limits.max_group_raw_len,
                max_window_log: self.limits.max_zstd_window_log,
            },
        )?;
        let mut outputs: Vec<Option<Vec<u8>>> = (0..group.len()).map(|_| None).collect();
        for (dep_pos, bytes) in decoded_dep.into_iter().enumerate() {
            outputs[order[dep_pos]] = Some(bytes);
        }
        let mut result = Vec::with_capacity(group.len());
        for (entry, maybe_bytes) in group.iter().zip(outputs) {
            let data = maybe_bytes.ok_or(PackError::ContentMismatch)?;
            if data.len() as u64 != entry.raw_len
                || header_base_addr(&data) != Some(entry.target_base_addr)
                || blake3::hash(&data) != entry.hash
            {
                return Err(PackError::ContentMismatch);
            }
            result.push(data);
        }
        Ok(result)
    }

    /// 输出缓冲区以清单中的 `raw_len` 为上限，返回前再核对内容哈希。
    pub fn extract(
        &mut self,
        file: &FileEntry,
        range: &VerifiedRange,
    ) -> Result<Vec<u8>, PackError> {
        if file.codec == Codec::OleanzGroupMember {
            return Err(Malformed(
                "oleanz group member must be extracted via extract_group",
            ));
        }
        if file.codec.is_oleanz_leader() {
            return self
                .extract_group(std::slice::from_ref(file), range)?
                .pop()
                .ok_or(Malformed("single-file oleanz group yielded empty output"));
        }
        if range.root() != self.lcas_root {
            return Err(PackError::Mismatch("bao_root"));
        }
        let stored = range
            .slice(file.stored_range())
            .ok_or(PackError::NotCovered)?;
        let capacity = self.limits.add_member(0, file.raw_len)? as usize;
        let data = match file.codec {
            Codec::Raw if stored.len() == capacity => stored.to_vec(),
            Codec::Raw => return Err(PackError::ContentMismatch),
            Codec::Zstd | Codec::ZstdDictionary => {
                let dictionary = if file.codec == Codec::ZstdDictionary {
                    Some(self.dictionary.as_ref().ok_or(PackError::WrongDictionary)?)
                } else {
                    None
                };
                let bytes = crate::oleanz::decode_zstd_frame(
                    stored,
                    capacity,
                    self.limits.max_zstd_window_log,
                    dictionary,
                )
                .map_err(PackError::Zstd)?;
                if bytes.len() > capacity {
                    return Err(PackError::Zstd(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "zstd frame exceeds signed length",
                    )));
                }
                bytes
            }
            Codec::OleanzS11 | Codec::OleanzS4 | Codec::OleanzGroupMember => unreachable!(),
        };
        if data.len() != capacity
            || header_base_addr(&data) != Some(file.target_base_addr)
            || blake3::hash(&data) != file.hash
        {
            return Err(PackError::ContentMismatch);
        }
        Ok(data)
    }
}
