use std::ops::Range;

use blake3::Hash;

use super::{BaoError, VerifiedGroup, VerifiedRange, GROUP, GROUP_LEN};

impl<'a> VerifiedGroup<'a> {
    pub fn root(&self) -> Hash {
        self.root
    }

    pub fn offset(&self) -> u64 {
        self.offset
    }

    pub fn data(&self) -> &'a [u8] {
        self.data
    }
}

impl VerifiedRange {
    /// 从 `offset` 开始的空区间，之后只能用已校验的整组追加。
    pub fn empty(root: Hash, offset: u64) -> Self {
        Self {
            root,
            offset,
            data: Vec::new(),
        }
    }

    /// 追加紧接在末尾的一组；对象不同或不连续时拒绝。
    pub fn append(&mut self, group: &VerifiedGroup<'_>) -> Result<(), BaoError> {
        if group.root != self.root || group.offset != self.offset + self.data.len() as u64 {
            return Err(BaoError::BadRange);
        }
        self.data.extend_from_slice(group.data);
        Ok(())
    }

    pub fn root(&self) -> Hash {
        self.root
    }

    pub fn offset(&self) -> u64 {
        self.offset
    }

    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// Drops already-consumed verified prefix bytes strictly before `keep_from` in whole
    /// `GROUP_LEN` (16 KiB) increments. Preserves group alignment for `groups()` and
    /// `append()` continuity while cutting streaming unpack peak RAM by >10x.
    pub fn drop_verified_before(&mut self, keep_from: u64) {
        if keep_from <= self.offset {
            return;
        }
        let delta = keep_from - self.offset;
        let aligned_drop = (delta / GROUP) * GROUP;
        let drop_len = usize::try_from(aligned_drop)
            .unwrap_or(usize::MAX)
            .min(self.data.len());
        if drop_len > 0 {
            self.data.drain(..drop_len);
            self.offset += drop_len as u64;
        }
    }

    /// 逐组遍历，不重算哈希。
    pub fn groups(&self) -> impl Iterator<Item = VerifiedGroup<'_>> {
        // 数据只能由整组追加而来，offset 必在组边界上，按 GROUP_LEN 切分即为各组。
        (0u64..)
            .zip(self.data.chunks(GROUP_LEN))
            .map(|(index, data)| VerifiedGroup {
                root: self.root,
                offset: self.offset + index * GROUP,
                data,
            })
    }

    /// 按对象内的绝对偏移取子区间，未覆盖时返回 `None`。
    pub fn slice(&self, range: Range<u64>) -> Option<&[u8]> {
        let start = usize::try_from(range.start.checked_sub(self.offset)?).ok()?;
        let end = usize::try_from(range.end.checked_sub(self.offset)?).ok()?;
        self.data.get(start..end)
    }
}
