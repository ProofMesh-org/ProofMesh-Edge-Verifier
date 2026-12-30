use std::ops::Range;

use blake3::hazmat::{
    merge_subtrees_non_root, merge_subtrees_root, ChainingValue, HasherExt, Mode,
};
use blake3::{Hash, Hasher};

use super::{
    BaoError, Outboard, StreamVerifier, VerifiedGroup, VerifiedRange, GROUP, GROUP_LEN,
    MAX_OBJECT_LEN,
};

const NODE_LEN: usize = 64;

fn group_count(len: u64) -> Result<u64, BaoError> {
    if len == 0 || len > MAX_OBJECT_LEN {
        return Err(BaoError::ObjectLength(len));
    }
    Ok(len.div_ceil(GROUP))
}

/// 严格小于 `count` 的最大二次幂，`count >= 2`。
fn left_groups(count: usize) -> usize {
    count.next_power_of_two() / 2
}

fn merge(node: &[u8; NODE_LEN], is_root: bool) -> ChainingValue {
    let (left, right) = split_node(node);
    if is_root {
        *merge_subtrees_root(&left, &right, Mode::Hash).as_bytes()
    } else {
        merge_subtrees_non_root(&left, &right, Mode::Hash)
    }
}

fn split_node(node: &[u8; NODE_LEN]) -> (ChainingValue, ChainingValue) {
    let mut left = [0; 32];
    let mut right = [0; 32];
    left.copy_from_slice(&node[..32]);
    right.copy_from_slice(&node[32..]);
    (left, right)
}

/// 按前序写出内部节点并返回子树哈希。
fn write_tree(leaves: &[ChainingValue], is_root: bool, out: &mut Vec<u8>) -> ChainingValue {
    if let [leaf] = leaves {
        return *leaf;
    }
    let at = out.len();
    out.extend_from_slice(&[0; NODE_LEN]);
    let (left, right) = leaves.split_at(left_groups(leaves.len()));
    let mut node = [0; NODE_LEN];
    node[..32].copy_from_slice(&write_tree(left, false, out));
    node[32..].copy_from_slice(&write_tree(right, false, out));
    out[at..at + NODE_LEN].copy_from_slice(&node);
    merge(&node, is_root)
}

/// 前序读取内部节点，逐个对照父节点给出的哈希。递归深度不超过 log2(组数)。
fn read_tree(
    nodes: &mut std::slice::Iter<'_, [u8; NODE_LEN]>,
    expected: ChainingValue,
    is_root: bool,
    count: usize,
    leaves: &mut Vec<ChainingValue>,
) -> Result<(), BaoError> {
    if count == 1 {
        leaves.push(expected);
        return Ok(());
    }
    let node = nodes.next().ok_or(BaoError::OutboardMismatch)?;
    if merge(node, is_root) != expected {
        return Err(BaoError::OutboardMismatch);
    }
    let (left, right) = split_node(node);
    let left_count = left_groups(count);
    read_tree(nodes, left, false, left_count, leaves)?;
    read_tree(nodes, right, false, count - left_count, leaves)
}

impl Outboard {
    /// 发布端：为完整数据建树。
    pub fn create(data: &[u8]) -> Result<Self, BaoError> {
        let len = data.len() as u64;
        let count = group_count(len)?;
        let leaves: Vec<ChainingValue> = if count == 1 {
            vec![*blake3::hash(data).as_bytes()]
        } else {
            data.chunks(GROUP_LEN)
                .zip(0u64..)
                .map(|(group, index)| group_cv(index, group))
                .collect()
        };
        let root = Hash::from_bytes(write_tree(&leaves, true, &mut Vec::new()));
        Ok(Self { root, len, leaves })
    }

    /// `.obao` 的确切长度，用来限制下载大小。
    pub fn encoded_len(object_len: u64) -> Result<u64, BaoError> {
        Ok((group_count(object_len)? - 1) * NODE_LEN as u64)
    }

    /// 解析不可信的 `.obao`。`root` 与 `len` 必须来自签名清单或中心派单。
    pub fn parse(root: Hash, len: u64, encoded: &[u8]) -> Result<Self, BaoError> {
        let expected = Self::encoded_len(len)?;
        let actual = encoded.len() as u64;
        if expected != actual {
            return Err(BaoError::OutboardLength { expected, actual });
        }
        let count = encoded.len() / NODE_LEN + 1;
        let mut leaves = Vec::with_capacity(count);
        let mut nodes = encoded.as_chunks().0.iter();
        read_tree(&mut nodes, *root.as_bytes(), true, count, &mut leaves)?;
        Ok(Self { root, len, leaves })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity((self.leaves.len() - 1) * NODE_LEN);
        write_tree(&self.leaves, true, &mut out);
        out
    }

    pub fn root(&self) -> Hash {
        self.root
    }

    pub fn object_len(&self) -> u64 {
        self.len
    }

    /// 扩展到完整的组边界。空区间或越界返回错误。
    pub fn align(&self, range: Range<u64>) -> Result<Range<u64>, BaoError> {
        if range.start >= range.end || range.end > self.len {
            return Err(BaoError::BadRange);
        }
        let start = range.start / GROUP * GROUP;
        let end = (range.end.div_ceil(GROUP) * GROUP).min(self.len);
        Ok(start..end)
    }

    /// 校验从 `offset` 开始的一整组。
    pub fn verify_group<'a>(
        &self,
        offset: u64,
        data: &'a [u8],
    ) -> Result<VerifiedGroup<'a>, BaoError> {
        if !offset.is_multiple_of(GROUP) || offset >= self.len {
            return Err(BaoError::BadRange);
        }
        let index = offset / GROUP;
        let expected_len = (self.len - offset).min(GROUP);
        let leaf = usize::try_from(index)
            .ok()
            .and_then(|index| self.leaves.get(index))
            .ok_or(BaoError::BadRange)?;
        // 长度检查必须在 hazmat 调用之前：空输入或超长子树会使它 panic。
        let matches = data.len() as u64 == expected_len
            && if self.leaves.len() == 1 {
                blake3::hash(data) == self.root
            } else {
                group_cv(index, data) == *leaf
            };
        if !matches {
            return Err(BaoError::GroupMismatch { offset });
        }
        Ok(VerifiedGroup {
            root: self.root,
            offset,
            data,
        })
    }

    /// 校验一段已在内存中的数据，起止必须落在组边界上。
    pub fn verify_range(&self, offset: u64, data: Vec<u8>) -> Result<VerifiedRange, BaoError> {
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or(BaoError::BadRange)?;
        let mut verifier = StreamVerifier::new(self, offset..end)?;
        verifier.push(&data, &mut |_| Ok(()))?;
        verifier.finish()?;
        Ok(VerifiedRange {
            root: self.root,
            offset,
            data,
        })
    }
}

fn group_cv(index: u64, data: &[u8]) -> ChainingValue {
    Hasher::new()
        .set_input_offset(index * GROUP)
        .update(data)
        .finalize_non_root()
}
