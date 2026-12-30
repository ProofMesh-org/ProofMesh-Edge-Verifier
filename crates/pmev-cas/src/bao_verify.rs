//! BLAKE3 bao 校验，chunk group 为 16 KiB。
//!
//! `.obao` 与 `bao-tree` 的前序 outboard（`BlockSize::from_chunk_log(4)`）逐字节一致，
//! 根哈希就是整个对象的普通 BLAKE3。解析 `.obao` 时先验完全部内部节点，之后每组只需比较一次
//! 哈希。[`VerifiedGroup`] 与 [`VerifiedRange`] 只能由校验成功产生，落盘和解包接口只收这两种类型。

use std::io;

use blake3::hazmat::ChainingValue;
use blake3::Hash;

mod outboard;
mod stream;
mod verified;

#[cfg(test)]
mod tests;

pub const GROUP_LEN: usize = 16 * 1024;
const GROUP: u64 = GROUP_LEN as u64;
/// 单个对象上限，同时把 `.obao` 限制在 16 MiB 以内。
pub const MAX_OBJECT_LEN: u64 = 4 * 1024 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum BaoError {
    #[error("object length {0} is zero or above the supported maximum")]
    ObjectLength(u64),
    #[error("outboard is {actual} bytes, expected {expected}")]
    OutboardLength { expected: u64, actual: u64 },
    #[error("outboard node does not match the root hash")]
    OutboardMismatch,
    #[error("chunk group at offset {offset} does not match the root hash")]
    GroupMismatch { offset: u64 },
    #[error("range is empty, unaligned or outside the object")]
    BadRange,
    #[error("stream ended at offset {verified}, expected {expected}")]
    Truncated { verified: u64, expected: u64 },
    #[error("stream continues past the requested range")]
    TrailingData,
    #[error("verifier already failed")]
    Poisoned,
    #[error("writing verified data failed: {0}")]
    Sink(#[source] io::Error),
}

/// 已经对根哈希验证过的哈希树，只保留每组的链值。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outboard {
    root: Hash,
    len: u64,
    /// 只有一组时存的是根哈希本身。
    leaves: Vec<ChainingValue>,
}

/// 一组已通过校验的字节。
#[derive(Clone, Copy, Debug)]
pub struct VerifiedGroup<'a> {
    root: Hash,
    offset: u64,
    data: &'a [u8],
}

/// 一段已通过校验的连续字节。
#[derive(Clone, Debug)]
pub struct VerifiedRange {
    root: Hash,
    offset: u64,
    data: Vec<u8>,
}

/// 流式校验器：输入可以任意切分，`sink` 只会按顺序收到通过校验的整组。
pub struct StreamVerifier<'a> {
    outboard: &'a Outboard,
    position: u64,
    end: u64,
    pending: Vec<u8>,
    failed: bool,
}
