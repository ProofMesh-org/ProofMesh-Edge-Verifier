//! 空间预留、LRU 淘汰与容量收缩。

use std::fs;

use blake3::Hash;

use super::{has_other_links, remove, Inner, LocalStore, State, StoreError};

impl Inner {
    /// 淘汰到 `used <= target`：先删不活动的半成品，再按最久未用惰性检查并删除未固定对象。
    /// 仅对最旧的候选对象调用 `lstat`，达到所需空间即停，避免 O(N) 全表 syscall 阻塞全局锁。
    /// 若首轮 `remove()` 遭遇个别映射锁失败，会沿 `lru_order` 继续向后扫描直至达标或耗尽。
    /// 在用对象本身就超过 `target` 时返回 false，且不删除任何东西。
    pub(super) fn evict(&self, state: &mut State, target: u64) -> bool {
        if state.used <= target {
            return true;
        }
        let needed = state.used - target;
        let mut collected: u64 = 0;
        let mut victims: Vec<(bool, Hash, u64)> = Vec::new();
        let mut cursor: Option<(u64, [u8; 32])> = None;
        for (hash, partial) in &state.partials {
            if !partial.active {
                victims.push((false, *hash, partial.len));
                collected = collected.saturating_add(partial.len);
                if collected >= needed {
                    break;
                }
            }
        }
        if collected < needed {
            for &entry in &state.lru_order {
                cursor = Some(entry);
                let hash = Hash::from_bytes(entry.1);
                let Some(object) = state.objects.get(&hash) else {
                    continue;
                };
                if object.pins > 0 {
                    continue;
                }
                // 仍被工作区硬链接的文件删掉也不释放空间；仅对实际候选对象做 lstat。
                let linked = fs::symlink_metadata(self.object_path(&hash))
                    .is_ok_and(|m| has_other_links(&m));
                if !linked {
                    victims.push((true, hash, object.stamp.len));
                    collected = collected.saturating_add(object.stamp.len);
                    if collected >= needed {
                        break;
                    }
                }
            }
        }
        if collected < needed {
            return false;
        }
        let mut failed_partials: Vec<Hash> = Vec::new();
        for (is_object, hash, len) in victims {
            if state.used <= target {
                break;
            }
            // 删除失败通常是文件正被映射，视为在用。
            if is_object {
                if remove(&self.object_path(&hash)).is_ok() {
                    state.forget(&hash);
                }
            } else if remove(&self.partial_path(&hash)).is_ok() {
                state.partials.remove(&hash);
                state.used -= len;
            } else {
                failed_partials.push(hash);
            }
        }
        if state.used <= target {
            return true;
        }
        // 首轮存在删除失败（如 Windows 文件映射锁）：续扫剩余不活动半成品与 lru_order。
        let extra_partials: Vec<(Hash, u64)> = state
            .partials
            .iter()
            .filter(|(h, p)| !p.active && !failed_partials.contains(h))
            .map(|(h, p)| (*h, p.len))
            .collect();
        for (hash, len) in extra_partials {
            if state.used <= target {
                return true;
            }
            if remove(&self.partial_path(&hash)).is_ok() {
                state.partials.remove(&hash);
                state.used -= len;
            }
        }
        self.evict_lru_after(state, target, cursor);
        state.used <= target
    }

    /// 从 `cursor` 之后按 LRU 顺序尽力删除未固定且无硬链接对象，直到 `used <= target` 或耗尽。
    fn evict_lru_after(&self, state: &mut State, target: u64, mut cursor: Option<(u64, [u8; 32])>) {
        while state.used > target {
            let next = match cursor {
                Some(after) => state
                    .lru_order
                    .range((std::ops::Bound::Excluded(after), std::ops::Bound::Unbounded))
                    .copied()
                    .find(|&(_, raw_hash)| {
                        let hash = Hash::from_bytes(raw_hash);
                        state.objects.get(&hash).is_some_and(|o| o.pins == 0)
                    }),
                None => state.lru_order.iter().copied().find(|&(_, raw_hash)| {
                    let hash = Hash::from_bytes(raw_hash);
                    state.objects.get(&hash).is_some_and(|o| o.pins == 0)
                }),
            };
            let Some(entry) = next else {
                break;
            };
            cursor = Some(entry);
            let hash = Hash::from_bytes(entry.1);
            let linked =
                fs::symlink_metadata(self.object_path(&hash)).is_ok_and(|m| has_other_links(&m));
            if !linked && remove(&self.object_path(&hash)).is_ok() {
                state.forget(&hash);
            }
        }
    }

    /// 尽力收缩到 `target`（不要求必定达标），按 LRU 惰性删除，避免 O(N) 全表 `lstat`。
    fn evict_best_effort(&self, state: &mut State, target: u64) {
        if state.used <= target {
            return;
        }
        let inactive_partials: Vec<(Hash, u64)> = state
            .partials
            .iter()
            .filter(|(_, p)| !p.active)
            .map(|(h, p)| (*h, p.len))
            .collect();
        for (hash, len) in inactive_partials {
            if state.used <= target {
                return;
            }
            if remove(&self.partial_path(&hash)).is_ok() {
                state.partials.remove(&hash);
                state.used -= len;
            }
        }
        self.evict_lru_after(state, target, None);
    }

    pub(super) fn reserve(&self, state: &mut State, len: u64) -> Result<(), StoreError> {
        let fits = state
            .capacity
            .checked_sub(len)
            .is_some_and(|target| self.evict(state, target));
        if !fits {
            return Err(StoreError::CapacityExceeded {
                needed: len,
                capacity: state.capacity,
                pinned: state.used,
            });
        }
        state.used += len;
        Ok(())
    }
}

impl LocalStore {
    /// 尽量收缩到 `target` 字节，返回收缩后的用量。在用对象与硬链接对象始终保留。
    pub fn shrink_to(&self, target: u64) -> u64 {
        let mut state = self.0.lock();
        self.0.evict_best_effort(&mut state, target);
        state.used
    }
}
