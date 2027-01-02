use std::collections::{BTreeMap, BTreeSet};

use thiserror::Error;

use super::{
    LibraryReservations, POOL_END, POOL_HOLE_END, POOL_HOLE_START, POOL_START, REGION_ALIGN,
};

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SlotError {
    /// Names are nonempty, printable and at most 1024 bytes.
    #[error("invalid group name {0:?}")]
    BadName(String),
    #[error("duplicate group {0:?}")]
    DuplicateName(String),
    /// The slot is misaligned, outside the pool, or overlaps another one.
    #[error("invalid or overlapping slot for {0:?}")]
    BadSlot(String),
    #[error("group {0:?} does not fit any slot")]
    GroupTooLarge(String),
    #[error("address pool exhausted at {0:?}")]
    PoolExhausted(String),
    /// Line 0 means the table as a whole is not in canonical form.
    #[error("invalid slot table, line {line}")]
    BadTable { line: usize },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Slot {
    pub base: u64,
    /// Power of two; `base` is a multiple of it.
    pub size: u64,
}

/// Free blocks by size. Block bases are multiples of their size.
struct Buddy(BTreeMap<u64, BTreeSet<u64>>);

impl Buddy {
    fn excluding(libraries: &LibraryReservations) -> Self {
        let mut free = Self(BTreeMap::new());
        for (mut base, end) in [(POOL_START, POOL_HOLE_START), (POOL_HOLE_END, POOL_END)] {
            for &(lo, hi) in &libraries.ranges {
                if lo >= end {
                    break;
                }
                free.insert_gap(base, lo);
                base = base.max(hi);
            }
            free.insert_gap(base, end);
        }
        free
    }

    fn insert_gap(&mut self, mut base: u64, end: u64) {
        while base < end {
            let mut size = 1 << base.trailing_zeros();
            while size > end - base {
                size /= 2;
            }
            self.insert(base, size);
            base += size;
        }
    }

    fn insert(&mut self, base: u64, size: u64) {
        self.0.entry(size).or_default().insert(base);
    }

    /// Splits the free block `[base, base + size)` around `slot`.
    fn carve(&mut self, mut base: u64, mut size: u64, slot: Slot) {
        if let Some(blocks) = self.0.get_mut(&size) {
            blocks.remove(&base);
        }
        while size > slot.size {
            size /= 2;
            if slot.base >= base + size {
                self.insert(base, size);
                base += size;
            } else {
                self.insert(base + size, size);
            }
        }
    }

    /// Takes exactly `slot`; false if any of it is not free.
    fn take(&mut self, slot: Slot) -> bool {
        let found = self.0.range(slot.size..).find_map(|(size, blocks)| {
            let base = slot.base & !(size - 1);
            blocks.contains(&base).then_some((base, *size))
        });
        if let Some((base, size)) = found {
            self.carve(base, size, slot);
        }
        found.is_some()
    }

    /// Takes the lowest block of the smallest sufficient size.
    fn allocate(&mut self, size: u64) -> Option<Slot> {
        let (block, base) = self
            .0
            .range(size..)
            .find_map(|(block, bases)| Some((*block, *bases.first()?)))?;
        let slot = Slot { base, size };
        self.carve(base, block, slot);
        Some(slot)
    }
}

/// Deterministic map from group name to address slot.
///
/// Persist it with each base pack and pass it to the next [`SlotTable::plan`] call: that is what
/// keeps unchanged modules at their addresses when others are added, removed or grow.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SlotTable(pub(super) BTreeMap<String, Slot>);

pub(super) const TABLE_MAGIC: &str = "pmev-slots-v1";

impl SlotTable {
    pub fn get(&self, name: &str) -> Option<Slot> {
        self.0.get(name).copied()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, Slot)> {
        self.0.iter().map(|(name, slot)| (name.as_str(), *slot))
    }

    /// Assigns a slot to every `(name, span)`. The result does not depend on input order.
    ///
    /// A group keeps its previous slot while it fits. New and outgrown groups get
    /// `next_power_of_two(2 * span)` bytes, at least 64 KiB. Absent groups release their slot.
    pub fn plan(
        previous: &SlotTable,
        groups: impl IntoIterator<Item = (String, u64)>,
    ) -> Result<SlotTable, SlotError> {
        Self::plan_with_reserved(previous, &[], groups)
    }

    /// Like [`Self::plan`], while keeping every slot in `reserved` occupied in the address pool.
    ///
    /// Use this when relocating an extension pack alongside already-published base or sibling
    /// packs: reserved slots are blocked in the buddy allocator and are omitted from the returned
    /// table. Rejects overlapping reserved slots, group names that collide with a reserved group,
    /// and any `previous` slot that overlaps a reserved slot.
    pub fn plan_with_reserved(
        previous: &SlotTable,
        reserved: &[&SlotTable],
        groups: impl IntoIterator<Item = (String, u64)>,
    ) -> Result<SlotTable, SlotError> {
        Self::plan_with_libraries(previous, reserved, &LibraryReservations::default(), groups)
    }

    /// Leave fixed toolchain regions free of pack data. A conflicting old slot
    /// in the pack being rebuilt can move. Published sibling slots cannot.
    pub fn plan_with_libraries(
        previous: &SlotTable,
        reserved: &[&SlotTable],
        libraries: &LibraryReservations,
        groups: impl IntoIterator<Item = (String, u64)>,
    ) -> Result<SlotTable, SlotError> {
        let mut spans = BTreeMap::new();
        for (name, span) in groups {
            check_name(&name)?;
            if spans.insert(name.clone(), span).is_some() {
                return Err(SlotError::DuplicateName(name));
            }
        }
        let mut free = Buddy::excluding(libraries);
        let mut reserved_names = BTreeSet::new();
        let mut pinned_ranges = BTreeMap::new();
        for table in reserved {
            for (name, slot) in table.iter() {
                if !reserved_names.insert(name) || spans.contains_key(name) {
                    return Err(SlotError::DuplicateName(name.to_owned()));
                }
                if !free.take(slot) {
                    return Err(SlotError::BadSlot(name.to_owned()));
                }
                pinned_ranges.insert(slot.base, slot.base + slot.size);
            }
        }
        let mut slots = BTreeMap::new();
        let mut pending = Vec::new();
        for (name, span) in spans {
            if let Some(slot) = previous.get(&name).filter(|slot| span <= slot.size) {
                if free.take(slot) {
                    slots.insert(name, slot);
                    continue;
                }
                // Only a toolchain conflict can displace a previous slot.
                // An overlap with a pinned pack remains an error, even if both occur.
                let end = slot.base + slot.size;
                if !libraries.overlaps(slot.base, end)
                    || pinned_ranges
                        .range(..end)
                        .next_back()
                        .is_some_and(|(_, hi)| *hi > slot.base)
                {
                    return Err(SlotError::BadSlot(name));
                }
            }
            let size = span
                .checked_mul(2)
                .and_then(u64::checked_next_power_of_two)
                .filter(|size| *size <= POOL_END - POOL_START)
                .ok_or_else(|| SlotError::GroupTooLarge(name.clone()))?;
            pending.push((size.max(REGION_ALIGN), name));
        }
        // Large blocks first avoids fragmentation; names break ties.
        pending.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        for (size, name) in pending {
            match free.allocate(size) {
                Some(slot) => slots.insert(name, slot),
                None => return Err(SlotError::PoolExhausted(name)),
            };
        }
        Ok(SlotTable(slots))
    }

    /// One `base size name` line per group, in name order.
    pub fn to_text(&self) -> String {
        let mut text = format!("{TABLE_MAGIC}\n");
        for (name, slot) in &self.0 {
            text.push_str(&format!("{:x} {:x} {name}\n", slot.base, slot.size));
        }
        text
    }

    /// Parses [`SlotTable::to_text`] output, rejecting any non-canonical or overlapping table.
    pub fn from_text(text: &str) -> Result<SlotTable, SlotError> {
        let mut slots = BTreeMap::new();
        let mut free = Buddy::excluding(&LibraryReservations::default());
        for (index, line) in text.lines().enumerate() {
            let line_error = SlotError::BadTable { line: index + 1 };
            if index == 0 {
                if line != TABLE_MAGIC {
                    return Err(line_error);
                }
                continue;
            }
            let mut fields = line.splitn(3, ' ');
            let mut number = || u64::from_str_radix(fields.next()?, 16).ok();
            let (Some(base), Some(size)) = (number(), number()) else {
                return Err(line_error);
            };
            let name = fields.next().ok_or(line_error)?.to_owned();
            check_name(&name)?;
            let slot = Slot { base, size };
            if !size.is_power_of_two()
                || size < REGION_ALIGN
                || !base.is_multiple_of(size)
                || !free.take(slot)
            {
                return Err(SlotError::BadSlot(name));
            }
            if slots.insert(name.clone(), slot).is_some() {
                return Err(SlotError::DuplicateName(name));
            }
        }
        let table = SlotTable(slots);
        if table.to_text() != text {
            return Err(SlotError::BadTable { line: 0 });
        }
        Ok(table)
    }
}

fn check_name(name: &str) -> Result<(), SlotError> {
    if name.is_empty() || name.len() > 1024 || name.chars().any(char::is_control) {
        return Err(SlotError::BadName(name.chars().take(64).collect()));
    }
    Ok(())
}
