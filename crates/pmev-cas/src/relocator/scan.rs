use super::{
    parse_header, u64_at, GroupInfo, OleanError, ADDRESS_LIMIT, FIRST_OBJECT, FLAG_GMP, HEADER_LEN,
    MAX_PARTS, MAX_PART_BYTES, REGION_ALIGN, TAG_ARRAY, TAG_CLOSURE, TAG_MAX_CTOR, TAG_MPZ,
    TAG_PROMISE, TAG_REF, TAG_SCALAR_ARRAY, TAG_STRING, TAG_TASK, TAG_THUNK,
};

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    let raw = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(raw.try_into().ok()?))
}

fn align_up(value: u64) -> Option<u64> {
    Some(value.checked_add(REGION_ALIGN - 1)? & !(REGION_ALIGN - 1))
}

/// Object starts already scanned in one part, one bit per 8-byte word.
struct Part {
    base: u64,
    len: u64,
    starts: Vec<u64>,
}

impl Part {
    fn mark(&mut self, offset: usize) {
        self.starts[offset / 512] |= 1 << (offset / 8 % 64);
    }

    fn is_start(&self, offset: u64) -> bool {
        offset.is_multiple_of(8)
            && usize::try_from(offset / 512)
                .ok()
                .and_then(|word| self.starts.get(word))
                .is_some_and(|bits| bits >> (offset / 8 % 64) & 1 == 1)
    }
}

struct Scan<'a, F> {
    parts: Vec<Part>,
    index: usize,
    bytes: &'a [u8],
    objects: u64,
    pointers: u64,
    on_pointer: F,
}

impl<F: FnMut(usize, usize, u64)> Scan<'_, F> {
    fn bad(&self, offset: usize, reason: &'static str) -> OleanError {
        OleanError::BadObject {
            part: self.index,
            offset,
            reason,
        }
    }

    /// Checks the object reference stored at `at` and reports it unless it is a boxed scalar.
    fn reference(&mut self, at: usize) -> Result<(), OleanError> {
        let part = self.index;
        let value = u64_at(self.bytes, at).ok_or(OleanError::Truncated { part })?;
        if value & 1 == 1 {
            return Ok(());
        }
        let valid = self
            .parts
            .iter()
            .rev()
            .find(|p| value >= p.base && value - p.base < p.len)
            .is_some_and(|p| p.is_start(value - p.base));
        if !valid {
            return Err(OleanError::BadPointer {
                part,
                offset: at,
                value,
            });
        }
        self.pointers += 1;
        (self.on_pointer)(part, at, value);
        Ok(())
    }

    fn null(&self, start: usize, at: usize) -> Result<(), OleanError> {
        match u64_at(self.bytes, at) {
            Some(0) => Ok(()),
            _ => Err(self.bad(start, "field must be null")),
        }
    }

    /// Checks one object and returns its unpadded size.
    fn object(&mut self, start: usize) -> Result<usize, OleanError> {
        let bytes = self.bytes;
        let header = u64_at(bytes, start).ok_or_else(|| self.bad(start, "truncated header"))?;
        let rc = header as u32;
        let small_size = usize::from((header >> 32) as u16);
        let other = (header >> 48) as u8;
        let tag = (header >> 56) as u8;
        if rc != 0 {
            return Err(self.bad(start, "reference count must be zero"));
        }
        let room = bytes.len() - start;
        let fits = |size: usize| {
            if size <= room {
                Ok(size)
            } else {
                Err(OleanError::BadObject {
                    part: self.index,
                    offset: start,
                    reason: "object exceeds file",
                })
            }
        };
        // Arrays and strings store their element count twice and `m_cs_sz = 1`.
        let big = |prefix: usize, width: usize| -> Result<(usize, usize), OleanError> {
            fits(prefix)?;
            let count = u64_at(bytes, start + 8);
            if small_size != 1 || count != u64_at(bytes, start + 16) {
                return Err(self.bad(start, "invalid size fields"));
            }
            let count = count.and_then(|n| usize::try_from(n).ok());
            let size = count.and_then(|n| n.checked_mul(width)?.checked_add(prefix));
            match (count, size) {
                (Some(count), Some(size)) => Ok((count, fits(size)?)),
                _ => Err(self.bad(start, "size overflow")),
            }
        };
        let fixed = |size: usize| {
            if small_size == size && other == 0 {
                fits(size)
            } else {
                Err(self.bad(start, "invalid fixed-size header"))
            }
        };
        match tag {
            0..=TAG_MAX_CTOR => {
                let fields = usize::from(other);
                if !small_size.is_multiple_of(8) || small_size < 8 + 8 * fields {
                    return Err(self.bad(start, "invalid constructor size"));
                }
                let size = fits(small_size)?;
                for i in 0..fields {
                    self.reference(start + 8 + 8 * i)?;
                }
                Ok(size)
            }
            TAG_ARRAY => {
                let (count, size) = big(24, 8)?;
                if other != 0 {
                    return Err(self.bad(start, "invalid array header"));
                }
                for i in 0..count {
                    self.reference(start + 24 + 8 * i)?;
                }
                Ok(size)
            }
            TAG_SCALAR_ARRAY => {
                if !matches!(other, 1 | 2 | 4 | 8) {
                    return Err(self.bad(start, "invalid scalar element size"));
                }
                Ok(big(24, usize::from(other))?.1)
            }
            TAG_STRING => {
                let (count, size) = big(32, 1)?;
                let text = &bytes[start + 32..start + size];
                if other != 0 || count == 0 || text[count - 1] != 0 {
                    return Err(self.bad(start, "string is not NUL terminated"));
                }
                let chars = std::str::from_utf8(&text[..count - 1])
                    .map_err(|_| self.bad(start, "string is not UTF-8"))?
                    .chars()
                    .count();
                if u64_at(bytes, start + 24) != u64::try_from(chars).ok() {
                    return Err(self.bad(start, "wrong string length"));
                }
                Ok(size)
            }
            TAG_MPZ => self.mpz(start, small_size, other),
            TAG_THUNK | TAG_TASK => {
                let size = fixed(24)?;
                self.null(start, start + 16)?;
                self.reference(start + 8)?;
                Ok(size)
            }
            TAG_REF | TAG_PROMISE => {
                let size = fixed(16)?;
                self.reference(start + 8)?;
                Ok(size)
            }
            TAG_CLOSURE => Err(self.bad(start, "closures are not allowed")),
            _ => Err(self.bad(start, "unknown tag")),
        }
    }

    fn mpz(&mut self, start: usize, small_size: usize, other: u8) -> Result<usize, OleanError> {
        let bytes = self.bytes;
        let (pointer_at, prefix, width, digits) = if bytes[6] & FLAG_GMP != 0 {
            // `__mpz_struct`: alloc, signed size, limb pointer.
            let alloc = u32_at(bytes, start + 8);
            let size = u32_at(bytes, start + 12).map(|n| (n as i32).unsigned_abs());
            if alloc != size {
                return Err(self.bad(start, "invalid GMP size fields"));
            }
            (16, 24, 8, size.map(u64::from))
        } else {
            if u64_at(bytes, start + 8).is_none_or(|sign| sign > 1) {
                return Err(self.bad(start, "invalid sign field"));
            }
            (24, 32, 4, u64_at(bytes, start + 16))
        };
        let size = digits
            .and_then(|n| usize::try_from(n).ok())
            .and_then(|n| n.checked_mul(width)?.checked_add(prefix))
            .filter(|size| *size <= bytes.len() - start)
            .ok_or_else(|| self.bad(start, "object exceeds file"))?;
        // `m_cs_sz` is 16 bits wide and silently truncated by the writer.
        if small_size != size & 0xffff || other != 0 {
            return Err(self.bad(start, "invalid mpz header"));
        }
        let at = start + pointer_at;
        let value = u64_at(bytes, at).ok_or_else(|| self.bad(start, "truncated mpz"))?;
        if value != self.parts[self.index].base + (start + prefix) as u64 {
            return Err(OleanError::BadPointer {
                part: self.index,
                offset: at,
                value,
            });
        }
        self.pointers += 1;
        (self.on_pointer)(self.index, at, value);
        Ok(size)
    }
}

/// Walks a whole group, calling `on_pointer(part, file offset, value)` for every pointer.
pub(super) fn scan<F: FnMut(usize, usize, u64)>(
    group: &[&[u8]],
    on_pointer: F,
) -> Result<GroupInfo, OleanError> {
    if group.is_empty() || group.len() > MAX_PARTS {
        return Err(OleanError::PartCount(group.len()));
    }
    let first = parse_header(group[0], 0)?;
    let mut scan = Scan {
        parts: Vec::with_capacity(group.len()),
        index: 0,
        bytes: &[],
        objects: 0,
        pointers: 0,
        on_pointer,
    };
    let mut next_base = first.base_addr;
    for (index, bytes) in group.iter().copied().enumerate() {
        if bytes.len() > MAX_PART_BYTES {
            return Err(OleanError::PartTooLarge(index));
        }
        let header = parse_header(bytes, index)?;
        if (header.flags, header.lean_version, header.githash)
            != (first.flags, first.lean_version, first.githash)
        {
            return Err(OleanError::MixedToolchain { part: index });
        }
        let base = header.base_addr;
        let end = base.checked_add(bytes.len() as u64).and_then(align_up);
        match end {
            Some(end) if base == next_base && end <= ADDRESS_LIMIT => next_base = end,
            _ => return Err(OleanError::BadBase { part: index, base }),
        }
        if bytes.len() < FIRST_OBJECT || !bytes.len().is_multiple_of(8) {
            return Err(OleanError::Truncated { part: index });
        }
        scan.index = index;
        scan.bytes = bytes;
        scan.parts.push(Part {
            base,
            len: bytes.len() as u64,
            starts: vec![0; bytes.len().div_ceil(512)],
        });
        let mut offset = FIRST_OBJECT;
        while offset < bytes.len() {
            let size = scan.object(offset)?;
            let end = offset + size;
            // The file length is a multiple of 8, so the padding is always in bounds.
            let padded = end.next_multiple_of(8);
            if bytes[end..padded].iter().any(|b| *b != 0) {
                return Err(scan.bad(offset, "nonzero padding"));
            }
            scan.parts[index].mark(offset);
            scan.objects += 1;
            offset = padded;
        }
        // Checked last: the root is the only pointer that precedes its target.
        scan.reference(HEADER_LEN)?;
    }
    Ok(GroupInfo {
        base: first.base_addr,
        span: next_base - first.base_addr,
        objects: scan.objects,
        pointers: scan.pointers,
    })
}
