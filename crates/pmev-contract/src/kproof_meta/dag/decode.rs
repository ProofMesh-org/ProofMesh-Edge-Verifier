use super::{
    Constant, ConstantKind, Expr, KproofDag, Level, Name, RecursorRule, Sections, KPROOF_MAGIC,
    MAX_KPROOF_BYTES, MAX_KPROOF_CONSTANTS, MAX_KPROOF_EXPRS, MAX_KPROOF_LEVELS, MAX_KPROOF_NAMES,
};
use crate::pm_v1::ProtocolError;
use std::collections::HashSet;

const MAX_LIST: u64 = 100_000;
const MAX_STRING_BYTES: u64 = 4 * 1024 * 1024;
const MAX_NAT_BYTES: usize = 65_536;
/// Lean packs the loose bound variable range into 20 bits.
const MAX_BVAR: u64 = (1 << 20) - 2;

impl<'a> KproofDag<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self, ProtocolError> {
        if bytes.len() as u64 > MAX_KPROOF_BYTES {
            return Err(ProtocolError::new("kproof exceeds the size limit"));
        }
        if !bytes.starts_with(KPROOF_MAGIC) {
            return Err(ProtocolError::new("kproof has an unknown magic"));
        }
        let mut at = Cursor {
            bytes,
            pos: KPROOF_MAGIC.len(),
        };

        let count = at.count(MAX_KPROOF_NAMES)?;
        let start = at.pos;
        let mut names = Vec::with_capacity(at.capacity(count));
        names.push(Name::Anonymous);
        if count == 0 {
            return Err(ProtocolError::new("kproof has no name table"));
        }
        let mut seen = HashSet::with_capacity(at.capacity(count));
        for _ in 1..count {
            let tag = at.byte()?;
            let parent = at.index(names.len())?;
            let name = match tag {
                1 => Name::Str(parent, at.string()?),
                2 => Name::Num(parent, at.nat()?),
                _ => return Err(ProtocolError::new("kproof has an unknown name tag")),
            };
            if !seen.insert(name) {
                return Err(ProtocolError::new("kproof lists a name twice"));
            }
            names.push(name);
        }
        drop(seen);
        let names_span = (start, at.pos);

        let count = at.count(MAX_KPROOF_LEVELS)?;
        let start = at.pos;
        let mut levels = Vec::with_capacity(at.capacity(count));
        levels.push(Level::Zero);
        if count == 0 {
            return Err(ProtocolError::new("kproof has no level table"));
        }
        for _ in 1..count {
            let level = match at.byte()? {
                1 => Level::Succ(at.index(levels.len())?),
                2 => Level::Max(at.index(levels.len())?, at.index(levels.len())?),
                3 => Level::IMax(at.index(levels.len())?, at.index(levels.len())?),
                4 => Level::Param(at.index(names.len())?),
                _ => return Err(ProtocolError::new("kproof has an unknown level tag")),
            };
            levels.push(level);
        }
        let levels_span = (start, at.pos);

        let count = at.count(MAX_KPROOF_EXPRS)?;
        let start = at.pos;
        let mut exprs = Vec::with_capacity(at.capacity(count));
        for index in 0..count as usize {
            // Offsets fit: the file is at most 256 MiB.
            exprs.push(at.pos as u32);
            at.expr(names.len(), levels.len(), index)?;
        }
        let exprs_span = (start, at.pos);

        let start = at.pos;
        let module = at.index(names.len())?;
        at.indices(names.len())?;
        let module_span = (start, at.pos);

        let count = at.count(MAX_KPROOF_CONSTANTS)?;
        let start = at.pos;
        let mut constants = Vec::with_capacity(at.capacity(count));
        let mut declared = HashSet::with_capacity(at.capacity(count));
        for _ in 0..count {
            let constant = at.constant(names.len(), exprs.len())?;
            if !declared.insert(constant.name) {
                return Err(ProtocolError::new("kproof declares a constant twice"));
            }
            constants.push(constant);
        }
        if at.pos != bytes.len() {
            return Err(ProtocolError::new("kproof has trailing bytes"));
        }
        Ok(Self {
            bytes,
            names,
            levels,
            exprs,
            module,
            constants,
            sections: Sections {
                names: names_span,
                levels: levels_span,
                exprs: exprs_span,
                module: module_span,
                constants: (start, bytes.len()),
            },
        })
    }

    /// # Panics
    /// If `index` did not come from this file.
    pub fn expr(&self, index: u32) -> Expr<'a> {
        let mut at = Cursor {
            bytes: self.bytes,
            pos: self.exprs[index as usize] as usize,
        };
        at.expr(self.names.len(), self.levels.len(), index as usize)
            .expect("the entry was checked by parse")
    }
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    /// A hostile count must not cause a large allocation before the data runs out.
    fn capacity(&self, count: u64) -> usize {
        (count as usize).min((self.bytes.len() - self.pos) / 2 + 1)
    }

    fn byte(&mut self) -> Result<u8, ProtocolError> {
        let byte = *self
            .bytes
            .get(self.pos)
            .ok_or_else(|| ProtocolError::new("kproof is truncated"))?;
        self.pos += 1;
        Ok(byte)
    }

    fn flag(&mut self) -> Result<bool, ProtocolError> {
        match self.byte()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(ProtocolError::new("kproof has an invalid flag")),
        }
    }

    fn varint(&mut self) -> Result<u64, ProtocolError> {
        let (value, used) = super::read_varint(&self.bytes[self.pos..])
            .ok_or_else(|| ProtocolError::new("kproof has an invalid number"))?;
        self.pos += used;
        if used > 1 && self.bytes[self.pos - 1] == 0 {
            return Err(ProtocolError::new("kproof has a number with padding"));
        }
        Ok(value)
    }

    fn count(&mut self, limit: u64) -> Result<u64, ProtocolError> {
        let value = self.varint()?;
        if value > limit {
            return Err(ProtocolError::new("kproof has a count above its limit"));
        }
        Ok(value)
    }

    fn small(&mut self) -> Result<u32, ProtocolError> {
        u32::try_from(self.varint()?)
            .map_err(|_| ProtocolError::new("kproof has a number above its limit"))
    }

    fn index(&mut self, len: usize) -> Result<u32, ProtocolError> {
        let value = self.small()?;
        if value as usize >= len {
            return Err(ProtocolError::new("kproof refers to a missing entry"));
        }
        Ok(value)
    }

    fn indices(&mut self, len: usize) -> Result<Vec<u32>, ProtocolError> {
        let count = self.count(MAX_LIST)?;
        let mut out = Vec::with_capacity(self.capacity(count));
        for _ in 0..count {
            out.push(self.index(len)?);
        }
        Ok(out)
    }

    fn string(&mut self) -> Result<&'a str, ProtocolError> {
        let len = self.count(MAX_STRING_BYTES)? as usize;
        let text = self
            .bytes
            .get(self.pos..self.pos + len)
            .ok_or_else(|| ProtocolError::new("kproof is truncated"))?;
        self.pos += len;
        std::str::from_utf8(text).map_err(|_| ProtocolError::new("kproof has invalid UTF-8"))
    }

    fn nat(&mut self) -> Result<&'a [u8], ProtocolError> {
        let rest = &self.bytes[self.pos..];
        let last = rest
            .iter()
            .take(MAX_NAT_BYTES)
            .position(|byte| byte & 0x80 == 0)
            .ok_or_else(|| ProtocolError::new("kproof has an invalid number"))?;
        if last > 0 && rest[last] == 0 {
            return Err(ProtocolError::new("kproof has a number with padding"));
        }
        self.pos += last + 1;
        Ok(&rest[..=last])
    }

    fn expr(&mut self, names: usize, levels: usize, own: usize) -> Result<Expr<'a>, ProtocolError> {
        let tag = self.byte()?;
        Ok(match tag {
            0 => {
                let index = self.varint()?;
                if index > MAX_BVAR {
                    return Err(ProtocolError::new("kproof has a variable above its limit"));
                }
                Expr::BVar(index as u32)
            }
            1 => Expr::Sort(self.index(levels)?),
            2 => Expr::Const {
                name: self.index(names)?,
                levels: self.indices(levels)?,
            },
            3 => Expr::App(self.index(own)?, self.index(own)?),
            4 | 5 => {
                self.index(names)?;
                let (ty, body) = (self.index(own)?, self.index(own)?);
                if self.byte()? > 3 {
                    return Err(ProtocolError::new("kproof has an unknown binder kind"));
                }
                if tag == 4 {
                    Expr::Lam { ty, body }
                } else {
                    Expr::Forall { ty, body }
                }
            }
            6 => {
                self.index(names)?;
                let expr = Expr::Let {
                    ty: self.index(own)?,
                    value: self.index(own)?,
                    body: self.index(own)?,
                };
                self.flag()?;
                expr
            }
            7 => Expr::Nat(self.nat()?),
            8 => Expr::Str(self.string()?),
            9 => Expr::Proj {
                name: self.index(names)?,
                index: self.small()?,
                structure: self.index(own)?,
            },
            _ => return Err(ProtocolError::new("kproof has an unknown expression tag")),
        })
    }

    fn constant(&mut self, names: usize, exprs: usize) -> Result<Constant, ProtocolError> {
        let tag = self.byte()?;
        let name = self.index(names)?;
        let level_params = self.indices(names)?;
        let ty = self.index(exprs)?;
        let kind = match tag {
            0 => ConstantKind::Theorem {
                value: self.index(exprs)?,
                all: self.indices(names)?,
            },
            1 => {
                let value = self.index(exprs)?;
                let hints = (self.byte()?, self.small()?);
                let safety = self.byte()?;
                if hints.0 > 2 || safety > 2 {
                    return Err(ProtocolError::new("kproof has an invalid definition"));
                }
                ConstantKind::Definition {
                    value,
                    hints,
                    safety,
                    all: self.indices(names)?,
                }
            }
            2 => ConstantKind::Opaque {
                value: self.index(exprs)?,
                is_unsafe: self.flag()?,
                all: self.indices(names)?,
            },
            3 => ConstantKind::Axiom {
                is_unsafe: self.flag()?,
            },
            4 => ConstantKind::Inductive {
                params: self.varint()?,
                indices: self.varint()?,
                all: self.indices(names)?,
                ctors: self.indices(names)?,
                nested: self.varint()?,
                is_rec: self.flag()?,
                is_unsafe: self.flag()?,
                is_reflexive: self.flag()?,
            },
            5 => ConstantKind::Constructor {
                inductive: self.index(names)?,
                index: self.varint()?,
                params: self.varint()?,
                fields: self.varint()?,
                is_unsafe: self.flag()?,
            },
            6 => {
                let all = self.indices(names)?;
                let counts = [
                    self.varint()?,
                    self.varint()?,
                    self.varint()?,
                    self.varint()?,
                ];
                let count = self.count(MAX_LIST)?;
                let mut rules = Vec::with_capacity(self.capacity(count));
                for _ in 0..count {
                    rules.push(RecursorRule {
                        ctor: self.index(names)?,
                        fields: self.varint()?,
                        rhs: self.index(exprs)?,
                    });
                }
                ConstantKind::Recursor {
                    all,
                    counts,
                    rules,
                    k: self.flag()?,
                    is_unsafe: self.flag()?,
                }
            }
            _ => return Err(ProtocolError::new("kproof has an unknown constant tag")),
        };
        Ok(Constant {
            name,
            level_params,
            ty,
            kind,
        })
    }
}
