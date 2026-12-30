//! Complete, bounded parser for `KPRF\x01` files.
//!
//! It accepts a subset of what the kernel's reader accepts: varints must be minimal and
//! the name table must not list a name twice, so within one file equal names have equal
//! indices. Every table entry refers only to earlier entries, so nothing here recurses.
//! Expressions are kept as offsets and decoded again on access; the tables may hold 50
//! million of them.

mod decode;
mod digests;
mod encode;
mod names;

use super::{read_varint, KPROOF_MAGIC, MAX_KPROOF_BYTES, MAX_KPROOF_NAMES};

pub const MAX_KPROOF_LEVELS: u64 = 500_000;
pub const MAX_KPROOF_EXPRS: u64 = 50_000_000;
pub const MAX_KPROOF_CONSTANTS: u64 = 200_000;

pub type Digest = [u8; 32];

/// Index 0 is the anonymous name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Name<'a> {
    Anonymous,
    Str(u32, &'a str),
    /// The number as minimal LEB128 bytes.
    Num(u32, &'a [u8]),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Zero,
    Succ(u32),
    Max(u32, u32),
    IMax(u32, u32),
    Param(u32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expr<'a> {
    BVar(u32),
    Sort(u32),
    Const {
        name: u32,
        levels: Vec<u32>,
    },
    App(u32, u32),
    Lam {
        ty: u32,
        body: u32,
    },
    Forall {
        ty: u32,
        body: u32,
    },
    Let {
        ty: u32,
        value: u32,
        body: u32,
    },
    Nat(&'a [u8]),
    Str(&'a str),
    Proj {
        name: u32,
        index: u32,
        structure: u32,
    },
}

impl Expr<'_> {
    pub fn children(&self) -> impl Iterator<Item = u32> {
        let (a, b, c) = match *self {
            Self::App(f, a) => (Some(f), Some(a), None),
            Self::Lam { ty, body } | Self::Forall { ty, body } => (Some(ty), Some(body), None),
            Self::Let { ty, value, body } => (Some(ty), Some(value), Some(body)),
            Self::Proj { structure, .. } => (Some(structure), None, None),
            _ => (None, None, None),
        };
        a.into_iter().chain(b).chain(c)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecursorRule {
    pub ctor: u32,
    pub fields: u64,
    pub rhs: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConstantKind {
    Theorem {
        value: u32,
        all: Vec<u32>,
    },
    Definition {
        value: u32,
        /// 0 opaque, 1 abbreviation, 2 regular with a height.
        hints: (u8, u32),
        /// 0 unsafe, 1 safe, 2 partial.
        safety: u8,
        all: Vec<u32>,
    },
    Opaque {
        value: u32,
        is_unsafe: bool,
        all: Vec<u32>,
    },
    Axiom {
        is_unsafe: bool,
    },
    Inductive {
        params: u64,
        indices: u64,
        all: Vec<u32>,
        ctors: Vec<u32>,
        nested: u64,
        is_rec: bool,
        is_unsafe: bool,
        is_reflexive: bool,
    },
    Constructor {
        inductive: u32,
        index: u64,
        params: u64,
        fields: u64,
        is_unsafe: bool,
    },
    Recursor {
        all: Vec<u32>,
        /// Parameters, indices, motives, minor premises.
        counts: [u64; 4],
        rules: Vec<RecursorRule>,
        k: bool,
        is_unsafe: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Constant {
    pub name: u32,
    pub level_params: Vec<u32>,
    pub ty: u32,
    pub kind: ConstantKind,
}

impl Constant {
    pub fn is_theorem(&self) -> bool {
        matches!(self.kind, ConstantKind::Theorem { .. })
    }

    pub fn is_axiom(&self) -> bool {
        matches!(self.kind, ConstantKind::Axiom { .. })
    }

    /// Neither unsafe nor partial.
    pub fn is_safe(&self) -> bool {
        match &self.kind {
            ConstantKind::Theorem { .. } => true,
            ConstantKind::Definition { safety, .. } => *safety == 1,
            ConstantKind::Opaque { is_unsafe, .. }
            | ConstantKind::Axiom { is_unsafe }
            | ConstantKind::Inductive { is_unsafe, .. }
            | ConstantKind::Constructor { is_unsafe, .. }
            | ConstantKind::Recursor { is_unsafe, .. } => !is_unsafe,
        }
    }

    /// An inductive type, one of its constructors or one of its recursors.
    pub fn is_inductive_part(&self) -> bool {
        matches!(
            self.kind,
            ConstantKind::Inductive { .. }
                | ConstantKind::Constructor { .. }
                | ConstantKind::Recursor { .. }
        )
    }

    /// The expressions the declaration consists of.
    pub fn exprs(&self) -> Vec<u32> {
        let mut out = vec![self.ty];
        match &self.kind {
            ConstantKind::Theorem { value, .. }
            | ConstantKind::Definition { value, .. }
            | ConstantKind::Opaque { value, .. } => out.push(*value),
            ConstantKind::Recursor { rules, .. } => out.extend(rules.iter().map(|rule| rule.rhs)),
            _ => {}
        }
        out
    }
}

/// Where the tables end, so that entries can be appended without touching existing ones.
#[derive(Debug, Clone, Copy)]
struct Sections {
    names: (usize, usize),
    levels: (usize, usize),
    exprs: (usize, usize),
    /// Module name and extras.
    module: (usize, usize),
    constants: (usize, usize),
}

#[derive(Debug)]
pub struct KproofDag<'a> {
    bytes: &'a [u8],
    names: Vec<Name<'a>>,
    levels: Vec<Level>,
    exprs: Vec<u32>,
    module: u32,
    constants: Vec<Constant>,
    sections: Sections,
}

/// A theorem to append, see [`KproofDag::with_theorems`]. Its type and its value are both a
/// constant applied to the theorem's own universe parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppendedTheorem {
    /// Second component of the new name, below the common prefix.
    pub name: String,
    pub level_params: Vec<u32>,
    pub ty: u32,
    pub value: u32,
    /// Universe arguments of `value`, as names out of `level_params`.
    pub value_levels: Vec<u32>,
}

impl<'a> KproofDag<'a> {
    pub fn constants(&self) -> &[Constant] {
        &self.constants
    }

    pub fn module(&self) -> u32 {
        self.module
    }

    /// Every entry refers only to earlier ones.
    pub fn names(&self) -> &[Name<'a>] {
        &self.names
    }

    /// Every entry refers only to earlier ones.
    pub fn levels(&self) -> &[Level] {
        &self.levels
    }

    pub fn expr_count(&self) -> usize {
        self.exprs.len()
    }
}

/// Content digests that do not depend on table order, so they compare across files. Binder
/// names, binder annotations and the `nondep` flag of `let` are left out: the kernel ignores
/// them.
pub struct Digests<'d, 'a> {
    dag: &'d KproofDag<'a>,
    names: Vec<Digest>,
    levels: Vec<Digest>,
}

pub fn put_varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push(value as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

pub fn put_list(out: &mut Vec<u8>, values: &[u64]) {
    put_varint(out, values.len() as u64);
    for value in values {
        put_varint(out, *value);
    }
}

pub fn put_string(out: &mut Vec<u8>, text: &str) {
    put_varint(out, text.len() as u64);
    out.extend_from_slice(text.as_bytes());
}

#[cfg(test)]
mod tests;
