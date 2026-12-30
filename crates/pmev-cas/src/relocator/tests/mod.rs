use std::collections::BTreeMap;

use super::slots::TABLE_MAGIC;
use super::*;

const BASE: u64 = 0x1234_5678_0000;

fn header(base: u64) -> Vec<u8> {
    let mut bytes = b"olean\x02\x01".to_vec();
    bytes.extend_from_slice(b"4.36.0");
    bytes.resize(40, 0);
    bytes.extend_from_slice(&[b'a'; 40]);
    bytes.extend_from_slice(&base.to_le_bytes());
    bytes.extend_from_slice(&1u64.to_le_bytes()); // root: box 0
    bytes
}

struct Builder {
    base: u64,
    bytes: Vec<u8>,
}

impl Builder {
    fn new(base: u64) -> Self {
        Self {
            base,
            bytes: header(base),
        }
    }

    fn raw(&mut self, size: u16, other: u8, tag: u8, words: &[u64], tail: &[u8]) -> u64 {
        let at = self.base + self.bytes.len() as u64;
        self.bytes.extend_from_slice(&[0; 4]);
        self.bytes.extend_from_slice(&size.to_le_bytes());
        self.bytes.extend_from_slice(&[other, tag]);
        for word in words {
            self.bytes.extend_from_slice(&word.to_le_bytes());
        }
        self.bytes.extend_from_slice(tail);
        self.bytes.resize(self.bytes.len().next_multiple_of(8), 0);
        at
    }

    fn ctor(&mut self, fields: &[u64], scalars: &[u64]) -> u64 {
        let words = [fields, scalars].concat();
        let size = 8 + 8 * words.len() as u16;
        self.raw(size, fields.len() as u8, 0, &words, &[])
    }

    fn array(&mut self, items: &[u64]) -> u64 {
        let n = items.len() as u64;
        self.raw(1, 0, TAG_ARRAY, &[&[n, n], items].concat(), &[])
    }

    fn string(&mut self, text: &str) -> u64 {
        let n = text.len() as u64 + 1;
        let words = [n, n, text.chars().count() as u64];
        self.raw(1, 0, TAG_STRING, &words, &[text.as_bytes(), &[0]].concat())
    }

    fn root(mut self, root: u64) -> Vec<u8> {
        self.bytes[88..96].copy_from_slice(&root.to_le_bytes());
        self.bytes
    }
}

/// Every supported object kind.
fn rich(base: u64) -> Vec<u8> {
    let mut b = Builder::new(base);
    let text = b.string("∀ naïve");
    let digits = b.base + b.bytes.len() as u64 + 24;
    let gmp_size = 2 | u64::from((-2i32) as u32) << 32;
    let mpz = b.raw(40, 0, TAG_MPZ, &[gmp_size, digits, 6, 8], &[]);
    let floats = b.raw(1, 8, TAG_SCALAR_ARRAY, &[2, 2, 4, 6], &[]);
    let raw = b.raw(1, 1, TAG_SCALAR_ARRAY, &[3, 3], &[2, 4, 6]);
    let thunk = b.raw(24, 0, TAG_THUNK, &[text, 0], &[]);
    let task = b.raw(24, 0, TAG_TASK, &[mpz, 0], &[]);
    let cell = b.raw(16, 0, TAG_REF, &[thunk], &[]);
    let promise = b.raw(16, 0, TAG_PROMISE, &[task], &[]);
    let array = b.array(&[text, floats, raw, cell, promise, 7]);
    // The scalar looks exactly like a pointer and must survive unchanged.
    let root = b.ctor(&[array, text], &[text]);
    b.root(root)
}

/// `ModuleData` with the given `isModule` flag.
fn module_data(base: u64, is_module: u64) -> Vec<u8> {
    let mut b = Builder::new(base);
    let empty = b.array(&[]);
    let root = b.ctor(&[empty; 5], &[is_module]);
    b.root(root)
}

fn set(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

// Keep the original tests:: paths for test filters and --list.
include!("relocation.rs");
include!("module_data.rs");
include!("slots.rs");
