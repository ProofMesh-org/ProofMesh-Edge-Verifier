use super::*;
use crate::bao_verify::{Outboard, GROUP_LEN};
use std::io::{Read, Seek, SeekFrom, Write};
use tempfile::TempDir;

fn sample(seed: u8, len: usize) -> Vec<u8> {
    let mut data = vec![0; len];
    blake3::Hasher::new()
        .update(&[seed])
        .finalize_xof()
        .fill(&mut data);
    data
}

fn store(capacity: u64) -> (TempDir, LocalStore) {
    let dir = tempfile::tempdir().unwrap();
    let store = LocalStore::open(dir.path().join("cas"), capacity).unwrap();
    (dir, store)
}

fn put(store: &LocalStore, data: &[u8]) -> Pinned {
    store.put_bytes(blake3::hash(data), data).unwrap()
}

fn partial(store: &LocalStore, outboard: &Outboard) -> Partial {
    match store.begin_partial(outboard).unwrap() {
        Begin::Partial(partial) => partial,
        Begin::Cached(_) => panic!("object should not be cached"),
    }
}

fn append(partial: &mut Partial, outboard: &Outboard, data: &[u8], groups: usize) {
    for _ in 0..groups {
        let start = partial.position() as usize;
        let end = (start + GROUP_LEN).min(data.len());
        let group = outboard
            .verify_group(start as u64, &data[start..end])
            .unwrap();
        partial.append(&group).unwrap();
    }
}

fn files_in(path: &Path) -> usize {
    fs::read_dir(path).unwrap().count()
}

// 保持原有的 local_store::tests::<测试名> 路径。
include!("objects.rs");
include!("identity.rs");
include!("partial.rs");
