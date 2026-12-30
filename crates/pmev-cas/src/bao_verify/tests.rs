use super::*;
use bao_tree::io::outboard::PreOrderMemOutboard;
use bao_tree::BlockSize;
use blake3::Hasher;
use std::ops::Range;

fn sample(len: usize) -> Vec<u8> {
    let mut data = vec![0; len];
    Hasher::new()
        .update(b"bao sample")
        .finalize_xof()
        .fill(&mut data);
    data
}

fn collect(
    outboard: &Outboard,
    range: Range<u64>,
    input: &[u8],
    step: usize,
) -> (Vec<u8>, Result<(), BaoError>) {
    let mut out = Vec::new();
    let mut verifier = StreamVerifier::new(outboard, range).unwrap();
    for piece in input.chunks(step) {
        let result = verifier.push(piece, &mut |group| {
            out.extend_from_slice(group.data());
            Ok(())
        });
        if result.is_err() {
            assert!(matches!(
                verifier.push(b"x", &mut |_| panic!("poisoned verifier delivered data")),
                Err(BaoError::Poisoned)
            ));
            return (out, result);
        }
    }
    let result = verifier.finish();
    (out, result)
}

const LENGTHS: [usize; 13] = [
    1,
    1023,
    1025,
    GROUP_LEN - 1,
    GROUP_LEN,
    GROUP_LEN + 1,
    2 * GROUP_LEN,
    2 * GROUP_LEN + 1,
    3 * GROUP_LEN,
    5 * GROUP_LEN + 77,
    8 * GROUP_LEN,
    17 * GROUP_LEN - 1,
    33 * GROUP_LEN + 1024,
];

#[test]
fn matches_bao_tree_and_plain_blake3() {
    for len in LENGTHS {
        let data = sample(len);
        let ours = Outboard::create(&data).unwrap();
        let theirs = PreOrderMemOutboard::create(&data, BlockSize::from_chunk_log(4));
        assert_eq!(ours.root(), blake3::hash(&data), "root for {len}");
        assert_eq!(ours.root(), theirs.root, "bao-tree root for {len}");
        assert_eq!(ours.encode(), theirs.data, "outboard for {len}");
        assert_eq!(
            Outboard::encoded_len(len as u64).unwrap(),
            theirs.data.len() as u64
        );
        let parsed = Outboard::parse(ours.root(), len as u64, &ours.encode()).unwrap();
        assert_eq!(parsed, ours);
        for step in [1000, GROUP_LEN, 3 * GROUP_LEN + 5] {
            let (out, result) = collect(&parsed, 0..len as u64, &data, step);
            result.unwrap();
            assert_eq!(out, data);
        }
    }
}

#[test]
fn single_byte_tamper_is_caught_in_its_own_group() {
    let data = sample(5 * GROUP_LEN + 77);
    let outboard = Outboard::create(&data).unwrap();
    for position in [
        0,
        GROUP_LEN - 1,
        GROUP_LEN,
        3 * GROUP_LEN + 9000,
        5 * GROUP_LEN,
        data.len() - 1,
    ] {
        for bit in [0x01, 0x80] {
            let mut bad = data.clone();
            bad[position] ^= bit;
            let start = position / GROUP_LEN * GROUP_LEN;
            for step in [777, GROUP_LEN, bad.len()] {
                let (out, result) = collect(&outboard, 0..data.len() as u64, &bad, step);
                assert!(matches!(
                    result,
                    Err(BaoError::GroupMismatch { offset }) if offset == start as u64
                ));
                // 坏组之前的数据照常交付，坏组本身一个字节也不能出来。
                assert_eq!(out, data[..start]);
            }
        }
    }
}

#[test]
fn groups_cannot_be_swapped() {
    // 内容相同的组在不同位置有不同链值；内容不同的组更不能互换。
    let data = sample(4 * GROUP_LEN);
    let outboard = Outboard::create(&data).unwrap();
    let second = &data[GROUP_LEN..2 * GROUP_LEN];
    assert!(outboard.verify_group(GROUP, second).is_ok());
    assert!(outboard.verify_group(0, second).is_err());
    assert!(outboard.verify_group(2 * GROUP, second).is_err());
}

#[test]
fn every_outboard_byte_is_authenticated() {
    let data = sample(5 * GROUP_LEN + 1);
    let outboard = Outboard::create(&data).unwrap();
    let encoded = outboard.encode();
    for position in 0..encoded.len() {
        let mut bad = encoded.clone();
        bad[position] ^= 1;
        assert!(matches!(
            Outboard::parse(outboard.root(), data.len() as u64, &bad),
            Err(BaoError::OutboardMismatch)
        ));
    }
}

#[test]
fn hostile_lengths_are_rejected_before_allocation() {
    let root = blake3::hash(b"");
    for len in [0, MAX_OBJECT_LEN + 1, u64::MAX] {
        assert!(matches!(
            Outboard::parse(root, len, &[]),
            Err(BaoError::ObjectLength(_))
        ));
    }
    assert!(matches!(
        Outboard::parse(root, MAX_OBJECT_LEN, &[0; 64]),
        Err(BaoError::OutboardLength { .. })
    ));
    assert!(matches!(
        Outboard::create(&[]),
        Err(BaoError::ObjectLength(0))
    ));
}

#[test]
fn wrong_object_length_with_same_group_count_fails_on_data() {
    let data = sample(GROUP_LEN + 100);
    let encoded = Outboard::create(&data).unwrap().encode();
    let lying = Outboard::parse(blake3::hash(&data), data.len() as u64 - 1, &encoded).unwrap();
    let (out, result) = collect(
        &lying,
        0..data.len() as u64 - 1,
        &data[..data.len() - 1],
        999,
    );
    assert!(matches!(result, Err(BaoError::GroupMismatch { .. })));
    assert_eq!(out.len(), GROUP_LEN);
}

#[test]
fn ranges_truncation_and_trailing_data() {
    let data = sample(6 * GROUP_LEN + 10);
    let len = data.len() as u64;
    let outboard = Outboard::create(&data).unwrap();
    assert_eq!(outboard.align(1..2).unwrap(), 0..GROUP);
    assert_eq!(outboard.align(GROUP..GROUP + 1).unwrap(), GROUP..2 * GROUP);
    assert_eq!(outboard.align(len - 1..len).unwrap(), 6 * GROUP..len);
    assert!(outboard.align(3..3).is_err());
    assert!(outboard.align(0..len + 1).is_err());
    assert!(outboard.align(u64::MAX - 1..u64::MAX).is_err());
    assert!(StreamVerifier::new(&outboard, 1..GROUP).is_err());
    assert!(StreamVerifier::new(&outboard, 0..GROUP - 1).is_err());

    let middle = &data[2 * GROUP_LEN..4 * GROUP_LEN];
    let (out, result) = collect(&outboard, 2 * GROUP..4 * GROUP, middle, 5000);
    result.unwrap();
    assert_eq!(out, middle);

    let (out, result) = collect(&outboard, 0..len, &data[..GROUP_LEN + 5], 4096);
    assert!(matches!(
        result,
        Err(BaoError::Truncated { verified: GROUP, expected }) if expected == len
    ));
    assert_eq!(out, data[..GROUP_LEN]);

    let (out, result) = collect(&outboard, 0..GROUP, &data[..GROUP_LEN + 1], usize::MAX);
    assert!(matches!(result, Err(BaoError::TrailingData)));
    assert_eq!(out, data[..GROUP_LEN]);

    let range = outboard.verify_range(2 * GROUP, middle.to_vec()).unwrap();
    assert_eq!(
        range.slice(2 * GROUP + 5..2 * GROUP + 9),
        Some(&middle[5..9])
    );
    assert_eq!(range.slice(0..5), None);
    assert_eq!(range.slice(3 * GROUP..5 * GROUP), None);
    assert!(outboard.verify_range(u64::MAX, vec![0]).is_err());
}

#[test]
fn sink_failure_stops_the_stream() {
    let data = sample(3 * GROUP_LEN);
    let outboard = Outboard::create(&data).unwrap();
    let mut verifier = StreamVerifier::new(&outboard, 0..data.len() as u64).unwrap();
    let mut calls = 0;
    let result = verifier.push(&data, &mut |_| {
        calls += 1;
        Err(io::Error::other("disk full"))
    });
    assert!(matches!(result, Err(BaoError::Sink(_))));
    assert_eq!(calls, 1);
    assert_eq!(verifier.position(), 0);
    assert!(matches!(verifier.finish(), Err(BaoError::Poisoned)));
}
