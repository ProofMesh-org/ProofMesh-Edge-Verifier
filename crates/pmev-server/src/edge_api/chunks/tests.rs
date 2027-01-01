mod rollback;

use super::*;
use crate::edge_api::upload::StoredPart;
use pmev_contract::edge_v2::{BlobEncoding, KPROOF_CHUNK_BYTES, MAX_DIRECT_KPROOF_BYTES};
use std::io::Write;
use std::path::Path;

const STALL: Duration = Duration::from_millis(100);

/// Two full chunks and one of a single byte.
fn report(fill: char) -> KproofReport {
    KproofReport {
        kproof_sha256: fill.to_string().repeat(64),
        kproof_size_bytes: MAX_DIRECT_KPROOF_BYTES + 1,
        encoding: BlobEncoding::Identity,
        encoded_size_bytes: MAX_DIRECT_KPROOF_BYTES + 1,
    }
}

/// Workers of different members.
fn sender(worker_id: &str) -> Sender {
    Sender {
        worker_id: worker_id.into(),
        member_id: format!("member of {worker_id}"),
    }
}

fn part(dir: &Path, bytes: &[u8]) -> StoredPart {
    let mut file = tempfile::NamedTempFile::new_in(dir).unwrap();
    file.write_all(bytes).unwrap();
    StoredPart {
        file,
        head: Vec::new(),
    }
}

fn is_busy(result: Result<Vec<u32>, EdgeError>) -> bool {
    result.is_err_and(|error| error.status == axum::http::StatusCode::SERVICE_UNAVAILABLE)
}

#[test]
fn unfinished_uploads_are_limited_per_node_and_together() {
    let dir = tempfile::tempdir().unwrap();
    let budget = 2 * (MAX_DIRECT_KPROOF_BYTES + 1);
    let now = Instant::now();
    let chunks = Chunks::open(dir.path().join("c"), budget, STALL, now).unwrap();
    let all = [0, 1, 2];
    assert_eq!(
        chunks
            .begin("a", sender("w1"), &report('a'), || now, |_| true)
            .unwrap(),
        all
    );
    assert!(is_busy(chunks.begin(
        "b",
        sender("w1"),
        &report('b'),
        || now,
        |_| true
    )));
    assert_eq!(
        chunks
            .begin("b", sender("w2"), &report('b'), || now, |_| true)
            .unwrap(),
        all
    );
    assert!(is_busy(chunks.begin(
        "c",
        sender("w3"),
        &report('c'),
        || now,
        |_| true
    )));
    // The lease of the first is over, which makes room.
    let alive = |id: &str| id != "a";
    assert_eq!(
        chunks
            .begin("c", sender("w3"), &report('c'), || now, alive)
            .unwrap(),
        all
    );
    assert!(!dir.path().join("c").join("a").exists());
    chunks.sweep(|_| false);
    assert_eq!(fs::read_dir(dir.path().join("c")).unwrap().count(), 0);
}

#[test]
fn a_member_with_many_nodes_leaves_room_for_others() {
    let dir = tempfile::tempdir().unwrap();
    let now = Instant::now();
    let chunks = Chunks::open(dir.path().join("c"), u64::MAX, STALL, now).unwrap();
    let begin = |lease_id: &str, worker_id: &str, member_id: &str| {
        let sender = Sender {
            worker_id: worker_id.into(),
            member_id: member_id.into(),
        };
        chunks.begin(lease_id, sender, &report('a'), || now, |_| true)
    };
    for n in 0..MAX_MEMBER_UPLOADS {
        begin(&format!("l{n}"), &format!("w{n}"), "m1").unwrap();
    }
    assert!(is_busy(begin("more", "more", "m1")));
    begin("other", "other", "m2").unwrap();
    // An upload that has its place goes on.
    begin("l0", "w0", "m1").unwrap();
}

#[test]
fn waiting_for_the_server_is_no_stall() {
    let dir = tempfile::tempdir().unwrap();
    let start = Instant::now();
    let at = |ms| start + Duration::from_millis(ms);
    let chunks = Chunks::open(dir.path().join("c"), u64::MAX, STALL, start).unwrap();
    chunks.excuse("a", || start);
    assert_eq!(chunks.time_left_ms("a", start), None);
    chunks
        .begin("a", sender("w1"), &report('a'), || start, |_| true)
        .unwrap();
    chunks.excuse("a", || at(90));
    assert_eq!(chunks.time_left_ms("a", at(120)), Some(70));
    chunks.excuse("a", || at(50));
    assert_eq!(chunks.time_left_ms("a", at(120)), Some(70));
}

#[test]
fn a_slow_upload_gets_four_seconds_from_the_last_new_chunk() {
    let dir = tempfile::tempdir().unwrap();
    let stall = Duration::from_secs(4);
    let start = Instant::now();
    let at = |ms| start + Duration::from_millis(ms);
    let chunks = Chunks::open(dir.path().join("c"), u64::MAX, stall, start).unwrap();
    let proof = report('a');
    let block = vec![1; KPROOF_CHUNK_BYTES as usize];
    chunks
        .begin("a", sender("w1"), &proof, || start, |_| true)
        .unwrap();

    // A transfer can outlive the initial deadline. Each chunk arrives before
    // the preceding deadline, even the last one at 4.8 s.
    for (index, ms) in [(0, 1_600), (1, 3_200), (2, 4_800)] {
        let now = at(ms);
        assert_eq!(chunks.time_left_ms("a", now), Some(2_400));
        let bytes = &block[..proof.chunk_len(index).unwrap() as usize];
        chunks
            .put("a", &proof, index, part(dir.path(), bytes), || now)
            .unwrap();
        assert_eq!(chunks.time_left_ms("a", now), Some(4_000));
    }

    // Repeating the last chunk with 1 ms left cannot move the deadline.
    chunks
        .put("a", &proof, 2, part(dir.path(), &block[..1]), || at(8_799))
        .unwrap();
    assert_eq!(chunks.time_left_ms("a", at(8_799)), Some(1));
    assert_eq!(chunks.time_left_ms("a", at(8_800)), Some(0));
    assert_eq!(chunks.time_left_ms("a", at(8_801)), Some(0));
}

#[test]
fn only_new_chunks_give_an_upload_more_time() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("c");
    let start = Instant::now();
    let at = |ms| start + Duration::from_millis(ms);
    let chunks = Chunks::open(root.clone(), u64::MAX, STALL, start).unwrap();
    let kproof = report('a');
    let block = vec![1; KPROOF_CHUNK_BYTES as usize];
    let begin =
        |kproof: &KproofReport, ms| chunks.begin("a", sender("w1"), kproof, || at(ms), |_| true);
    let put = |index: u32, ms| {
        let bytes = if index == 2 { &block[..1] } else { &block[..] };
        let chunk = part(dir.path(), bytes);
        chunks.put("a", &kproof, index, chunk, || at(ms)).unwrap();
        chunks.time_left_ms("a", at(ms))
    };
    assert_eq!(chunks.time_left_ms("a", start), None);
    begin(&kproof, 1_000).unwrap();
    begin(&kproof, 1_050).unwrap();
    assert_eq!(chunks.time_left_ms("a", at(1_050)), Some(50));
    assert_eq!(put(2, 1_060), Some(100));
    assert_eq!(put(2, 1_090), Some(70));
    // Starting over with something else is no progress before it gets further.
    begin(&report('b'), 1_100).unwrap();
    assert_eq!(begin(&kproof, 1_110).unwrap(), [0, 1, 2]);
    assert_eq!(put(2, 1_120), Some(40));
    assert_eq!(put(0, 1_130), Some(100));
    assert_eq!(put(1, 1_140), Some(100));
    // Neither is a complete upload of something else than announced.
    assert!(chunks
        .assemble_with_clock("a", &kproof, dir.path(), || at(1_140))
        .is_err());
    begin(&kproof, 1_150).unwrap();
    for index in 0..3 {
        assert_eq!(put(index, 1_150), Some(90));
    }
    assert_eq!(chunks.time_left_ms("a", at(1_240)), Some(0));
    assert_eq!(chunks.time_left_ms("a", at(u64::MAX)), Some(0));

    // The time without a server does not count, what was received does.
    let again = Chunks::open(root, u64::MAX, STALL, at(5_000)).unwrap();
    assert_eq!(again.time_left_ms("a", at(5_000)), Some(100));
    let chunk = part(dir.path(), &block);
    again.put("a", &kproof, 0, chunk, || at(5_010)).unwrap();
    assert_eq!(again.time_left_ms("a", at(5_010)), Some(90));
    again.forget("a");
    assert_eq!(again.time_left_ms("a", at(5_010)), None);
}

#[test]
fn a_reopened_directory_continues_and_drops_what_makes_no_sense() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("c");
    let now = Instant::now();
    let chunks = Chunks::open(root.clone(), u64::MAX, STALL, now).unwrap();
    let kproof = report('a');
    chunks
        .begin("a", sender("w1"), &kproof, || now, |_| true)
        .unwrap();
    let last = part(dir.path(), b"x");
    assert_eq!(chunks.put("a", &kproof, 2, last, || now).unwrap(), [0, 1]);
    // Replaced by another announcement while this chunk was on its way.
    assert!(is_busy(chunks.put(
        "a",
        &report('b'),
        2,
        part(dir.path(), b"x"),
        || now
    )));
    assert!(is_busy(chunks.put(
        "b",
        &kproof,
        2,
        part(dir.path(), b"x"),
        || now
    )));
    drop(chunks);
    // A process that ended in the middle of starting an upload, or of writing.
    fs::create_dir(root.join("b")).unwrap();
    fs::create_dir(root.join("c")).unwrap();
    fs::write(root.join("c").join(ANNOUNCED), b"{").unwrap();
    fs::write(root.join("a").join("0"), b"too short").unwrap();

    let chunks = Chunks::open(root.clone(), u64::MAX, STALL, now).unwrap();
    assert!(!root.join("b").exists() && !root.join("c").exists());
    assert_eq!(
        chunks
            .begin("a", sender("w1"), &kproof, || now, |_| true)
            .unwrap(),
        [0, 1]
    );
    let early = chunks.assemble_with_clock("a", &kproof, dir.path(), || now);
    assert_eq!(early.err(), Some(EdgeError::INCOMPLETE));

    // Complete by size, but not what was announced: everything is dropped.
    let block = vec![1; KPROOF_CHUNK_BYTES as usize];
    for index in 0..2 {
        chunks
            .put("a", &kproof, index, part(dir.path(), &block), || now)
            .unwrap();
    }
    assert!(chunks
        .assemble_with_clock("a", &kproof, dir.path(), || now)
        .is_err());
    assert!(!root.join("a").exists());
    assert_eq!(
        chunks
            .begin("a", sender("w1"), &kproof, || now, |_| true)
            .unwrap(),
        [0, 1, 2]
    );
}
