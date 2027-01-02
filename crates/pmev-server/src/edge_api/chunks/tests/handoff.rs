use super::*;
use pmev_store::StoreError;
use std::cell::{Cell, RefCell};

fn active(dir: &Path, start: Instant) -> Chunks {
    let chunks = Chunks::open(dir.join("c"), u64::MAX, STALL, start).unwrap();
    chunks
        .begin("a", sender("w"), &report('a'), || start, |_| true)
        .unwrap();
    chunks
}

fn queued(dir: &Path, start: Instant) -> Chunks {
    let chunks = active(dir, start);
    let clock = || {
        assert!(chunks.state.try_lock().is_err());
        start + Duration::from_millis(10)
    };
    assert_eq!(
        chunks.reserve_next("b", sender("w"), &report('b'), clock, |_| Ok(true)),
        Ok(true)
    );
    chunks
}

fn assert_still_queued(chunks: &Chunks) {
    let dir = chunks.dir.join("b");
    assert!(dir.join(QUEUED).is_file());
    assert!(!dir.join(ANNOUNCED).exists());
    let state = chunks.lock();
    assert!(state.queued.contains_key("b"));
    assert!(!state.held.contains_key("b"));
}

#[test]
fn retries_and_promotion_keep_the_first_reservation_deadline() {
    let dir = tempfile::tempdir().unwrap();
    let start = Instant::now();
    let at = |ms| start + Duration::from_millis(ms);
    let chunks = queued(dir.path(), start);
    let b = report('b');
    let retry = |proof: &KproofReport, ms| {
        chunks.reserve_next(
            "b",
            sender("w"),
            proof,
            || at(ms),
            |_| panic!("already queued"),
        )
    };
    let begin = |ms| chunks.begin("b", sender("w"), &b, || at(ms), |_| true);
    assert_eq!(retry(&b, 40), Ok(true));
    assert!(is_busy(begin(60)));
    assert_eq!(chunks.time_left_ms("b", at(60)), Some(50));
    assert!(is_busy(chunks.put(
        "b",
        &b,
        2,
        part(dir.path(), b"x"),
        || at(60)
    )));
    // A has stalled, then leaves. Neither event invalidates B's reservation.
    assert_eq!(retry(&b, 101), Ok(true));
    chunks.forget("a");
    assert_eq!(retry(&b, 105), Ok(true));
    assert_eq!(retry(&report('c'), 106), Ok(false));
    assert_eq!(begin(109).unwrap(), [0, 1, 2]);
    assert_eq!(chunks.time_left_ms("b", at(109)), Some(1));
    assert_eq!(
        chunks.put("b", &b, 2, part(dir.path(), b"x"), || at(110)),
        Err(EdgeError::STALE)
    );
    assert!(!chunks.path("b", 2).exists());
    assert_eq!(chunks.time_left_ms("b", at(110)), Some(0));
    assert_eq!(chunks.time_left_ms("b", at(111)), Some(0));
}

#[test]
fn an_expired_reservation_cannot_be_repeated_or_promoted() {
    let dir = tempfile::tempdir().unwrap();
    let start = Instant::now();
    let chunks = queued(dir.path(), start);
    chunks.forget("a");
    let b = report('b');
    let deadline = || {
        assert!(chunks.state.try_lock().is_err());
        start + Duration::from_millis(110)
    };
    assert_eq!(
        chunks.reserve_next("b", sender("w"), &b, deadline, |_| Ok(true)),
        Err(EdgeError::STALE)
    );
    assert_eq!(
        chunks.begin("b", sender("w"), &b, deadline, |_| true),
        Err(EdgeError::STALE)
    );
    assert_still_queued(&chunks);
}

#[test]
fn only_a_new_chunk_can_extend_the_window_after_handoff() {
    let dir = tempfile::tempdir().unwrap();
    let start = Instant::now();
    let at = |ms| start + Duration::from_millis(ms);
    let chunks = queued(dir.path(), start);
    chunks.forget("a");
    let b = report('b');
    chunks
        .begin("b", sender("w"), &b, || at(109), |_| true)
        .unwrap();
    let put = |ms| chunks.put("b", &b, 2, part(dir.path(), b"x"), || at(ms));
    assert_eq!(put(109).unwrap(), [0, 1]);
    assert_eq!(chunks.time_left_ms("b", at(109)), Some(100));
    assert_eq!(put(208).unwrap(), [0, 1]);
    assert_eq!(chunks.time_left_ms("b", at(208)), Some(1));
    assert_eq!(put(209), Err(EdgeError::STALE));
}

fn reserve_checked(
    chunks: &Chunks,
    predecessor: Result<bool, EdgeError>,
    own: Result<bool, EdgeError>,
    now: Option<Instant>,
) -> Result<bool, EdgeError> {
    let checked = RefCell::new(Vec::new());
    let result = chunks.reserve_next(
        "b",
        sender("w"),
        &report('b'),
        || {
            assert!(chunks.state.try_lock().is_err());
            assert_eq!(checked.borrow().len(), 2);
            now.expect("rejected before starting the stall clock")
        },
        |id| {
            assert!(chunks.state.try_lock().is_err());
            checked.borrow_mut().push(id.to_owned());
            match id {
                "a" => predecessor,
                "b" => own,
                _ => panic!("unexpected lease"),
            }
        },
    );
    if predecessor == Ok(true) {
        assert_eq!(checked.into_inner(), ["a", "b"]);
    } else {
        assert_eq!(checked.into_inner(), ["a"]);
    }
    result
}

#[test]
fn a_transient_predecessor_read_error_leaves_room_to_retry() {
    let dir = tempfile::tempdir().unwrap();
    let start = Instant::now();
    let at = |ms| start + Duration::from_millis(ms);
    let b = report('b');
    let chunks =
        Chunks::open(dir.path().join("c"), 2 * b.encoded_size_bytes, STALL, start).unwrap();
    assert_eq!(
        chunks.reserve_next(
            "b",
            sender("w"),
            &b,
            || panic!("no predecessor"),
            |_| panic!("no lease to check"),
        ),
        Ok(false)
    );
    chunks
        .begin("a", sender("w"), &report('a'), || start, |_| true)
        .unwrap();
    for (predecessor, expected) in [
        (Err(StoreError::Busy.into()), Err(EdgeError::busy(2))),
        (Err(StoreError::ReadTimeout.into()), Err(EdgeError::busy(2))),
        (Ok(false), Ok(false)),
    ] {
        assert_eq!(
            reserve_checked(&chunks, predecessor, Ok(true), None),
            expected
        );
        assert!(!chunks.dir.join("b").try_exists().unwrap());
        assert!(chunks.lock().queued.is_empty());
        assert_eq!(chunks.time_left_ms("b", at(90)), None);
        assert_eq!(chunks.time_left_ms("a", at(90)), Some(10));
    }
    assert_eq!(
        reserve_checked(&chunks, Ok(true), Ok(true), Some(at(99))),
        Ok(true)
    );
    assert_still_queued(&chunks);
    assert_eq!(chunks.time_left_ms("b", at(99)), Some(100));
}

#[test]
fn a_new_reservation_rechecks_its_own_lease_before_writing() {
    let dir = tempfile::tempdir().unwrap();
    let start = Instant::now();
    let now = start + Duration::from_millis(90);
    let b = report('b');
    let chunks =
        Chunks::open(dir.path().join("c"), 2 * b.encoded_size_bytes, STALL, start).unwrap();
    chunks
        .begin("a", sender("w"), &report('a'), || start, |_| true)
        .unwrap();
    for (own, expected) in [
        (Ok(false), EdgeError::STALE),
        (Err(StoreError::Busy.into()), EdgeError::busy(2)),
        (Err(StoreError::ReadTimeout.into()), EdgeError::busy(2)),
    ] {
        assert_eq!(reserve_checked(&chunks, Ok(true), own, None), Err(expected));
        assert!(!chunks.dir.join("b").try_exists().unwrap());
        assert!(chunks.lock().queued.is_empty());
        assert_eq!(chunks.time_left_ms("b", now), None);
        assert_eq!(chunks.time_left_ms("a", now), Some(10));
    }
    let retry = start + Duration::from_millis(99);
    assert_eq!(
        reserve_checked(&chunks, Ok(true), Ok(true), Some(retry)),
        Ok(true)
    );
    assert_still_queued(&chunks);
    assert_eq!(chunks.time_left_ms("b", retry), Some(100));
}

#[test]
fn a_new_reservation_needs_a_live_predecessor_after_lookup() {
    let dir = tempfile::tempdir().unwrap();
    let start = Instant::now();
    let at = |ms| start + Duration::from_millis(ms);
    let chunks = active(dir.path(), start);
    let now = Cell::new(at(98));
    let clock = || {
        assert!(chunks.state.try_lock().is_err());
        assert_eq!(now.get(), at(100));
        now.get()
    };
    let lookup = |id: &str| {
        assert!(chunks.state.try_lock().is_err());
        match id {
            "a" => assert_eq!(now.replace(at(99)), at(98)),
            "b" => assert_eq!(now.replace(at(100)), at(99)),
            _ => panic!("unexpected lease"),
        }
        Ok(true)
    };
    let b = report('b');
    assert_eq!(chunks.time_left_ms("a", now.get()), Some(2));
    assert_eq!(
        chunks.reserve_next("b", sender("w"), &b, clock, lookup),
        Ok(false)
    );
    assert_eq!(chunks.time_left_ms("a", now.get()), Some(0));
    chunks.forget("a");
    assert_eq!(
        chunks.reserve_next("b", sender("w"), &b, clock, |_| panic!("no lease to check")),
        Ok(false)
    );
    assert_eq!(chunks.time_left_ms("b", now.get()), None);
    assert!(!chunks.dir.join("b").exists());
}

#[test]
fn cleanup_that_crosses_the_deadline_cannot_promote_a_reservation() {
    let dir = tempfile::tempdir().unwrap();
    let start = Instant::now();
    let chunks = queued(dir.path(), start);
    let now = Cell::new(start + Duration::from_millis(109));
    let clock = || {
        assert!(chunks.state.try_lock().is_err());
        now.get()
    };
    let pending = |id: &str| {
        assert_eq!(id, "a");
        assert!(chunks.state.try_lock().is_err());
        now.set(start + Duration::from_millis(110));
        false
    };
    assert_eq!(chunks.time_left_ms("b", now.get()), Some(1));
    assert_eq!(
        chunks.begin("b", sender("w"), &report('b'), clock, pending),
        Err(EdgeError::STALE)
    );
    assert_eq!(chunks.time_left_ms("b", now.get()), Some(0));
    assert_still_queued(&chunks);
}

#[test]
fn cleanup_that_crosses_the_deadline_preserves_the_active_certificate() {
    let dir = tempfile::tempdir().unwrap();
    let start = Instant::now();
    let chunks = queued(dir.path(), start);
    let original = chunks.dir.join("a").join(ANNOUNCED);
    let before = fs::read(&original).unwrap();
    let now = Cell::new(start + Duration::from_millis(99));
    let pending = |id: &str| {
        assert_eq!(id, "b");
        now.set(start + Duration::from_millis(100));
        true
    };
    assert_eq!(
        chunks.begin("a", sender("w"), &report('c'), || now.get(), pending),
        Err(EdgeError::STALE)
    );
    assert_eq!(fs::read(original).unwrap(), before);
    assert_eq!(chunks.lock().held["a"].kproof, report('a'));
    assert_still_queued(&chunks);
}
