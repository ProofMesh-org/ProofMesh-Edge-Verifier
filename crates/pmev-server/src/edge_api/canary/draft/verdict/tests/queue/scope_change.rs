use super::*;
use futures_util::FutureExt;

const ENV: &str = "online";

fn desk(store: &Store) -> CanaryDesk {
    let metrics = Arc::new(Metrics::default());
    let desk = CanaryDesk::new(
        store.clone(),
        &[],
        Default::default(),
        metrics.clone(),
        metrics.capacity_reports(),
        Default::default(),
    );
    desk.attach(ENV, Box::new(Checker("checker-v2")));
    assert!(desk.judge_poke.notified().now_or_never().is_some());
    desk
}

#[test]
fn deferred_page_advances_without_self_waking_then_drains_once() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), Default::default()).unwrap();
    // The page cursor orders by submission time. Keep the last answer on
    // the second page even if the system clock changes while building the batch.
    let last = (0..256)
        .map(|i| submit_probe(&store, &format!("old-{i}"), ENV))
        .max()
        .unwrap();
    let current = scope(ENV, "checker-v2");
    let probe = sample::make(ENV, &mut Checker("checker-v2"), false, &current).unwrap();
    submit_sample(&store, "new", probe, last + 1);
    let desk = desk(&store);
    let pending = store.reported_canaries(300).unwrap();
    assert_eq!(pending.len(), 257);
    desk.judge_all();
    assert!(desk.judge_poke.notified().now_or_never().is_none());
    assert_eq!(store.reported_canaries(300).unwrap(), pending);

    // A timer tick can reach the new answer behind the old fingerprint.
    desk.judge_all();
    assert_eq!(store.draft_progress("new").unwrap().positive, 1);
    assert_eq!(store.reported_canaries(300).unwrap().len(), 256);
    assert!(desk.judge_poke.notified().now_or_never().is_some());
    desk.judge_all();
    assert!(desk.judge_poke.notified().now_or_never().is_none());

    desk.attach(ENV, Box::new(Checker("checker-v1")));
    desk.judge_all();
    desk.judge_all();
    assert!(store.reported_canaries(300).unwrap().is_empty());
    for i in 0..256 {
        let p = store.draft_progress(&format!("old-{i}")).unwrap();
        assert_eq!(p.scope, scope(ENV, "checker-v1"));
        assert_eq!(p.positive, 1);
    }
}

#[test]
fn positive_payload_damaged_while_deferred_is_not_credited_on_resume() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), Default::default()).unwrap();
    submit_probe(&store, "damaged", ENV);
    let desk = desk(&store);
    desk.judge_all();
    assert_eq!(store.reported_canaries(2).unwrap().len(), 1);
    let mut files = std::fs::read_dir(dir.path().join("blobs/payloads")).unwrap();
    let path = files.next().unwrap().unwrap().path();
    assert!(files.next().is_none());
    std::fs::write(path, b"broken test payload").unwrap();
    desk.attach(ENV, Box::new(Checker("checker-v1")));
    desk.judge_all();
    assert!(store.reported_canaries(2).unwrap().is_empty());
    assert_eq!(store.draft_progress("damaged").unwrap(), Default::default());
}

#[test]
fn damaged_report_does_not_wait_for_the_original_checker() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), Default::default()).unwrap();
    let original = scope(ENV, "checker-v1");
    let mut probe = sample::make(ENV, &mut Checker("checker-v1"), false, &original).unwrap();
    probe.record = probe.record.replace(&original, &scope(ENV, "other"));
    submit_sample(&store, "damaged", probe, 0);
    submit_probe(&store, "intact", ENV);
    let desk = desk(&store);
    desk.judge_all();
    let pending = store.reported_canaries(2).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].worker_id, "intact");
    for worker in ["damaged", "intact"] {
        assert_eq!(store.draft_progress(worker).unwrap(), Default::default());
    }
}
