use super::{run_judge, CanaryDesk, Checkers, Metrics, Store};
use futures_util::FutureExt;
use std::sync::{mpsc, Arc};
use std::time::Duration;
use tokio::sync::{oneshot, watch, Notify};
use tokio::time::timeout;

#[test]
fn shutdown_waits_for_the_queued_judge_round() {
    const LIMIT: Duration = Duration::from_secs(20);
    let dir = tempfile::tempdir().unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    runtime.block_on(async {
        let metrics = Arc::new(Metrics::default());
        let poke = Arc::new(Notify::new());
        let desk = Arc::new(CanaryDesk::new(
            Store::open(dir.path(), Default::default()).unwrap(),
            &[],
            Checkers::new(),
            metrics.clone(),
            metrics.capacity_reports(),
            poke.clone(),
        ));

        // Occupy the only blocking thread. Dropping release on panic also unblocks it.
        let (entered, ready) = oneshot::channel();
        let (release, blocked) = mpsc::channel();
        let holder = tokio::task::spawn_blocking(move || {
            entered.send(()).unwrap();
            blocked.recv_timeout(LIMIT)
        });
        timeout(LIMIT, ready).await.unwrap().unwrap();

        let (stop, shutdown) = watch::channel(false);
        let owners = Arc::downgrade(&desk);
        let judge = run_judge(desk, poke.clone(), shutdown);
        tokio::pin!(judge);
        assert!(judge.as_mut().now_or_never().is_none());
        assert_eq!(owners.strong_count(), 2, "judge and queued round");

        poke.notify_one();
        stop.send(true).unwrap();
        assert!(
            judge.as_mut().now_or_never().is_none(),
            "judge returned while its round was still queued"
        );

        // A judge starting after shutdown must leave the queue untouched.
        let (sender, closed) = watch::channel(false);
        drop(sender);
        for stopped in [stop.subscribe(), closed] {
            let late = run_judge(owners.upgrade().unwrap(), poke.clone(), stopped);
            assert_eq!(late.now_or_never(), Some(()));
            assert_eq!(owners.strong_count(), 2, "unexpected extra round");
        }

        release.send(()).unwrap();
        timeout(LIMIT, judge).await.unwrap();
        // Reopen on the first try, before runtime teardown can drain detached work.
        Store::open(dir.path(), Default::default()).unwrap();
        timeout(LIMIT, holder).await.unwrap().unwrap().unwrap();
    });
}
