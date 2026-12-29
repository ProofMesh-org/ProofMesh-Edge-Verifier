//! Regression tests for assignments crossing a pause or drain boundary.

use super::*;
#[cfg(unix)]
use std::process::Command;

fn start_runner<'a>(
    center: &Center,
    engine: &'a FakeEngine,
    host: &'a FakeHost,
    slots: u16,
    shutdown: &'a AtomicBool,
) -> Runner<'a, FakeEngine> {
    Runner::new(
        center.client(),
        engine,
        host,
        profile(),
        Settings { slots, ..quick() },
        shutdown,
    )
}

#[test]
fn pause_or_drain_during_long_poll_returns_the_late_assignment() {
    for slots in [1, 2, 8] {
        for pause in [true, false] {
            let center = Center::new();
            center.with(|inner| inner.poll_ms = 4_000);
            let engine = FakeEngine::new(|_, _| passed());
            let host = FakeHost::default();
            let shutdown = AtomicBool::new(false);
            let runner = start_runner(&center, &engine, &host, slots, &shutdown);

            thread::scope(|scope| {
                scope.spawn(|| runner.run());
                let _stop = Done(&shutdown);
                center.wait("long poll", |inner| !inner.claims.is_empty());
                if pause {
                    runner.pause_claims(true);
                } else {
                    center.with(|inner| inner.drain = true);
                    wait_until("drain heartbeat", PATIENCE, || {
                        runner.draining.load(Ordering::SeqCst)
                    });
                }
                center.with(|inner| inner.jobs.push_back(job(1)));
                wait_until("late claim outcome", PATIENCE, || {
                    center.with(|inner| !inner.starts.is_empty() || !inner.declines.is_empty())
                });

                center.with(|inner| {
                    assert!(inner.starts.is_empty(), "slots={slots}, pause={pause}");
                    assert_eq!(inner.declines, [DeclineReason::ShuttingDown]);
                });
                assert_eq!(engine.executed(), 0);
            });
        }
    }
}

#[test]
fn pause_during_prepare_returns_the_assignment_without_starting_it() {
    let center = Center::new();
    center.with(|inner| inner.jobs.push_back(job(1)));
    let preparing = Arc::new(AtomicBool::new(false));
    let release = Arc::new(AtomicBool::new(false));
    let began = Arc::clone(&preparing);
    let finish = Arc::clone(&release);
    let mut engine = FakeEngine::new(|_, _| passed());
    engine.prepare = Box::new(move |control| {
        began.store(true, Ordering::SeqCst);
        while !finish.load(Ordering::SeqCst) && !control.cancelled() {
            thread::sleep(Duration::from_millis(5));
        }
        Ok(())
    });
    let host = FakeHost::default();
    let shutdown = AtomicBool::new(false);
    let runner = start_runner(&center, &engine, &host, 1, &shutdown);

    thread::scope(|scope| {
        scope.spawn(|| runner.run());
        let _stop = Done(&shutdown);
        wait_until("prepare", PATIENCE, || preparing.load(Ordering::SeqCst));
        runner.pause_claims(true);
        release.store(true, Ordering::SeqCst);
        wait_until("prepared claim outcome", PATIENCE, || {
            center.with(|inner| !inner.starts.is_empty() || !inner.declines.is_empty())
        });
        center.with(|inner| {
            assert!(inner.starts.is_empty());
            assert_eq!(inner.declines, [DeclineReason::ShuttingDown]);
        });
        assert_eq!(engine.executed(), 0);
    });
}

#[test]
fn pause_keeps_started_work_and_resume_claims_again() {
    let center = Center::new();
    center.with(|inner| inner.jobs.push_back(job(1)));
    let release = Arc::new(AtomicBool::new(false));
    let finish = Arc::clone(&release);
    let engine = FakeEngine::new(move |assignment, _| {
        if assignment.lease.lease_id.ends_with('1') {
            while !finish.load(Ordering::SeqCst) {
                thread::sleep(Duration::from_millis(5));
            }
        }
        passed()
    });
    let host = FakeHost::default();
    let shutdown = AtomicBool::new(false);
    let runner = start_runner(&center, &engine, &host, 1, &shutdown);

    thread::scope(|scope| {
        scope.spawn(|| runner.run());
        let _stop = Done(&shutdown);
        center.wait("first start", |inner| !inner.starts.is_empty());
        runner.pause_claims(true);
        center.with(|inner| inner.jobs.push_back(job(2)));
        release.store(true, Ordering::SeqCst);
        center.wait("first completion", |inner| inner.submissions.len() == 1);
        center.with(|inner| assert_eq!(inner.starts.len(), 1));
        runner.pause_claims(false);
        center.wait("resumed completion", |inner| inner.submissions.len() == 2);
        center.with(|inner| assert_eq!(inner.starts.len(), 2));
    });
}

#[cfg(unix)]
#[test]
fn sigterm_while_claim_response_is_delayed_exits_without_starting() {
    const CHILD_URL: &str = "PMEV_CLAIM_GATE_CHILD_URL";
    if let Ok(url) = std::env::var(CHILD_URL) {
        let client = Arc::new(EdgeClient::new(&url, &Token::parse(TOKEN).unwrap()).unwrap());
        let shutdown = Arc::new(AtomicBool::new(false));
        let signal_shutdown = Arc::clone(&shutdown);
        ctrlc::set_handler(move || signal_shutdown.store(true, Ordering::SeqCst)).unwrap();
        let engine = FakeEngine::new(|_, _| passed());
        let host = FakeHost::default();
        Runner::new(client, &engine, &host, profile(), quick(), &shutdown).run();
        return;
    }

    let center = Center::new();
    center.with(|inner| {
        inner.poll_ms = 4_000;
        inner.claim_response_delay = Duration::from_millis(250);
        inner.decline_response_delay = Duration::from_secs(4);
    });
    let executable = std::env::current_exe().unwrap();
    let current_thread = std::thread::current();
    let test_name = current_thread.name().unwrap();
    let mut child = Command::new(executable)
        .args(["--exact", test_name, "--nocapture"])
        .env(CHILD_URL, &center.url)
        .spawn()
        .unwrap();

    center.wait("child long poll", |inner| !inner.claims.is_empty());
    center.with(|inner| inner.jobs.push_back(job(1)));
    center.wait("assigned response delayed", |inner| {
        inner.claim_responses_pending > 0
    });
    let signal = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(
        signal.success(),
        "failed to send SIGTERM to worker test child"
    );

    let deadline = Instant::now() + Duration::from_secs(3);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "worker child did not exit after SIGTERM"
        );
        thread::sleep(Duration::from_millis(10));
    };
    assert!(status.success(), "worker child failed: {status}");
    center.wait("delayed claim response", |inner| {
        inner.claim_responses_pending == 0
    });
    center.wait("late lease decline", |inner| !inner.declines.is_empty());
    center.with(|inner| {
        assert!(inner.starts.is_empty());
        assert_eq!(inner.declines, [DeclineReason::ShuttingDown]);
    });
}
