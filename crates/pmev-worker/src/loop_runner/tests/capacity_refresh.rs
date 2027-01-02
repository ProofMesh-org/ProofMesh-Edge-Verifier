//! 真实 HTTP 容量协商。主回归缩短首次握手，忙报告回包指定 15 秒周期。
use super::*;

const WAIT: Duration = Duration::from_secs(4);

#[derive(Clone, Copy, PartialEq)]
enum Case {
    Normal,
    InFlight,
    Challenge,
    Drain,
    TrustRoot,
    Profile,
    Lost,
}

#[test]
fn negotiated_busy_slot_refreshes_before_next_claim() {
    exercise(Case::Normal);
}

#[test]
fn releasing_slot_while_busy_reply_is_in_flight_still_waits_for_refresh() {
    exercise(Case::InFlight);
}

#[test]
fn challenge_and_slot_release_share_a_heartbeat() {
    exercise(Case::Challenge);
}

#[test]
fn drain_or_stale_trust_root_on_refresh_keeps_claims_closed() {
    exercise(Case::Drain);
    exercise(Case::TrustRoot);
}

#[test]
fn lost_refresh_observes_backoff_and_needs_a_successful_positive_report() {
    exercise(Case::Lost);
}

#[test]
fn a_request_for_the_profile_does_not_acknowledge_a_free_slot() {
    exercise(Case::Profile);
}

fn exercise(case: Case) {
    let hold_busy = matches!(case, Case::InFlight | Case::Challenge);
    let blocked = match case {
        Case::Drain => Some("draining"),
        Case::TrustRoot => Some("trust_root"),
        Case::Lost => Some("heartbeat_failed"),
        _ => None,
    };
    let center = Center::new();
    center.with(|s| {
        s.advertise_capacity = true;
        s.jobs.extend([job(1), job(2)]);
    });
    let finish = Arc::new(AtomicBool::new(false));
    let release = Arc::clone(&finish);
    let engine = FakeEngine::new(move |_, control| {
        wait_until("finish first task", PATIENCE, || {
            release.load(Ordering::SeqCst) || control.cancelled()
        });
        passed()
    });
    let host = FakeHost::default();
    let stop = AtomicBool::new(false);
    let runner = Runner::new(
        center.client(),
        &engine,
        &host,
        profile(),
        Settings {
            claim_wait_secs: MAX_CLAIM_WAIT_SECS,
            backoff_base: Duration::from_secs(1),
            backoff_max: Duration::from_secs(1),
            ..quick()
        },
        &stop,
    );
    let busy = Arc::new(AtomicBool::new(false));
    let ready = Arc::new(AtomicBool::new(false));
    thread::scope(|scope| {
        scope.spawn(|| runner.run());
        let (_stop, _busy, _ready) = (Done(&stop), Done(&busy), Done(&ready));
        wait_until("first execution", WAIT, || engine.executed() == 1);
        center.with(|s| {
            assert!(matches!(s.reports.as_slice(), [None, Some(_)]));
            assert_eq!(s.capacity_at_claim[0], Some(("ok".into(), 1)));
            s.heartbeat_secs = 15;
            s.hold_heartbeat = hold_busy.then(|| Arc::clone(&busy));
            if case == Case::Challenge {
                s.custody = Some(CustodyChallenge {
                    file_blake3: "ab".repeat(32),
                    byte_offset: 0,
                    nonce: "cd".repeat(32),
                });
            }
        });
        center.wait("negotiated busy heartbeat", |s| s.reports.len() >= 3);
        center.with(|s| {
            let report = s.reports[2].as_ref().unwrap();
            assert_eq!(report.capacity_reason, "slots_busy");
            assert_eq!((report.active_slots, report.available_slots), (1, 0));
            s.hold_heartbeat = Some(Arc::clone(&ready));
            if blocked.is_some() || case == Case::Profile {
                s.need_profile = case == Case::Profile;
                s.heartbeat_secs = 1;
                s.drain = case == Case::Drain;
                s.min_trust_root_version = (case == Case::TrustRoot).then_some(2);
            }
        });
        finish.store(true, Ordering::SeqCst);
        wait_until("slot returned", WAIT, || lock(&runner.running).jobs == 0);
        if hold_busy {
            thread::sleep(4 * TICK);
            center.with(|s| assert_eq!(s.claims.len(), 1, "{:?}", s.capacity_at_claim));
            busy.store(true, Ordering::SeqCst);
        }
        wait_until("refresh before the next 15s heartbeat", WAIT, || {
            center.with(|s| s.reports.len() >= 4 || s.claims.len() >= 2)
        });
        thread::sleep(4 * TICK);
        center.with(|s| {
            assert_eq!(
                s.claims.len(),
                1,
                "claim before refresh acknowledgment: {:?}, wait_secs={:?}",
                s.capacity_at_claim,
                s.claims.iter().map(|r| r.wait_secs).collect::<Vec<_>>()
            );
            let report = s.reports[3].as_ref().unwrap();
            assert_eq!(report.capacity_reason, "ok");
            assert_eq!((report.active_slots, report.available_slots), (0, 1));
            assert_eq!(
                s.heartbeats[3].custody_response.is_some(),
                case == Case::Challenge
            );
            // 刷新回包已生成。下一次允许解除排空或旧根要求。
            s.drain = false;
            s.need_profile = false;
            s.min_trust_root_version = None;
            if case == Case::Lost {
                s.lost_replies.insert(PATH_HEARTBEAT, 1);
            }
        });
        let released = Instant::now();
        ready.store(true, Ordering::SeqCst);
        if let Some(reason) = blocked {
            center.wait("zero capacity after rejected refresh", |s| {
                s.reports.len() >= 5
            });
            assert!(released.elapsed() >= Duration::from_millis(500));
            center.with(|s| {
                assert_eq!(s.claims.len(), 1);
                let report = s.reports[4].as_ref().unwrap();
                assert_eq!(report.capacity_reason, reason);
                assert_eq!(report.available_slots, 0);
            });
        }
        wait_until("second submission", WAIT, || {
            center.with(|s| s.submissions.len() == 2)
        });
        center.with(|s| {
            assert_eq!(s.capacity_at_claim[1], Some(("ok".into(), 1)));
            assert!((21..=25).contains(&s.claims[1].wait_secs));
            if case == Case::Profile {
                assert_eq!(s.reports.len(), 5);
                assert!(s.heartbeats[3].profile.is_none());
                assert!(s.heartbeats[4].profile.is_some());
            } else {
                assert_eq!(s.reports.len(), if blocked.is_some() { 6 } else { 4 });
            }
            assert_eq!(s.peak_claims, 1);
        });
    });
}

#[test]
fn legacy_or_revoked_capacity_does_not_trigger_a_refresh_or_hold_a_claim() {
    for (negotiated, next) in [(false, false), (false, true), (true, false)] {
        let center = Center::new();
        center.with(|s| s.advertise_capacity = negotiated);
        let engine = FakeEngine::new(|_, _| passed());
        let host = FakeHost::default();
        let stop = AtomicBool::new(false);
        let runner = Runner::new(center.client(), &engine, &host, profile(), quick(), &stop);
        let slot = runner.reserve(1024).unwrap();
        thread::scope(|scope| {
            scope.spawn(|| runner.heartbeat_loop());
            let _stop = Done(&stop);
            wait_until("first heartbeat", WAIT, || {
                runner.online.load(Ordering::SeqCst)
            });
            center.with(|s| {
                s.advertise_capacity = next;
                s.heartbeat_secs = 15;
                s.jobs.push_back(job(1));
            });
            center.wait("busy heartbeat", |s| s.heartbeats.len() == 2);
            center.with(|s| {
                assert!(s.reports[0].is_none());
                assert_eq!(s.reports[1].is_some(), negotiated);
                assert_eq!(s.heartbeats[1].sandbox_slots_free, 0);
            });
            drop(slot);
            scope.spawn(|| runner.slot_loop());
            wait_until("legacy claim", WAIT, || {
                center.with(|s| !s.submissions.is_empty())
            });
            thread::sleep(4 * TICK);
            center.with(|s| assert_eq!(s.heartbeats.len(), 2));
        });
    }
}

#[test]
fn simultaneous_releases_and_exclusive_work_share_one_rolling_refresh_budget() {
    let center = Center::new();
    center.with(|s| s.advertise_capacity = true);
    let engine = FakeEngine::new(|_, _| passed());
    let host = FakeHost::default();
    let stop = AtomicBool::new(false);
    let runner = Runner::new(
        center.client(),
        &engine,
        &host,
        profile(),
        Settings {
            slots: 2,
            ..quick()
        },
        &stop,
    );
    let slots = (runner.reserve(1024).unwrap(), runner.reserve(1024).unwrap());
    let busy = Arc::new(AtomicBool::new(false));
    thread::scope(|scope| {
        scope.spawn(|| runner.heartbeat_loop());
        let (_stop, _release) = (Done(&stop), Done(&busy));
        center.wait("first heartbeat", |s| !s.heartbeats.is_empty());
        center.with(|s| {
            s.heartbeat_secs = 15;
            s.hold_heartbeat = Some(Arc::clone(&busy));
        });
        center.wait("both slots busy", |s| s.heartbeats.len() == 2);
        center.with(|s| {
            assert_eq!(s.reports[1].as_ref().unwrap().capacity_reason, "slots_busy");
            // 缩短下一轮定时心跳，让独占任务落在同一个滚动窗口内。
            s.heartbeat_secs = 1;
        });
        drop(slots);
        let before_first_refresh = Instant::now();
        busy.store(true, Ordering::SeqCst);
        wait_until("two released slots reported", WAIT, || {
            !lock(&runner.running).awaiting_capacity
        });
        center.with(|s| {
            assert_eq!(s.reports[2].as_ref().unwrap().available_slots, 2);
            // 把下一次定时心跳放到窗口外，区分 15 秒限频结束和正常到期。
            s.heartbeat_secs = 30;
        });
        let exclusive = runner
            .reserve_for_claim(1024, Some(MemoryClass::Whole))
            .unwrap();
        center.wait("exclusive busy", |s| s.heartbeats.len() >= 4);
        center.with(|s| {
            let report = s.reports[3].as_ref().unwrap();
            assert_eq!(report.capacity_reason, "slots_busy");
            assert_eq!((report.active_slots, report.available_slots), (1, 0));
        });
        drop(exclusive);
        thread::sleep(5 * TICK);
        assert!(lock(&runner.running).awaiting_capacity);
        center.with(|s| assert_eq!(s.heartbeats.len(), 4));
        wait_until(
            "shared refresh window reopens",
            Duration::from_secs(20),
            || center.with(|s| s.heartbeats.len() >= 5),
        );
        assert!(before_first_refresh.elapsed() >= Duration::from_secs(15));
        center.with(|s| assert_eq!(s.reports[4].as_ref().unwrap().available_slots, 2));
    });
}

#[test]
fn returning_a_slot_alone_does_not_bypass_local_or_timer_gates() {
    let center = Center::new();
    let engine = FakeEngine::new(|_, _| passed());
    let host = FakeHost::default();
    let stop = AtomicBool::new(false);
    let runner = Runner::new(center.client(), &engine, &host, profile(), quick(), &stop);
    let early = || runner.wait_for_capacity(2 * TICK, Instant::now(), 1);
    runner.pause_claims(true);
    assert!(early().is_none());
    runner.pause_claims(false);
    *lock(&host.hold) = Some(Hold::OwnerActive);
    assert!(early().is_none());
    *lock(&host.hold) = None;
    host.free_mb.store(1, Ordering::SeqCst);
    assert!(early().is_none());
    host.free_mb.store(20_000, Ordering::SeqCst);
    assert!(runner.wait_for_capacity(TICK, Instant::now(), 1).is_none());
    assert_eq!(early().unwrap().available_slots, 1);
}
