use super::*;

#[test]
fn revoked_capacity_after_disconnect_releases_the_busy_gate() {
    recover(false);
}

#[test]
fn capacity_reoffered_after_headerless_503_does_not_gate_an_unsent_report() {
    recover(true);
}

fn recover(reoffer: bool) {
    const WAIT: Duration = Duration::from_secs(4);
    let center = Center::new();
    center.with(|s| s.advertise_capacity = true);
    let engine = FakeEngine::new(|_, _| passed());
    let host = FakeHost::default();
    let stop = Arc::new(AtomicBool::new(false));
    let release = Arc::new(AtomicBool::new(false));
    let runner = Runner::new(center.client(), &engine, &host, profile(), quick(), &stop);
    thread::scope(|scope| {
        let (_stop, _release) = (Done(&stop), Done(&release));
        scope.spawn(|| runner.heartbeat_loop());
        wait_until("startup capacity acknowledged", WAIT, || {
            runner.online.load(Ordering::SeqCst) && !lock(&runner.running).awaiting_capacity
        });
        assert!(runner.client.accepts_capacity_report());

        // 断网时让满槽报告先关门。无头 503 则从空闲状态开始，清掉协商标志。
        let slot = (!reoffer).then(|| runner.reserve(1024).unwrap());
        center.with(|s| {
            s.advertise_capacity = false;
            if reoffer {
                s.refuse.insert(PATH_HEARTBEAT, EdgeErrorCode::ServerBusy);
            } else {
                s.offline = true;
            }
        });
        wait_until("heartbeat failed", WAIT, || {
            !runner.online.load(Ordering::SeqCst) && lock(&runner.admission).heartbeat_failed
        });
        assert_eq!(runner.client.accepts_capacity_report(), !reoffer);
        assert_eq!(lock(&runner.running).awaiting_capacity, !reoffer);
        drop(slot);
        let index = center.with(|s| {
            s.offline = false;
            s.refuse.remove(PATH_HEARTBEAT);
            s.heartbeat_secs = 15;
            s.hold_heartbeat = Some(Arc::clone(&release));
            s.heartbeats.len()
        });
        center.wait("recovery heartbeat", |s| s.heartbeats.len() > index);
        center.with(|s| {
            assert_eq!(s.heartbeats[index].sandbox_slots_free, 0);
            if reoffer {
                assert!(s.reports[index].is_none());
            } else {
                assert_eq!(
                    s.reports[index].as_ref().unwrap().capacity_reason,
                    "heartbeat_failed"
                );
            }
            // 假中心在放行时写协商头。扣住后续补报直到退出，确保领单不依赖补报确认。
            s.advertise_capacity = reoffer;
            s.hold_heartbeat = Some(Arc::clone(&stop));
            s.jobs.push_back(job(1));
        });
        release.store(true, Ordering::SeqCst);
        wait_until("online after recovery", WAIT, || {
            runner.online.load(Ordering::SeqCst)
        });
        assert_eq!(runner.client.accepts_capacity_report(), reoffer);
        assert!(!lock(&runner.running).awaiting_capacity);
        scope.spawn(|| runner.slot_loop());
        wait_until("claim without a capacity acknowledgment", WAIT, || {
            center.with(|s| !s.submissions.is_empty())
        });
    });
}
