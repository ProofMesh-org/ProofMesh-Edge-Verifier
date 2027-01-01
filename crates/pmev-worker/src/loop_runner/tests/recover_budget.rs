use super::*;

#[test]
fn lost_runtime_recovery_backs_off_and_spends_the_slot_refresh_budget() {
    let center = Center::new();
    let replies: [_; 8] = std::array::from_fn(|_| Arc::new(AtomicBool::new(false)));
    center.with(|s| {
        s.advertise_capacity = true;
        s.hold_heartbeat = Some(Arc::clone(&replies[0]));
    });
    let engine = FakeEngine::new(|_, _| passed());
    let host = FakeHost::default();
    let stop = AtomicBool::new(false);
    let runner = Runner::new(
        center.client(),
        &engine,
        &host,
        profile(),
        Settings {
            backoff_base: Duration::from_secs(1),
            backoff_max: Duration::from_secs(1),
            ..quick()
        },
        &stop,
    );
    thread::scope(|scope| {
        let _release: Vec<_> = replies.iter().map(|gate| Done(gate)).collect();
        let _stop = Done(&stop);
        scope.spawn(|| runner.heartbeat_loop());

        // 假中心记录请求时已生成本次回复。放行前设置下一跳的周期和闸门。
        let release = |index: usize, lose: bool, next_secs: u16| {
            center.with(|s| {
                if lose {
                    s.lost_replies.insert(PATH_HEARTBEAT, 1);
                }
                s.heartbeat_secs = next_secs;
                s.hold_heartbeat = replies.get(index + 1).cloned();
            });
            let at = Instant::now();
            replies[index].store(true, Ordering::SeqCst);
            at
        };
        let expect = |index: usize, expected: Option<(&str, u16)>| {
            let timeout = if index == replies.len() { 20 } else { 4 };
            wait_until("next heartbeat", Duration::from_secs(timeout), || {
                center.with(|s| s.reports.len() > index)
            });
            center.with(|s| {
                assert_eq!(s.reports.len(), index + 1);
                let report = s.reports[index]
                    .as_ref()
                    .map(|r| (r.capacity_reason.as_str(), r.available_slots));
                assert_eq!(report, expected, "heartbeat index {index}");
            });
        };
        let free = Some(("ok", 1));
        let failed = Some(("heartbeat_failed", 0));
        expect(0, None);
        release(0, false, 1);
        expect(1, free);
        release(1, false, 30);
        expect(2, free);

        // 空闲运行中丢一次定时心跳回包。零报确认后应早于 30 秒定时点补报。
        let lost = release(2, true, 30);
        expect(3, failed);
        assert!(
            center.with(|s| s.report_times[3]).duration_since(lost) >= Duration::from_millis(500)
        );
        let before_refresh = release(3, false, 1);
        expect(4, free);

        // 补报也丢回包。仍需退避，再次零报成功后只能等下一次定时心跳。
        let lost_refresh = release(4, true, 1);
        expect(5, failed);
        assert!(
            center
                .with(|s| s.report_times[5])
                .duration_since(lost_refresh)
                >= Duration::from_millis(500)
        );
        let resumed = release(5, false, 1);
        expect(6, free);
        assert!(
            center.with(|s| s.report_times[6]).duration_since(resumed) >= Duration::from_secs(1)
        );

        // 同一窗口内再满槽、还槽。定时点放到窗口外，等实际请求验证额度重开。
        let slot = runner.reserve(1024).unwrap();
        release(6, false, 30);
        expect(7, Some(("slots_busy", 0)));
        drop(slot);
        release(7, false, 30);
        expect(8, free);
        assert!(
            center
                .with(|s| s.report_times[8])
                .duration_since(before_refresh)
                >= Duration::from_secs(15)
        );
    });
}
