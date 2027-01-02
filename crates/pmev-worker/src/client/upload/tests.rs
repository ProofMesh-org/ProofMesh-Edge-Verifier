use super::*;

#[test]
fn queued_fault_rechecks_its_lease_in_the_upload_worker_before_connecting() {
    use pmev_contract::pm_v1::FailureClass;
    use std::cell::Cell;
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let client = EdgeClient::new(&url, &Token::parse("pmt_queued_fault_test").unwrap()).unwrap();
    let meta = SubmitResultRequest {
        protocol_version: EDGE_PROTOCOL_VERSION,
        worker_id: client.worker_id().to_owned(),
        lease: LeaseRef {
            lease_id: "lease-0000000000000001".into(),
            request_id: format!("job-{:048x}", 1),
            epoch: 1,
            attempt: 1,
        },
        elapsed_ms: 1,
        result: EdgeResult::InfraFault(InfraFaultReport {
            failure_class: FailureClass::ResourceLimit,
            detail: Some("certificate too large".into()),
        }),
    };
    let mut encoded = EncodedSubmission::new(&meta, &[]).unwrap();
    assert!(encoded.queued_fault_guard.is_none());
    let mut connects = |deadline, cancel, shutdown| {
        let invalidated = Arc::new(AtomicBool::new(false));
        let leave_by = Arc::new(OnceLock::new());
        encoded.queued_fault_guard = Some(QueuedFaultGuard {
            deadline,
            invalidated: Arc::clone(&invalidated),
            leave_by: Arc::clone(&leave_by),
        });
        let send = client.upload_request(&encoded, SubmitResultResponse::MAX_BYTES, None);
        // Abort only after observing a real connection, including in the positive control.
        let seen = Cell::new(false);
        let abort_on_connect = || match listener.accept() {
            Ok(_) => {
                seen.set(true);
                true
            }
            Err(error) => {
                assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
                false
            }
        };
        let result = EdgeClient::run_upload(&abort_on_connect, move |flag| {
            // Invalidate after dispatch, independently of the caller's abort poll.
            invalidated.store(cancel, Ordering::SeqCst);
            if let Some(end) = shutdown {
                leave_by.set(end).unwrap();
            }
            send(flag)
        });
        assert!(matches!(result, Err(CallError::Transient { .. })));
        seen.get() || abort_on_connect()
    };
    let live = Instant::now() + Duration::from_secs(60);
    assert!(!connects(live, true, None));
    assert!(!connects(Instant::now(), false, None));
    assert!(!connects(live, false, Some(Instant::now())));
    assert!(connects(live, false, Some(live)));
    assert!(connects(live, false, None));

    // The lease can also end after connecting but before the body is read.
    let flag = AtomicBool::new(false);
    let mut body = SegmentedAbortable::new(&encoded, &flag);
    let mut byte = [0];
    assert_eq!(body.read(&mut byte).unwrap(), 1);
    encoded
        .queued_fault_guard
        .as_ref()
        .unwrap()
        .leave_by
        .set(Instant::now())
        .unwrap();
    assert!(body.read(&mut byte).is_err());
}

#[test]
fn cancelling_the_middle_waiter_preserves_the_active_turn() {
    const LIMIT: Duration = Duration::from_secs(5);
    enum Event {
        Waiting,
        Finished(Result<UploadTurn, CallError>),
    }

    let queue = Arc::new(UploadQueue::default());
    let a = queue.enter("A", None, &|| false).unwrap();
    let enqueue = |id: &'static str| {
        let queue = Arc::clone(&queue);
        let (reply, abort) = mpsc::channel();
        let (report, events) = mpsc::channel();
        thread::spawn(move || {
            // enter checks cancellation after enqueueing, outside the queue lock.
            let result = queue.enter(id, None, &|| {
                report.send(Event::Waiting).is_err() || abort.recv_timeout(LIMIT).unwrap()
            });
            let _ = report.send(Event::Finished(result));
        });
        let next = move || events.recv_timeout(LIMIT).expect("queue stalled");
        assert!(matches!(next(), Event::Waiting));
        (reply, next)
    };

    let (cancel, b) = enqueue("B");
    let second = Arc::clone(&queue.turns.try_lock().unwrap()[1]);
    let (resume, c) = enqueue("C");
    assert!(Arc::ptr_eq(&second, &queue.turns.try_lock().unwrap()[1]));
    cancel.send(true).unwrap();
    assert!(matches!(b(), Event::Finished(Err(e)) if e.is_transient()));

    // C must check the head and wait again while A still owns its turn.
    resume.send(false).unwrap();
    assert!(matches!(c(), Event::Waiting));
    drop(a);
    resume.send(false).unwrap();
    assert!(matches!(c(), Event::Finished(Ok(_))));
    assert!(queue.turns.lock().unwrap().is_empty());
}
