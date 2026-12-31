//! The center retains the original socket even after answering a separate withdrawal.
use super::*;

struct Center {
    worker: Worker,
    listener: TcpListener,
    root: tempfile::TempDir,
    deadline: Instant,
}

impl Center {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let stderr = fs::File::create(root.path().join("worker.log")).unwrap();
        Self {
            worker: spawn(root.path(), &listener, stderr.into()),
            listener,
            root,
            deadline: Instant::now() + Duration::from_secs(20),
        }
    }

    fn next(&mut self) -> (TcpStream, Request) {
        let stream = accept(&self.listener, &mut self.worker, self.deadline)
            .expect("worker exited before the expected request");
        let req = request(&stream);
        (stream, req)
    }

    fn first_claim(&mut self, interval: u16) -> (TcpStream, String) {
        let mut online = false;
        loop {
            let (stream, req) = self.next();
            if req.path == PATH_CLAIM {
                assert!(online);
                return (stream, claim_id(req).expect("no ID on negotiated claim"));
            }
            assert_eq!(req.path, PATH_HEARTBEAT);
            let hb = HeartbeatRequest::decode(&req.body).unwrap();
            assert_eq!(hb.worker_id, edge_worker_id(TEST_TOKEN));
            assert_eq!(req.headers.contains_key(HEADER_CAPACITY_REPORT), online);
            online = true;
            answer_heartbeat(stream, interval, true);
        }
    }

    fn lose_negotiation(&mut self) {
        // The second request proves the first response was processed. No sleep
        // or assumption about the relative timing of the two worker threads.
        for interval in [1, 60] {
            let (stream, req) = self.next();
            assert_eq!(req.path, PATH_HEARTBEAT);
            assert!(req.headers.contains_key(HEADER_CAPACITY_REPORT));
            answer_heartbeat(stream, interval, false);
        }
    }

    fn terminate(&mut self) {
        self.deadline = Instant::now() + EXIT_LIMIT;
        kill_process(Pid::from_child(&self.worker.0), Signal::TERM).unwrap();
    }

    fn withdrawal(&mut self, id: &str) -> TcpStream {
        self.terminate();
        let (stream, req) = self.next();
        assert_eq!(req.path, PATH_CLAIM_WITHDRAW);
        assert!(req.headers.is_empty(), "claim headers leaked to withdrawal");
        let withdraw = ClaimWithdrawRequest::decode(&req.body).unwrap();
        assert_eq!(withdraw.worker_id, edge_worker_id(TEST_TOKEN));
        assert_eq!(withdraw.poll_id, id);
        stream
    }

    fn withdrawal_warnings_at_exit(mut self) -> usize {
        if let Some(stream) = accept(&self.listener, &mut self.worker, self.deadline) {
            panic!("unexpected request before exit: {}", request(&stream).path);
        }
        assert_no_jobs(self.root.path());
        let log = fs::read_to_string(self.root.path().join("worker.log")).unwrap();
        log.matches("shutdown: claim withdrawal was not confirmed")
            .count()
    }
}

fn answer_heartbeat(stream: TcpStream, interval: u16, opt_in: bool) {
    let mut headers = vec![
        (HEADER_ACCEPT_CAPACITY_REPORT, ACCEPT_CAPACITY_REPORT_VALUE),
        (HEADER_ACCEPT_KPROOF_ENCODING, ACCEPT_KPROOF_ENCODINGS_VALUE),
    ];
    if opt_in {
        headers.push((HEADER_ACCEPT_CLAIM_WITHDRAW, ACCEPT_CLAIM_WITHDRAW_VALUE));
    }
    respond_with(stream, 200, &headers, &heartbeat(interval));
}

fn claim_id(mut req: Request) -> Option<String> {
    assert_eq!(req.path, PATH_CLAIM);
    let claim = ClaimRequest::decode(&req.body).unwrap();
    assert_eq!(claim.worker_id, edge_worker_id(TEST_TOKEN));
    assert_eq!(req.headers[HEADER_PRIVATE_PACKS], PRIVATE_PACKS_R2_GET_V1);
    // The default runner uses a short poll for a split offer, then a zero-wait
    // whole-budget probe. Small hosts can only send unfiltered claims.
    let class = match claim.wait_secs {
        0 => Some(MemoryClass::Whole),
        1 | 2 => Some(MemoryClass::Split),
        _ => None,
    };
    assert_eq!(
        req.headers.get(HEADER_MEMORY_CLASS).map(String::as_str),
        class.map(MemoryClass::header)
    );
    let id = req.headers.remove(HEADER_CLAIM_ID);
    if let Some(id) = &id {
        assert!(is_valid_poll_id(id));
    }
    id
}

#[test]
fn sigterm_withdraws_only_the_current_poll_while_the_relay_keeps_it_open() {
    let mut center = Center::new();
    let (first, first_id) = center.first_claim(60);
    respond(first, &[]);
    let (poll, req) = center.next();
    let current_id = claim_id(req).expect("second poll must still be negotiated");
    assert_ne!(first_id, current_id);
    respond(center.withdrawal(&current_id), &[]);
    assert_eq!(center.withdrawal_warnings_at_exit(), 0);
    drop(poll);
}

#[test]
fn an_empty_poll_answer_does_not_replace_the_withdrawal_confirmation() {
    let mut center = Center::new();
    let (poll, id) = center.first_claim(60);
    let withdrawal = center.withdrawal(&id);
    // The old poll can wake up before the reply to the independent POST.
    // The signal handler must not treat a normal empty answer as confirmation.
    respond(poll, &[]);
    assert_eq!(center.withdrawal_warnings_at_exit(), 1);
    drop(withdrawal);
}

#[test]
fn sigterm_does_not_treat_an_empty_200_as_withdrawal_confirmation() {
    let mut center = Center::new();
    let (poll, id) = center.first_claim(60);
    respond_with(center.withdrawal(&id), 200, &[], &[]);
    assert_eq!(center.withdrawal_warnings_at_exit(), 1);
    drop(poll);
}

#[test]
fn sigterm_declines_a_late_lease_before_the_withdrawal_is_answered() {
    let mut center = Center::new();
    let (poll, id) = center.first_claim(60);
    let withdraw = center.withdrawal(&id);
    let job = assignment();
    respond(poll, &job.encode().unwrap());
    let (stream, req) = center.next();
    assert_eq!(req.path, PATH_DECLINE);
    let decline = DeclineRequest::decode(&req.body).unwrap();
    assert_eq!(decline.worker_id, edge_worker_id(TEST_TOKEN));
    assert_eq!(decline.lease, job.lease.lease_ref());
    assert_eq!(decline.reason, DeclineReason::ShuttingDown);
    respond_with(withdraw, 409, &[], br#"{"error":"invalid_request"}"#);
    respond(stream, &[]);
    assert_eq!(center.withdrawal_warnings_at_exit(), 1);
}

#[test]
fn sigterm_bounds_both_stalled_requests_even_after_negotiation_changes() {
    let mut center = Center::new();
    let (poll, id) = center.first_claim(1);
    center.lose_negotiation();
    let withdraw = center.withdrawal(&id);
    assert_eq!(center.withdrawal_warnings_at_exit(), 1);
    drop((poll, withdraw));
}

#[test]
fn sigterm_skips_withdrawal_on_the_next_poll_after_a_missing_header() {
    let mut center = Center::new();
    let (first, _) = center.first_claim(1);
    center.lose_negotiation();
    respond(first, &[]);
    let (poll, req) = center.next();
    assert!(claim_id(req).is_none());
    center.terminate();
    assert_eq!(center.withdrawal_warnings_at_exit(), 0);
    drop(poll);
}
