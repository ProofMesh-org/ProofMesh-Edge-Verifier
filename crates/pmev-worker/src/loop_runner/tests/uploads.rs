// ---------------------------------------------------------------- 分块上传

const LARGE: usize = 2 * KPROOF_CHUNK_BYTES as usize + 1;

fn certificate(len: usize) -> Vec<u8> {
    // 每一块内容都不同，送错次序会被发现。
    let mut bytes = vec![0; len];
    for (at, part) in bytes.chunks_mut(65_521).enumerate() {
        part.fill(at as u8);
    }
    bytes
}

fn certificate_submission(len: usize) -> Submission {
    tagged_submission(len, 0)
}

fn tagged_submission(len: usize, tag: u8) -> Submission {
    let mut bytes = certificate(len);
    for block in bytes.chunks_mut(KPROOF_CHUNK_BYTES as usize) {
        block[0] ^= tag;
    }
    let report = KproofReport {
        kproof_sha256: hex::encode(sha2::Sha256::digest(&bytes)),
        kproof_size_bytes: len as u64,
        encoding: BlobEncoding::Identity,
        encoded_size_bytes: len as u64,
    };
    let chunked = report.is_chunked();
    let mut submission = Submission::from(EdgeResult::KproofUploaded(report));
    if chunked {
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(&bytes).unwrap();
        submission.chunk_file = Some(file);
    } else {
        submission.attachments.push((PART_KPROOF, bytes));
    }
    submission
}

#[derive(Default)]
struct UploadProbe {
    release: Arc<AtomicBool>,
    busy: bool,
    requests: usize,
    collisions: usize,
    renewed: HashMap<String, usize>,
}

#[test]
fn two_slots_compute_and_renew_in_parallel_without_colliding_on_upload() {
    let center = Center::new();
    let release = Arc::new(AtomicBool::new(false));
    center.with(|state| {
        state.upload_probe = Some(UploadProbe {
            release: Arc::clone(&release),
            ..Default::default()
        });
        state.jobs.extend([upload_job(1), upload_job(2)]);
    });
    let computing = AtomicUsize::new(0);
    let mut engine = FakeEngine::new(move |_, _| {
        computing.fetch_add(1, Ordering::SeqCst);
        wait_until("both slots executing", PATIENCE, || {
            computing.load(Ordering::SeqCst) == 2
        });
        certificate_submission(4096)
    });
    engine.capabilities.insert("lean4:l1".into());
    let settings = Settings {
        slots: 2,
        ..quick()
    };
    drive_with_client(
        &center,
        &engine,
        &FakeHost::default(),
        settings,
        |_, client| {
            let guard = Done(&release);
            wait_until("second upload queued", PATIENCE, || {
                client.upload_depth() == 2
            });
            // 只计第二单入队后、第一单仍占着上传位置时的续租。
            center.with(|state| state.upload_probe.as_mut().unwrap().renewed.clear());
            wait_until("both renewals during upload", PATIENCE, || {
                center.with(|state| {
                    let renewed = &state.upload_probe.as_ref().unwrap().renewed;
                    renewed.len() == 2 && renewed.values().all(|&n| n >= 2)
                })
            });
            assert_eq!(client.upload_depth(), 2);
            drop(guard);
            wait_until("both results", PATIENCE, || {
                center.with(|state| state.submissions.len() >= 2)
            });
        },
    );
    assert_eq!(engine.executed(), 2);
    center.with(|state| {
        let probe = state.upload_probe.as_ref().unwrap();
        assert_eq!(probe.collisions, 0, "same-node HTTP 503");
        assert_eq!(probe.requests, 2);
        assert_eq!(state.submissions.len(), 2);
        assert_ne!(state.submissions[0].1.lease, state.submissions[1].1.lease);
    });
}

#[test]
fn cancelled_sender_keeps_its_turn_until_http_returns_and_waiters_can_expire() {
    use crate::client::EncodedSubmission;

    let center = Center::new();
    let client = center.client();
    let release = Arc::new(AtomicBool::new(false));
    center.with(|state| {
        state.upload_probe = Some(UploadProbe {
            release: Arc::clone(&release),
            ..Default::default()
        });
    });
    let direct = |lease: LeaseRef| {
        client.start(&lease).unwrap();
        let submission = certificate_submission(1024);
        let meta = SubmitResultRequest {
            protocol_version: EDGE_PROTOCOL_VERSION,
            worker_id: client.worker_id().to_owned(),
            lease,
            elapsed_ms: 1,
            result: *submission.result,
        };
        EncodedSubmission::new(&meta, &submission.attachments).unwrap()
    };
    let first = direct(job(1).lease.lease_ref());
    let cancelled = AtomicBool::new(false);
    thread::scope(|scope| {
        let guard = Done(&release);
        let sending = scope.spawn(|| client.submit(&first, &|| cancelled.load(Ordering::SeqCst)));
        center.wait("first upload", |s| s.upload_probe.as_ref().unwrap().busy);
        cancelled.store(true, Ordering::SeqCst);
        assert!(sending.join().unwrap().unwrap_err().is_transient());

        // The first response is still in flight. Starting a new job is allowed,
        // but its cancelled or expired uploads must never reach the center.
        let second = direct(job(2).lease.lease_ref());
        let other = client.as_ref().clone();
        let until = Instant::now() + Duration::from_millis(120);
        let expiring = JobControl::new(until);
        let error = other
            .submit(&second, &|| expiring.lease_over())
            .unwrap_err();
        assert_eq!(error.to_string(), "upload aborted");
        assert!(Instant::now() >= until);
        let report = chunked_report();
        let blocked = JobControl::new(Instant::now() + PATIENCE);
        let checks = AtomicUsize::new(0);
        let abort = || {
            if checks.fetch_add(1, Ordering::SeqCst) > 0 {
                blocked.stop(Stop::Cancelled);
            }
            blocked.lease_over()
        };
        let session = client
            .chunk_session(&job(2).lease.lease_ref(), &report, &abort)
            .unwrap();
        let error = client
            .kproof_chunk(&mut session.burst(), &report, Some((2, &[7])), &abort)
            .unwrap_err();
        assert_eq!(error.to_string(), "upload aborted");
        center.with(|state| {
            assert_eq!(state.upload_probe.as_ref().unwrap().requests, 1);
            assert!(state.chunk_requests.is_empty());
        });
        drop(guard);
        let third = direct(job(3).lease.lease_ref());
        let limit = Instant::now() + PATIENCE;
        other.submit(&third, &|| Instant::now() >= limit).unwrap();
    });
    center.with(|state| {
        assert_eq!(state.upload_probe.as_ref().unwrap().requests, 2);
        assert_eq!(state.submissions.len(), 2);
        assert_eq!(state.submissions[0].1.lease, job(1).lease.lease_ref());
        assert_eq!(state.submissions[1].1.lease, job(3).lease.lease_ref());
    });
}

fn chunked_report() -> KproofReport {
    KproofReport {
        kproof_sha256: "a".repeat(64),
        kproof_size_bytes: LARGE as u64,
        encoding: BlobEncoding::Identity,
        encoded_size_bytes: LARGE as u64,
    }
}

#[test]
fn plain_renewal_413_still_loses_the_lease() {
    let center = Center::new();
    center.with(|s| s.jobs.push_back(job(1)));
    let reason = Arc::new(OnceLock::new());
    let stopped = Arc::clone(&reason);
    let engine = FakeEngine::new(move |job, control| {
        let result = until_cancelled(job, control);
        stopped.set(control.stop_reason()).unwrap();
        result
    });
    drive(&center, &engine, &FakeHost::default(), quick(), |_| {
        center.wait("started", |s| !s.starts.is_empty());
        center.with(|s| {
            s.renews.clear();
            s.refuse.insert(PATH_RENEW, EdgeErrorCode::PayloadTooLarge);
        });
        wait_until("plain renewal refused", PATIENCE, || reason.get().is_some());
    });
    assert_eq!(reason.get(), Some(&Some(Stop::LeaseLost)));
    center.with(|s| {
        assert_eq!(s.renews.len(), 1);
        assert!(s.queued_reports.is_empty());
        assert!(s.submitted_leases.is_empty());
    });
}

/// A 只占队首，不占上传线程。B 确实入队后，模拟续租线程发布预约超限。
fn queued_refusal_before_send(
    first: Option<Stop>,
    intervene: impl FnOnce(&JobControl, &Center),
) -> Center {
    use std::io::Seek as _;

    let center = Center::new();
    let engine = FakeEngine::new(|_, _| unreachable!());
    let host = FakeHost::default();
    let shutdown = AtomicBool::new(first == Some(Stop::Shutdown));
    let settings = Settings {
        shutdown_submit: PATIENCE,
        ..quick()
    };
    let runner = Runner::new(
        center.client(),
        &engine,
        &host,
        profile(),
        settings,
        &shutdown,
    );
    let lease = upload_job(2).lease.lease_ref();
    runner.client.start(&lease).unwrap();
    let control = JobControl::new(Instant::now() + PATIENCE);
    if let Some(reason) = first {
        control.stop(reason);
    }
    assert!(!control.lease_over());

    let report = chunked_report();
    let file = tempfile::tempfile().unwrap();
    file.set_len(report.encoded_size_bytes).unwrap();
    let mut cursor = file.try_clone().unwrap();
    let mut submission = Submission::from(EdgeResult::KproofUploaded(report.clone()));
    submission.chunk_file = Some(file);
    thread::scope(|scope| {
        let front = runner
            .client
            .chunk_session(&job(1).lease.lease_ref(), &report, &|| false)
            .unwrap();
        let sender =
            scope.spawn(|| runner.submit(&lease, &control, Instant::now(), submission, false));
        wait_until("second session queued", PATIENCE, || {
            runner.client.chunk_session_depth() == 2
        });
        // Finish setting up the scenario before the sender can observe TooLarge.
        let mut renewal = lock(&control.queued_renewal);
        *renewal = QueuedRenewal::TooLarge;
        intervene(&control, &center);
        drop(renewal);
        sender.join().unwrap();
        assert_eq!(runner.client.chunk_session_depth(), 1);
        drop(front);
    });
    assert_eq!(runner.client.chunk_session_depth(), 0);
    assert_eq!(runner.client.upload_depth(), 0);
    assert_eq!(cursor.stream_position().unwrap(), 0, "read the first chunk");
    center.with(|s| assert!(s.chunk_leases.is_empty()));
    center
}

#[test]
fn queued_413_cannot_override_cancellation_lease_loss_or_local_expiry() {
    for first in [None, Some(Stop::Shutdown), Some(Stop::LowBattery)] {
        for loss in [Some(Stop::Cancelled), Some(Stop::LeaseLost), None] {
            let center = queued_refusal_before_send(first, |control, _| {
                if let Some(reason) = loss {
                    control.stop(reason);
                } else {
                    *lock(&control.deadline) = Instant::now();
                }
                assert_eq!(control.stop_reason(), first.or(loss));
                assert!(control.lease_over(), "{first:?} then {loss:?}");
            });
            center.with(|s| assert!(s.submitted_leases.is_empty(), "{first:?} then {loss:?}"));
        }
    }
}

#[test]
fn queued_413_can_still_report_during_shutdown_with_a_live_lease() {
    let center = queued_refusal_before_send(Some(Stop::Shutdown), |_, _| {});
    center.with(|s| assert_eq!(s.submitted_leases, [job(2).lease.lease_ref()]));
    assert!(matches!(
        center.results().as_slice(),
        [EdgeResult::InfraFault(fault)] if fault.failure_class == FailureClass::ResourceLimit
    ));
}

#[test]
fn queued_413_retries_the_same_fault_with_compile_header() {
    use pmev_contract::metrics::{CompileSample, CompileStop};

    let sample = CompileSample {
        wall_ms: 0,
        peak_bytes: 99 * MIB,
        limit_bytes: 100 * MIB,
        stop: CompileStop::Other,
    };
    let center = queued_refusal_before_send(Some(Stop::LowBattery), |control, center| {
        control.compile.set(sample).unwrap();
        center.with(|s| {
            s.lost_replies.insert(PATH_SUBMIT_RESULT, 1);
        });
    });
    center.with(|s| {
        let b = job(2).lease.lease_ref();
        assert_eq!(s.progress, 3, "one start and two submission attempts");
        assert_eq!(s.submitted_leases, [b.clone(), b]);
        let [(body, meta), (retry, _)] = s.submissions.as_slice() else {
            panic!("expected the original submission and its retry");
        };
        assert_eq!(body, retry);
        assert!(matches!(
            &meta.result,
            EdgeResult::InfraFault(fault) if fault.failure_class == FailureClass::ResourceLimit
        ));
        // Only the closing boundary follows the metadata, with no attachments.
        let multipart = std::str::from_utf8(body).unwrap();
        assert_eq!(multipart.matches("\r\n--").count(), 1);

        let expected = serde_json::to_string(&sample).unwrap();
        assert_eq!(s.compile_headers.len(), 2);
        for header in &s.compile_headers {
            assert_eq!(header, &expected);
            let metrics = CompileSample::from_header(header.as_bytes(), meta.elapsed_ms).unwrap();
            assert_eq!(metrics.compile_ms, Some(sample.wall_ms));
            assert_eq!(metrics.peak_bytes, Some(sample.peak_bytes));
            assert_eq!(metrics.memory_signal, None);
        }
    });
}

#[test]
fn busy_center_can_still_be_retried_after_releasing_the_upload_turn() {
    let center = Center::new();
    let first = upload_job(1);
    let second = upload_job(2);
    let a = first.lease.lease_ref();
    let b = second.lease.lease_ref();
    center.with(|s| {
        s.busy_submits = 2;
        s.jobs.extend([first, second]);
    });
    let inner = Arc::clone(&center.inner);
    let second_id = b.lease_id.clone();
    let second_ready = AtomicBool::new(false);
    let mut engine = FakeEngine::new(move |assignment, _| {
        if assignment.lease.lease_id == second_id {
            second_ready.store(true, Ordering::SeqCst);
            // 等中心确定两次拒绝 A，再让 B 在 A 的第二次退避期间交卷。
            wait_until("two busy replies", PATIENCE, || {
                lock(&inner).busy_submits == 0
            });
            certificate_submission(2048)
        } else {
            wait_until("second slot executing", PATIENCE, || {
                second_ready.load(Ordering::SeqCst)
            });
            certificate_submission(4096)
        }
    });
    engine.capabilities.insert("lean4:l1".into());
    let settings = Settings {
        slots: 2,
        ..quick()
    };
    drive(&center, &engine, &FakeHost::default(), settings, |_| {
        wait_until("both results", PATIENCE, || {
            center.with(|s| s.submissions.len() >= 2)
        });
    });
    assert_eq!(engine.executed(), 2);
    center.with(|s| {
        assert_eq!(s.starts.len(), 2);
        assert_eq!(s.submissions.len(), 2);
        assert_eq!(s.submissions[0].1.lease, b);
        assert_eq!(s.submissions[1].1.lease, a);
        let [refused, retry, other, accepted] = s.submit_attempts.as_slice() else {
            panic!(
                "expected A, A, B, A, got {} attempts",
                s.submit_attempts.len()
            );
        };
        assert_eq!(refused.0, a.lease_id);
        assert_eq!(retry.0, a.lease_id);
        assert_eq!(other.0, b.lease_id);
        assert_eq!(accepted.0, a.lease_id);
        for (before, after) in [(refused, retry), (retry, accepted)] {
            assert!(after.1.duration_since(before.1) >= Duration::from_secs(1));
            assert!(before.2 == after.2, "retry changed the request body");
        }
    });
}

#[test]
fn certificate_chunks_support_random_access_and_detect_short_reads() {
    let mut submission = certificate_submission(LARGE);
    let mut upload = ChunkedUpload::take(&mut submission).unwrap();
    assert!(submission.attachments.is_empty() && submission.chunk_file.is_none());
    let mut buffer = Vec::new();
    for index in [2, 0, 1, 2] {
        upload.read_chunk(index, &mut buffer).unwrap();
        assert_eq!(buffer.len() as u64, upload.report.chunk_len(index).unwrap());
        assert!(buffer.capacity() <= KPROOF_CHUNK_BYTES as usize);
        let offset = index as usize * KPROOF_CHUNK_BYTES as usize;
        assert_eq!(buffer[0], (offset / 65_521) as u8);
    }
    upload.body.set_len((LARGE - 1) as u64).unwrap();
    for index in [2, 3] {
        assert!(matches!(
            upload.read_chunk(index, &mut buffer),
            Err(NotSent::Fault(FailureClass::Environment, _))
        ));
    }
    submission.chunk_file = Some(upload.body);
    assert!(ChunkedUpload::take(&mut submission).is_none());
    assert!(fault_detail(&submission.result).contains("invalid certificate file"));
}

/// 让引擎交出一份要分三块的凭证，运行到 `body` 返回。
fn upload_large(center: &Center, body: impl FnOnce(&AtomicBool)) {
    upload(center, LARGE, body);
}

fn upload(center: &Center, len: usize, body: impl FnOnce(&AtomicBool)) {
    center.with(|inner| inner.jobs.push_back(upload_job(1)));
    let mut engine = FakeEngine::new(move |_, _| certificate_submission(len));
    engine.capabilities.insert("lean4:l1".into());
    // 机器很忙时，退出前上报也要来得及。
    let settings = Settings {
        shutdown_submit: Duration::from_secs(6),
        ..quick()
    };
    drive(center, &engine, &FakeHost::default(), settings, body);
    assert_eq!(engine.executed(), 1);
}

#[test]
fn a_large_certificate_is_sent_in_chunks_and_resumed() {
    let center = Center::new();
    center.with(|inner| {
        // Even a negotiated R2 grant covers only direct-sized uploads.
        inner.r2.pin = Some("http://127.0.0.1:1".into());
        inner.r2.advertise = true;
        inner.lost_replies = HashMap::from([(PATH_KPROOF_CHUNK, 2)]);
        inner.lose_at_submit = 1;
    });
    upload_large(&center, |_| {
        center.wait("submission", |inner| !inner.submissions.is_empty());
    });
    center.with(|inner| {
        let (body, meta) = &inner.submissions[0];
        let chunks = &inner.chunks[&meta.lease.lease_id];
        let stored: Vec<u8> = (0..3).flat_map(|index| chunks[&index].clone()).collect();
        assert!(stored == certificate(LARGE));
        assert!(inner.r2.tickets.is_empty());
        // 前两次的答复丢了；补发时先问进度，只发缺的第 0 块。
        assert_eq!(
            inner.chunk_requests,
            [Some(0), None, None, Some(1), Some(2), None, Some(0)]
        );
        assert!(matches!(&meta.result, EdgeResult::KproofUploaded(_)));
        assert!(body.len() < 4096);
        assert!(inner.renews.contains(&ExecutionPhase::ExportingKproof));
    });
}

#[test]
fn a_lost_chunk_reply_does_not_send_the_chunk_again() {
    let center = Center::new();
    upload_large(&center, |_| {
        center.wait("the first request", |inner| {
            !inner.chunk_requests.is_empty()
        });
        center.with(|inner| {
            inner.lost_replies.insert(PATH_KPROOF_CHUNK, 1);
        });
        center.wait("submission", |inner| !inner.submissions.is_empty());
    });
    center.with(|inner| {
        let mut sent: Vec<u32> = inner.chunk_requests.iter().flatten().copied().collect();
        assert!(inner.chunk_requests.len() >= 4, "no reply was lost");
        sent.sort_unstable();
        assert_eq!(sent, [0, 1, 2]);
    });
}

#[test]
fn an_upload_that_cannot_finish_is_an_infrastructure_fault() {
    // 服务端总说没收到；总说摘要不符；拒收；收齐后又总说缺块；整体对不上。
    for (case, class, expected) in [
        (0, FailureClass::Environment, "losing chunk 0"),
        (1, FailureClass::Environment, "cannot upload"),
        (2, FailureClass::ResourceLimit, "too large"),
        (3, FailureClass::Environment, "losing chunks"),
        (4, FailureClass::Environment, "reassemble"),
    ] {
        let center = Center::new();
        center.with(|inner| match case {
            0 => inner.drop_chunks = true,
            1 => {
                inner
                    .refuse
                    .insert(PATH_KPROOF_CHUNK, EdgeErrorCode::InvalidRequest);
            }
            2 => {
                inner
                    .refuse
                    .insert(PATH_KPROOF_CHUNK, EdgeErrorCode::PayloadTooLarge);
            }
            3 => inner.lose_at_submit = usize::MAX,
            _ => inner.reject_whole = true,
        });
        upload_large(&center, |_| {
            center.wait("submission", |inner| !inner.submissions.is_empty());
        });
        let results = center.results();
        assert!(fault_detail(&results[0]).contains(expected), "{results:?}");
        let EdgeResult::InfraFault(fault) = &results[0] else {
            unreachable!()
        };
        assert_eq!(fault.failure_class, class);
        center.with(|inner| assert!(inner.chunk_requests.len() <= 12));
    }
}

#[test]
fn a_direct_certificate_the_center_finds_too_large_becomes_a_resource_fault() {
    let center = Center::new();
    center.with(|inner| inner.too_large_at_submit = true);
    upload(&center, 1000, |_| {
        center.wait("submission", |inner| !inner.submissions.is_empty());
    });
    let results = center.results();
    assert_eq!(results.len(), 1);
    let EdgeResult::InfraFault(fault) = &results[0] else {
        panic!("{results:?}");
    };
    assert_eq!(fault.failure_class, FailureClass::ResourceLimit);
    assert!(fault_detail(&results[0]).contains("too large"));
    center.with(|inner| assert!(inner.chunk_requests.is_empty()));
}

#[test]
fn a_lost_lease_ends_the_upload_without_a_result() {
    for stale in [false, true] {
        let center = Center::new();
        let code = if stale {
            EdgeErrorCode::StaleLease
        } else {
            EdgeErrorCode::ServerBusy
        };
        center.with(|inner| inner.refuse.insert(PATH_KPROOF_CHUNK, code));
        upload_large(&center, |_| {
            center.wait("the upload", |inner| {
                inner.renews.contains(&ExecutionPhase::ExportingKproof)
                    || (stale && inner.claims.len() >= 3)
            });
            center.with(|inner| inner.cancel = true);
            // 又来领单，说明已经放手。
            let claims = center.with(|inner| inner.claims.len());
            center.wait("another claim", |inner| inner.claims.len() > claims);
        });
        assert!(center.results().is_empty());
    }
}

#[test]
fn shutting_down_reports_an_unfinished_upload() {
    let center = Center::new();
    center.with(|inner| {
        inner
            .refuse
            .insert(PATH_KPROOF_CHUNK, EdgeErrorCode::ServerBusy)
    });
    upload_large(&center, |_| {
        center.wait("the upload", |inner| {
            inner.renews.contains(&ExecutionPhase::ExportingKproof)
        });
    });
    let results = center.results();
    assert_eq!(results.len(), 1);
    assert!(
        fault_detail(&results[0]).contains("shut down"),
        "{results:?}"
    );
}
