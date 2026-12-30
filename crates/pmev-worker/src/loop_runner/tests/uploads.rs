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
    let bytes = certificate(len);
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
    center.with(|inner| {
        let mut job = job(1);
        job.execution_spec.capability = "lean4:l1".into();
        job.execution_spec.delivery_mode = DeliveryMode::KproofUploadUnder16Mb;
        job.target_payload.target_constants = vec!["t".into()];
        inner.jobs.push_back(job);
    });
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
        let stored: Vec<u8> = (0..3)
            .flat_map(|index| inner.chunks[&index].clone())
            .collect();
        assert!(stored == certificate(LARGE));
        assert!(inner.r2.tickets.is_empty());
        // 前两次的答复丢了；补发时先问进度，只发缺的第 0 块。
        assert_eq!(
            inner.chunk_requests,
            [Some(0), None, None, Some(1), Some(2), None, Some(0)]
        );
        let (body, meta) = &inner.submissions[0];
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
