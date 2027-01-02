use super::*;

fn two_slot_engine() -> FakeEngine {
    let second = job(2).lease.lease_id;
    let mut engine = FakeEngine::new(move |job, _| {
        let tag = u8::from(job.lease.lease_id == second);
        tagged_submission(LARGE + usize::from(tag), tag)
    });
    engine.capabilities.insert("lean4:l1".into());
    engine
}

fn assert_queued_fault(body: &[u8], meta: &SubmitResultRequest) {
    let EdgeResult::InfraFault(fault) = &meta.result else {
        panic!("expected a resource fault, got {:?}", meta.result);
    };
    assert_eq!(fault.failure_class, FailureClass::ResourceLimit);
    assert_eq!(
        fault_detail(&meta.result),
        "the center refused the certificate as too large"
    );
    // The closing boundary must immediately follow the metadata, with no attachment.
    let body = std::str::from_utf8(body).unwrap();
    let boundary = body.lines().next().unwrap();
    let (headers, payload) = body.split_once("\r\n\r\n").unwrap();
    assert!(headers.contains(&format!("name=\"{PART_META}\"")));
    let json = String::from_utf8(meta.encode().unwrap()).unwrap();
    assert_eq!(payload, format!("{json}\r\n{boundary}--\r\n"));
}

#[test]
fn queued_413_reports_resource_limit_without_losing_the_lease() {
    let center = Center::new();
    let first = Arc::new(AtomicBool::new(false));
    center.with(|s| {
        s.hold_first_chunk = Some(Arc::clone(&first));
        s.advertise_queued = true;
        s.queued_refusal = Some(EdgeErrorCode::PayloadTooLarge);
        s.jobs.push_back(upload_job(1));
    });
    let a = job(1).lease.lease_ref();
    let b = job(2).lease.lease_ref();
    let engine = two_slot_engine();
    let host = FakeHost::default();
    let shutdown = AtomicBool::new(false);
    let settings = Settings {
        slots: 2,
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
    thread::scope(|scope| {
        scope.spawn(|| runner.run());
        let _stop = Done(&shutdown);
        let release = Done(&first);
        center.wait("A's first chunk", |s| !s.chunk_requests.is_empty());
        center.with(|s| s.jobs.push_back(upload_job(2)));
        center.wait("B's queued renewal", |s| !s.queued_reports.is_empty());
        wait_until("B left the queue after 413", PATIENCE, || {
            runner.client.chunk_session_depth() == 1
        });
        center.with(|s| {
            assert_eq!(s.starts, [a.clone(), b.clone()]);
            assert_eq!(s.chunk_owner.as_ref(), Some(&a.lease_id));
            assert_eq!(s.chunk_requests, [Some(0)]);
            assert_eq!(s.chunk_leases.as_slice(), std::slice::from_ref(&a));
        });
        // Parallel tests share two HTTP threads. Don't hold A while waiting for B's POST.
        drop(release);
        wait_until("both slots and queues released", PATIENCE, || {
            lock(&runner.running).jobs == 0
                && runner.client.chunk_session_depth() == 0
                && runner.client.upload_depth() == 0
        });
    });

    assert_eq!(engine.executed(), 2);
    center.with(|s| {
        assert_eq!(s.queued_reports.len(), 1);
        let (lease, hint) = &s.queued_reports[0];
        assert_eq!(lease, &b);
        assert_eq!(hint.kproof_size_bytes, (LARGE + 1) as u64);
        assert_eq!(hint.encoded_size_bytes, hint.kproof_size_bytes);
        assert_eq!(s.chunk_conflicts, 0);
        assert_eq!(s.chunk_requests, [Some(0), Some(1), Some(2)]);
        assert_eq!(s.chunk_leases, [a.clone(), a.clone(), a.clone()]);
        assert!(s.chunk_owner.is_none());
        assert_eq!(
            s.submitted_leases.len(),
            2,
            "expected one submission per started lease, got {:?}",
            s.submitted_leases
        );
        assert_eq!(s.submissions.len(), 2);
        let (body, meta) = s.submissions.iter().find(|(_, m)| m.lease == b).unwrap();
        assert_queued_fault(body, meta);
        let (_, meta) = s.submissions.iter().find(|(_, m)| m.lease == a).unwrap();
        let EdgeResult::KproofUploaded(report) = &meta.result else {
            panic!("expected A's certificate");
        };
        assert_eq!(report.kproof_size_bytes, LARGE as u64);
        let mut digest = sha2::Sha256::new();
        for part in 0..report.chunk_count() {
            digest.update(&s.chunks[&a.lease_id][&part]);
        }
        assert_eq!(hex::encode(digest.finalize()), report.kproof_sha256);
    });
}

#[test]
fn two_slots_queue_large_certificates_through_repair_and_final_submit() {
    let center = Center::new();
    let first = Arc::new(AtomicBool::new(false));
    let submit = Arc::new(AtomicBool::new(false));
    center.with(|s| {
        s.hold_first_chunk = Some(Arc::clone(&first));
        s.advertise_queued = true;
        s.hold_chunk_submit = Some(Arc::clone(&submit));
        s.lose_at_submit = 1;
        s.jobs.push_back(upload_job(1));
    });
    let engine = two_slot_engine();
    let settings = Settings {
        slots: 2,
        ..quick()
    };
    let host = FakeHost::default();
    let repaired = [Some(0), Some(1), Some(2), None, Some(0)];
    drive_with_client(&center, &engine, &host, settings, |_, client| {
        let (release_first, release_submit) = (Done(&first), Done(&submit));
        center.wait("first chunk", |s| !s.chunk_requests.is_empty());
        center.with(|s| s.jobs.push_back(upload_job(2)));
        wait_until("second session queued", PATIENCE, || {
            client.chunk_session_depth() == 2
        });

        center.wait("size on a waiting renewal", |s| {
            !s.queued_reports.is_empty()
        });

        // 首块回包前和补块后的最终确认前，第二单都只能在本地等。
        let check = |expected: &[Option<u32>]| {
            assert_eq!(client.chunk_session_depth(), 2);
            center.with(|s| {
                assert_eq!(s.chunk_owner.as_ref(), Some(&job(1).lease.lease_id));
                assert_eq!(s.chunk_conflicts, 0, "same-worker HTTP 503");
                assert_eq!(s.chunk_requests, expected);
                assert_eq!(s.chunks.len(), 1);
                assert!(s.submissions.is_empty());
            });
        };
        check(&[Some(0)]);
        drop(release_first);
        center.wait("final submit after repair", |s| s.chunk_finalizing);
        check(&repaired);
        drop(release_submit);
        center.wait("both certificates", |s| s.submissions.len() == 2);
        wait_until("both sessions released", PATIENCE, || {
            client.chunk_session_depth() == 0
        });
    });

    assert_eq!(engine.executed(), 2);
    center.with(|s| {
        assert_eq!(s.chunk_conflicts, 0, "same-worker HTTP 503");
        assert_eq!(
            s.chunk_requests[repaired.len()..],
            [Some(0), Some(1), Some(2)]
        );
        assert_eq!(s.submissions.len(), 2);
        for (index, (_, meta)) in s.submissions.iter().enumerate() {
            assert_eq!(meta.lease, job(index as u64 + 1).lease.lease_ref());
            let EdgeResult::KproofUploaded(report) = &meta.result else {
                panic!("expected a certificate for {:?}", meta.lease);
            };
            assert_eq!(report.kproof_size_bytes, (LARGE + index) as u64);
            if index == 1 {
                assert!(s
                    .queued_reports
                    .iter()
                    .all(|(lease, hint)| { lease == &meta.lease && hint == report }));
            }
            let stored = &s.chunks[&meta.lease.lease_id];
            assert_eq!(stored[&2].len(), index + 1);
            let mut digest = sha2::Sha256::new();
            for part in 0..report.chunk_count() {
                digest.update(&stored[&part]);
            }
            assert_eq!(hex::encode(digest.finalize()), report.kproof_sha256);
        }
    });
}

// Hold the first reply until the other upload is definitely waiting. A slow
// direct request must not consume a live certificate's progress window, but
// a rejected chunk must release the slot before waiting for its retry.
#[test]
fn mixed_upload_yields_after_contiguous_chunks_or_before_backoff() {
    for rejected in [false, true] {
        let center = Center::new();
        let first = Arc::new(AtomicBool::new(false));
        let direct = Arc::new(AtomicBool::new(false));
        center.with(|s| {
            s.hold_first_chunk = Some(Arc::clone(&first));
            s.drop_chunks = rejected;
            s.upload_probe = Some(UploadProbe {
                release: Arc::clone(&direct),
                ..Default::default()
            });
            s.jobs.push_back(upload_job(1));
        });
        let owner = job(1).lease.lease_id;
        let mut engine = FakeEngine::new(move |j, _| {
            certificate_submission(if j.lease.lease_id == owner {
                LARGE
            } else {
                4096
            })
        });
        engine.capabilities.insert("lean4:l1".into());
        let host = FakeHost::default();
        let settings = Settings {
            slots: 2,
            ..quick()
        };
        drive_with_client(&center, &engine, &host, settings, |_, client| {
            let (release_first, release_direct) = (Done(&first), Done(&direct));
            center.wait("first chunk", |s| !s.chunk_requests.is_empty());
            center.with(|s| {
                s.drop_chunks = false;
                s.jobs.push_back(upload_job(2));
            });
            wait_until("direct attachment queued", PATIENCE, || {
                client.upload_depth() == 2
            });
            drop(release_first);
            center.wait("direct attachment", |s| {
                s.upload_probe.as_ref().unwrap().busy
            });
            let observed = center.with(|s| s.chunk_requests.clone());
            drop(release_direct);
            center.wait("both submitted", |s| s.submissions.len() >= 2);
            if rejected {
                assert_eq!(observed, [Some(0)]);
            } else {
                assert_eq!(observed, [Some(0), Some(1), Some(2)]);
            }
        });
        assert_eq!(engine.executed(), 2);
        center.with(|s| {
            assert_eq!(s.submissions.len(), 2);
            assert_ne!(s.submissions[0].1.lease, s.submissions[1].1.lease);
            assert_eq!(s.chunk_conflicts, 0);
            assert_eq!(s.upload_probe.as_ref().unwrap().requests, 1);
        });
    }
}

fn assert_only_first_certificate(s: &Inner, first: &LeaseRef) {
    assert!(s.chunk_owner.is_none());
    assert_eq!(s.chunk_conflicts, 0);
    assert_eq!(s.chunk_requests, [Some(0), Some(1), Some(2)]);
    assert_eq!(s.chunk_leases, vec![first.clone(); 3]);
    assert_eq!(s.submitted_leases.as_slice(), std::slice::from_ref(first));
    assert_eq!(s.submissions.len(), 1);
    assert!(matches!(
        s.submissions[0].1.result,
        EdgeResult::KproofUploaded(_)
    ));
}

#[test]
fn promoted_successor_waits_for_queued_renewal_before_reading_first_chunk() {
    use std::io::{Seek, SeekFrom};

    for too_large in [true, false] {
        let center = Center::new();
        let submit = Arc::new(AtomicBool::new(false));
        let renew = Arc::new(AtomicBool::new(false));
        center.with(|s| {
            s.advertise_queued = true;
            s.hold_chunk_submit = Some(Arc::clone(&submit));
            s.hold_queued_reply = Some(Arc::clone(&renew));
            s.queued_refusal = too_large.then_some(EdgeErrorCode::PayloadTooLarge);
            s.jobs.push_back(upload_job(1));
        });
        let a = job(1).lease.lease_ref();
        let b = job(2).lease.lease_ref();
        let second_id = b.lease_id.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let mut engine = two_slot_engine();
        let execute = engine.execute;
        engine.execute = Box::new(move |job, control| {
            let submission = execute(job, control);
            if job.lease.lease_id == second_id {
                // try_clone shares the file offset. Even a complete upload ends
                // at EOF, never at this marker inside the first chunk.
                let mut cursor = submission.chunk_file.as_ref().unwrap().try_clone().unwrap();
                cursor.seek(SeekFrom::Start(1)).unwrap();
                tx.send(cursor).unwrap();
            }
            submission
        });
        let host = FakeHost::default();
        let settings = Settings {
            slots: 2,
            ..quick()
        };
        drive_with_client(&center, &engine, &host, settings, |_, client| {
            let (release_submit, release_renew) = (Done(&submit), Done(&renew));
            center.wait("A finalizing", |s| s.chunk_finalizing);
            center.with(|s| s.jobs.push_back(upload_job(2)));
            center.wait("B renewal held", |s| !s.queued_reports.is_empty());
            let mut cursor = rx.try_recv().unwrap();
            assert_eq!(client.chunk_session_depth(), 2);
            let claims = center.with(|s| s.claims.len());
            drop(release_submit);

            // A's slot has finished and polled again. B now owns the session,
            // but its reservation is still in flight.
            center.wait("A polling again", |s| s.claims.len() >= claims + 2);
            assert_eq!(client.chunk_session_depth(), 1);
            assert_eq!(client.upload_depth(), 0);
            assert_eq!(cursor.stream_position().unwrap(), 1);
            center.with(|s| assert_only_first_certificate(s, &a));
            drop(release_renew);
            center.wait("B submitted", |s| s.submissions.len() >= 2);
            wait_until("both queues empty", PATIENCE, || {
                client.chunk_session_depth() == 0 && client.upload_depth() == 0
            });
            let expected = if too_large { 1 } else { (LARGE + 1) as u64 };
            assert_eq!(cursor.stream_position().unwrap(), expected);
        });
        center.with(|s| {
            assert_eq!(s.chunk_conflicts, 0);
            assert_eq!(s.queued_reports.len(), 1);
            assert_eq!(s.queued_reports[0].0, b);
            assert_eq!(s.submitted_leases, [a, b.clone()]);
            assert_eq!(s.submissions.len(), 2);
            let (body, meta) = &s.submissions[1];
            assert_eq!(meta.lease, b);
            if too_large {
                assert_eq!(s.chunk_leases.len(), 3);
                assert_queued_fault(body, meta);
            } else {
                assert_eq!(s.chunk_leases[3..], vec![b; 3]);
                assert_eq!(s.chunk_requests[3..], [Some(0), Some(1), Some(2)]);
                let EdgeResult::KproofUploaded(report) = &meta.result else {
                    panic!("expected B's certificate");
                };
                assert_eq!(report, &s.queued_reports[0].1);
            }
        });
    }
}

#[test]
fn queued_cancellation_after_center_releases_owner_discards_successor() {
    for stale in [false, true] {
        let center = Center::new();
        let reply = Arc::new(AtomicBool::new(false));
        center.with(|s| {
            s.advertise_queued = true;
            s.hold_chunk_reply = Some(Arc::clone(&reply));
            s.cancel_queued = !stale;
            s.queued_refusal = stale.then_some(EdgeErrorCode::StaleLease);
            s.jobs.push_back(upload_job(1));
        });
        let a = job(1).lease.lease_ref();
        let b = job(2).lease.lease_ref();
        let engine = two_slot_engine();
        let host = FakeHost::default();
        let settings = Settings {
            slots: 2,
            ..quick()
        };
        drive_with_client(&center, &engine, &host, settings, |_, client| {
            let release = Done(&reply);
            center.wait("A accepted", |s| !s.submissions.is_empty());
            assert_eq!(client.chunk_session_depth(), 1);
            center.with(|s| {
                assert_only_first_certificate(s, &a);
                s.jobs.push_back(upload_job(2));
            });
            center.wait("B renewal cancelled", |s| !s.queued_reports.is_empty());
            wait_until("B leaves before A gets its reply", PATIENCE, || {
                client.chunk_session_depth() == 1
            });
            center.with(|s| assert_only_first_certificate(s, &a));
            drop(release);
            wait_until("A released", PATIENCE, || {
                client.chunk_session_depth() == 0 && client.upload_depth() == 0
            });
        });
        center.with(|s| {
            assert_only_first_certificate(s, &a);
            assert_eq!(s.queued_reports.len(), 1);
            assert_eq!(s.queued_reports[0].0, b);
            assert_eq!(s.starts, [a, b]);
        });
    }
}
