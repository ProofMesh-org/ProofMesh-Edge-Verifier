#[test]
fn private_upload_requires_bound_direct_proof_and_redacts_grants() {
    let mut ticket = KproofUploadTicketRequest {
        protocol_version: EDGE_PROTOCOL_VERSION,
        worker_id: edge_worker_id("worker"),
        lease: lease(),
        kproof: KproofReport {
            kproof_sha256: HEX64.into(),
            kproof_size_bytes: MAX_DIRECT_KPROOF_BYTES,
            encoded_size_bytes: MAX_DIRECT_KPROOF_BYTES,
            encoding: BlobEncoding::Identity,
        },
        encoded_sha256: HEX64.into(),
    };
    assert_eq!(
        KproofUploadTicketRequest::decode(&ticket.encode().unwrap()).unwrap(),
        ticket
    );
    let mut complete = KproofUploadCompleteRequest {
        protocol_version: EDGE_PROTOCOL_VERSION,
        submit: SubmitResultRequest {
            protocol_version: EDGE_PROTOCOL_VERSION,
            worker_id: ticket.worker_id.clone(),
            lease: lease(),
            elapsed_ms: 5,
            result: EdgeResult::KproofUploaded(ticket.kproof.clone()),
        },
        upload_id: "c".repeat(64),
        encoded_sha256: HEX64.into(),
    };
    assert_eq!(
        KproofUploadCompleteRequest::decode(&complete.encode().unwrap()).unwrap(),
        complete
    );
    complete.submit.protocol_version += 1;
    assert!(complete.encode().is_err());
    complete.submit.protocol_version = EDGE_PROTOCOL_VERSION;
    complete.submit.result = EdgeResult::DraftPassed(DraftPassedReport { diagnostics: None });
    assert!(complete.encode().is_err());
    ticket.encoded_sha256 = "a".repeat(64);
    assert!(ticket.encode().is_err());
    ticket.kproof.encoding = BlobEncoding::Zstd;
    assert!(ticket.encode().is_ok());
    ticket.kproof.encoded_size_bytes += 1;
    assert!(ticket.encode().is_err());
    let mut response = KproofUploadTicketResponse {
        protocol_version: EDGE_PROTOCOL_VERSION,
        upload_id: HEX64.into(),
        put_url: "https://storage.example/key?X-Amz-Signature=private-token".into(),
        expires_at_ms: 42,
    };
    let mut grant = pack("a");
    grant.dictionary_url = Some(response.put_url.clone());
    grant.r2_url = response.put_url.clone();
    assert!(response.encode().is_ok());
    assert!(!format!("{grant:?} {response:?}").contains("private-token"));
    response.put_url = "http://storage.example/unsafe".into();
    assert!(response.encode().is_err());
}

#[test]
fn submissions_reject_contradictions() {
    let messages: Vec<Value> = results()
        .into_iter()
        .map(|r| round_trip(&submit(r)))
        .collect();
    let [failed, oom, infra, _, kproof, quorum] = messages.as_slice() else {
        panic!("six results");
    };
    let long = "x".repeat(MAX_DETAIL_LEN + 1);
    for (valid, pointer, bad) in [
        (failed, "/result/diagnostics", json!(long)),
        (failed, "/lease/epoch", json!(0)),
        (oom, "/result/samples", json!([])),
        (oom, "/result/samples/1/at_ms", json!(0)),
        (oom, "/result/samples/1/rss_mb", json!(8_193)),
        (oom, "/result/peak_rss_mb", json!(0)),
        (infra, "/result/failure_class", json!("proof_rejected")),
        (
            kproof,
            "/result/kproof_size_bytes",
            json!(MAX_KPROOF_BYTES + 1),
        ),
        (kproof, "/result/kproof_size_bytes", json!(0)),
        (kproof, "/result/encoded_size_bytes", json!(0)),
        (
            kproof,
            "/result/encoded_size_bytes",
            json!(MAX_KPROOF_BYTES + 1),
        ),
        (kproof, "/result/encoding", json!("identity")),
        (kproof, "/result/kproof_sha256", json!("0")),
        (quorum, "/result/bao_root_hash", json!("0")),
        (quorum, "/result/local_receipt_size_bytes", json!(0)),
        (quorum, "/result/public_olean_size_bytes", json!(u64::MAX)),
        (quorum, "/result/receipt_summary/verdict", json!("verified")),
        (
            quorum,
            "/result/receipt_summary/target_type_sha256",
            json!([]),
        ),
        (quorum, "/result/receipt_summary/axioms", json!(["a b"])),
        (
            quorum,
            "/result/receipt_summary/kernel_git_rev",
            json!("main"),
        ),
    ] {
        rejects::<SubmitResultRequest>(valid, pointer, bad);
    }
    // serde ignores deny_unknown_fields on the tagged enum itself, but the report
    // types inside still enforce it.
    let mut extra = kproof.clone();
    extra["result"]["trusted"] = json!(true);
    assert!(SubmitResultRequest::decode(extra.to_string().as_bytes()).is_err());

    for result in results() {
        let (formal, draft) = (
            result.fits_capability("lean4:l1"),
            result.fits_capability(DRAFT_CAPABILITY),
        );
        let expected = match result {
            EdgeResult::DraftPassed(_) => (false, true),
            EdgeResult::KproofUploaded(_) | EdgeResult::QuorumReceipt(_) => (true, false),
            _ => (true, true),
        };
        assert_eq!((formal, draft), expected);
    }
}

fn chunked(encoded_size_bytes: u64) -> KproofReport {
    KproofReport {
        kproof_sha256: HEX64.into(),
        kproof_size_bytes: MAX_KPROOF_BYTES,
        encoding: BlobEncoding::Zstd,
        encoded_size_bytes,
    }
}

#[test]
fn chunks_cover_the_certificate_exactly() {
    for size in [
        1,
        KPROOF_CHUNK_BYTES - 1,
        KPROOF_CHUNK_BYTES,
        KPROOF_CHUNK_BYTES + 1,
        MAX_DIRECT_KPROOF_BYTES + 1,
        MAX_KPROOF_BYTES,
    ] {
        let report = chunked(size);
        let count = report.chunk_count();
        let lengths: Vec<u64> = (0..count).map(|i| report.chunk_len(i).unwrap()).collect();
        assert_eq!(lengths.iter().sum::<u64>(), size);
        let (last, full) = lengths.split_last().unwrap();
        assert!(full.iter().all(|len| *len == KPROOF_CHUNK_BYTES) && *last >= 1);
        assert_eq!(report.chunk_len(count), None);
        assert_eq!(report.chunk_len(u32::MAX), None);
    }
    assert_eq!(chunked(MAX_KPROOF_BYTES).chunk_count(), MAX_KPROOF_CHUNKS);
    assert_eq!(MAX_KPROOF_CHUNKS, 32);
    // Sizes a decoder would refuse must not overflow either.
    assert_eq!(chunked(0).chunk_count(), 0);
    assert_eq!(chunked(0).chunk_len(0), None);
    assert_eq!(chunked(u64::MAX).chunk_count(), u32::MAX);
    assert!(!chunked(MAX_DIRECT_KPROOF_BYTES).is_chunked());
    assert!(chunked(MAX_DIRECT_KPROOF_BYTES + 1).is_chunked());
}

#[test]
fn chunk_messages_are_checked() {
    let mut request = KproofChunkRequest {
        protocol_version: 2,
        worker_id: "draft-a1b2c3d4e5f6".into(),
        lease: lease(),
        kproof: chunked(MAX_DIRECT_KPROOF_BYTES + 1),
        chunk: Some(ChunkRef {
            index: 2,
            sha256: HEX64.into(),
        }),
    };
    let valid = round_trip(&request);
    for (pointer, bad) in [
        ("/worker_id", json!("someone")),
        ("/lease/lease_id", json!("lease-0000000000000000")),
        ("/chunk/index", json!(3)),
        ("/chunk/sha256", json!("0")),
        // Fits into submit-result.
        ("/kproof/encoded_size_bytes", json!(MAX_DIRECT_KPROOF_BYTES)),
        ("/kproof/encoded_size_bytes", json!(MAX_KPROOF_BYTES + 1)),
        ("/kproof/encoding", json!("identity")),
    ] {
        rejects::<KproofChunkRequest>(&valid, pointer, bad);
    }
    request.chunk = None;
    round_trip(&request);

    let answer = |missing| KproofChunkResponse {
        protocol_version: 2,
        missing,
    };
    round_trip(&answer(vec![]));
    round_trip(&answer((0..MAX_KPROOF_CHUNKS).collect()));
    for bad in [vec![1, 0], vec![1, 1], vec![MAX_KPROOF_CHUNKS]] {
        assert!(answer(bad).encode().is_err());
    }
}

/// The server answers this one with `payload_too_large`.
#[test]
fn oversized_certificates_are_told_apart() {
    let valid = round_trip(&submit(EdgeResult::KproofUploaded(chunked(
        MAX_KPROOF_BYTES,
    ))));
    let decode = |pointer: &str, value: Value| {
        let mut message = valid.clone();
        *message.pointer_mut(pointer).unwrap() = value;
        SubmitResultRequest::decode(message.to_string().as_bytes()).unwrap_err()
    };
    for field in ["/result/kproof_size_bytes", "/result/encoded_size_bytes"] {
        assert!(decode(field, json!(MAX_KPROOF_BYTES + 1)).is_kproof_too_large());
        assert!(!decode(field, json!(0)).is_kproof_too_large());
    }
    assert!(!decode("/result/kproof_sha256", json!("0")).is_kproof_too_large());
}
