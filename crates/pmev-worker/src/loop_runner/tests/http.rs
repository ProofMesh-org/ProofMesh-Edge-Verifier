use super::*;
use std::net::TcpStream;
use std::time::SystemTime;

pub(super) fn header<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    text.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

pub(super) fn read_request(stream: &mut TcpStream) -> Option<(String, String, Vec<u8>)> {
    let mut bytes = Vec::new();
    let mut chunk = [0; 16 * 1024];
    let head = loop {
        if let Some(at) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
            break at + 4;
        }
        match stream.read(&mut chunk).ok()? {
            0 => return None,
            n => bytes.extend_from_slice(&chunk[..n]),
        }
    };
    let text = String::from_utf8(bytes[..head].to_vec()).ok()?;
    let length: usize = header(&text, "content-length")?.parse().ok()?;
    let mut body = bytes.split_off(head);
    while body.len() < length {
        match stream.read(&mut chunk).ok()? {
            0 => return None,
            n => body.extend_from_slice(&chunk[..n]),
        }
    }
    let path = text.split(' ').nth(1)?.to_owned();
    Some((path, text, body))
}

pub(super) fn serve(mut stream: TcpStream, inner: &Mutex<Inner>) {
    // Windows 上接受的连接会继承监听套接字的非阻塞模式。
    stream.set_nonblocking(false).unwrap();
    stream.set_read_timeout(Some(PATIENCE)).unwrap();
    let Some((path, headers, body)) = read_request(&mut stream) else {
        return;
    };
    if lock(inner).offline {
        lock(inner).refused_connections += 1;
        return;
    }
    assert_eq!(
        header(&headers, "authorization").unwrap(),
        format!("Bearer {TOKEN}")
    );
    if matches!(
        path.as_str(),
        PATH_KPROOF_UPLOAD_TICKET | PATH_KPROOF_UPLOAD_COMPLETE
    ) {
        assert_eq!(header(&headers, "content-type"), Some("application/json"));
    }
    if ![PATH_HEARTBEAT, PATH_CLAIM, PATH_RENEW].contains(&path.as_str()) {
        lock(inner).progress += 1;
    }
    let (status, reply) = match answer(&path, &headers, &body, inner) {
        Ok(Some(reply)) => (200, reply),
        Ok(None) => (204, Vec::new()),
        Err(code) => {
            let status = match code {
                EdgeErrorCode::Unauthorized => 401,
                EdgeErrorCode::WorkerQuarantined => 403,
                EdgeErrorCode::ServerBusy => 503,
                EdgeErrorCode::InvalidRequest => 400,
                EdgeErrorCode::PayloadTooLarge => 413,
                _ => 409,
            };
            (
                status,
                serde_json::to_vec(&EdgeErrorBody { error: code }).unwrap(),
            )
        }
    };
    if let Some(left) = lock(inner).lost_replies.get_mut(path.as_str()) {
        if *left > 0 {
            *left -= 1;
            return;
        }
    }
    let offer =
        if status == 503 && path == PATH_SUBMIT_RESULT && !lock(inner).submit_attempts.is_empty() {
            "Retry-After: 1\r\n".to_owned()
        } else if path == PATH_CLAIM && lock(inner).r2.advertise {
            format!("{HEADER_KPROOF_UPLOAD}: {KPROOF_UPLOAD_R2_PUT_V1}\r\n")
        } else if path == PATH_HEARTBEAT {
            heartbeat_offer(&lock(inner))
        } else {
            String::new()
        };
    let head = format!(
        "HTTP/1.1 {status} X\r\n{offer}Date: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        httpdate::fmt_http_date(SystemTime::now()),
        reply.len()
    );
    let _ = stream.write_all(&[head.as_bytes(), &reply].concat());
}

fn heartbeat_offer(state: &Inner) -> String {
    let mut offer = String::new();
    if state.advertise_queued {
        offer.push_str(&format!(
            "{HEADER_ACCEPT_QUEUED_KPROOF}: {ACCEPT_QUEUED_KPROOF_VALUE}\r\n"
        ));
    }
    if state.advertise_capacity {
        offer.push_str(&format!(
            "{HEADER_ACCEPT_CAPACITY_REPORT}: {ACCEPT_CAPACITY_REPORT_VALUE}\r\n"
        ));
    }
    offer
}

fn answer(
    path: &str,
    headers: &str,
    body: &[u8],
    inner: &Mutex<Inner>,
) -> Result<Option<Vec<u8>>, EdgeErrorCode> {
    let mut state = lock(inner);
    if let Some(value) = header(headers, pmev_contract::metrics::COMPILE_HEADER) {
        // 记录每次收到的头，包括拒收和丢回包后的重试。
        state.compile_headers.push(value.to_owned());
        assert!(matches!(
            path,
            PATH_SUBMIT_RESULT | PATH_KPROOF_UPLOAD_COMPLETE
        ));
    }
    let refusal = state.refuse.get(path).copied().map_or(Ok(()), Err);
    if !matches!(path, PATH_KPROOF_CHUNK | PATH_SUBMIT_RESULT | PATH_RENEW) {
        refusal?;
    }
    let expires_at_ms = system_now_ms() + state.lease_ms;
    let encoded = match path {
        PATH_HEARTBEAT => {
            let request = HeartbeatRequest::decode(body).unwrap();
            let report = header(headers, HEADER_CAPACITY_REPORT).map(|value| {
                let report: CapacityReport = serde_json::from_str(value).unwrap();
                report.validate().unwrap();
                assert_eq!(request.sandbox_slots_free, report.available_slots);
                report
            });
            state.report_times.push(Instant::now());
            state.reports.push(report);
            state.heartbeats.push(request);
            let reply = HeartbeatResponse {
                protocol_version: EDGE_PROTOCOL_VERSION,
                drain: state.drain,
                next_heartbeat_secs: state.heartbeat_secs,
                need_profile: state.need_profile,
                need_baseline: state.heartbeats.len() == 1,
                custody_challenge: state.custody.take(),
                prewarm_packs: state.prewarm_packs.clone(),
                min_trust_root_version: state.min_trust_root_version,
                trust_root_base_url: state.trust_root_base_url.clone(),
            }
            .encode();
            let hold = state.hold_heartbeat.clone();
            drop(state);
            if let Some(release) = hold {
                wait_until("release heartbeat reply", PATIENCE, || {
                    release.load(Ordering::SeqCst)
                });
            }
            reply
        }
        PATH_CLAIM => {
            let request = ClaimRequest::decode(body).unwrap();
            // 中心只在领单入口取一次容量，长轮询期间后到的心跳不改变这次快照。
            let capacity = state
                .reports
                .last()
                .and_then(Option::as_ref)
                .map(|r| (r.capacity_reason.clone(), r.available_slots));
            state.capacity_at_claim.push(capacity);
            let offer = state
                .match_offers
                .as_ref()
                .map(|profile| center_cap(profile, request.free_ram_mb));
            state.claims.push(request);
            state.claim_times.push(Instant::now());
            state.pending_claims += 1;
            state.peak_claims = state.peak_claims.max(state.pending_claims);
            let until = Instant::now() + Duration::from_millis(state.poll_ms);
            loop {
                let next = state.jobs.iter().position(|job| {
                    offer.is_none_or(|cap| job.execution_spec.memory_cap_mb <= cap)
                });
                if let Some(mut job) = next.and_then(|index| state.jobs.remove(index)) {
                    state.pending_claims -= 1;
                    job.lease.expires_at_ms = system_now_ms() + state.lease_ms;
                    if let Some(cap) = offer {
                        job.execution_spec.memory_cap_mb = cap;
                    }
                    break job.encode();
                }
                if Instant::now() >= until {
                    state.pending_claims -= 1;
                    return Ok(None);
                }
                drop(state);
                thread::sleep(Duration::from_millis(5));
                state = lock(inner);
            }
        }
        PATH_START => {
            let lease = StartRequest::decode(body).unwrap().lease;
            state.started.insert(lease.lease_id.clone());
            state.starts.push(lease);
            let delay = state.start_delay;
            drop(state);
            thread::sleep(delay);
            StartResponse {
                protocol_version: EDGE_PROTOCOL_VERSION,
                expires_at_ms,
            }
            .encode()
        }
        PATH_RENEW => {
            let request = RenewRequest::decode(body).unwrap();
            let started = state.started.contains(&request.lease.lease_id);
            if !started && request.phase != ExecutionPhase::FetchingDeps {
                return Err(EdgeErrorCode::NotStarted);
            }
            let queued = header(headers, HEADER_QUEUED_KPROOF);
            if let Some(value) = queued {
                assert!(state.advertise_queued);
                assert_eq!(request.phase, ExecutionPhase::ExportingKproof);
                assert!(value.len() <= MAX_QUEUED_KPROOF_BYTES);
                state
                    .queued_reports
                    .push((request.lease.clone(), serde_json::from_str(value).unwrap()));
            }
            state.renews.push(request.phase);
            refusal?;
            if let Some(probe) = &mut state.upload_probe {
                if probe.busy {
                    *probe.renewed.entry(request.lease.lease_id).or_default() += 1;
                }
            }
            let cancel = state.cancel || (queued.is_some() && state.cancel_queued);
            if queued.is_some() {
                // 按收到请求时的状态答复，等待期间允许前一单交接。
                let refusal = state.queued_refusal;
                if let Some(release) = state.hold_queued_reply.take() {
                    drop(state);
                    wait_until("release queued renewal", PATIENCE, || {
                        release.load(Ordering::SeqCst)
                    });
                }
                if let Some(code) = refusal {
                    return Err(code);
                }
            }
            RenewResponse {
                protocol_version: EDGE_PROTOCOL_VERSION,
                expires_at_ms,
                cancel,
            }
            .encode()
        }
        PATH_DECLINE => {
            let request = DeclineRequest::decode(body).unwrap();
            if state.started.contains(&request.lease.lease_id) {
                return Err(EdgeErrorCode::AlreadyStarted);
            }
            state.declines.push(request.reason);
            return Ok(None);
        }
        PATH_KPROOF_UPLOAD_TICKET => {
            let ticket = KproofUploadTicketRequest::decode(body).unwrap();
            assert!(state.started.contains(&ticket.lease.lease_id));
            state.r2.ticket(ticket, expires_at_ms).encode()
        }
        PATH_KPROOF_UPLOAD_COMPLETE => {
            let complete = KproofUploadCompleteRequest::decode(body).unwrap();
            assert!(state.started.contains(&complete.submit.lease.lease_id));
            state.r2.complete(complete, body)?.encode()
        }
        PATH_KPROOF_CHUNK => {
            let mark = body.windows(2).position(|w| w == b"\r\n").unwrap();
            let at = body.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
            let len = body[at..].windows(4).position(|w| w == b"\r\n--").unwrap();
            let request = KproofChunkRequest::decode(&body[at..at + len]).unwrap();
            state.chunk_leases.push(request.lease.clone());
            refusal?;
            let id = request.lease.lease_id;
            assert!(state.started.contains(&id));
            if state.chunk_owner.as_ref().is_some_and(|owner| owner != &id) {
                state.chunk_conflicts += 1;
                return Err(EdgeErrorCode::ServerBusy);
            }
            state.chunk_owner = Some(id.clone());
            state
                .chunk_requests
                .push(request.chunk.as_ref().map(|chunk| chunk.index));
            if let Some(chunk) = request.chunk {
                let rest = &body[at + len + 2..];
                let at = rest.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                // 结尾是 `\r\n`、分隔符、`--\r\n`。
                let bytes = &rest[at..rest.len() - mark - 6];
                assert_eq!(
                    request.kproof.chunk_len(chunk.index),
                    Some(bytes.len() as u64)
                );
                assert_eq!(chunk.sha256, hex::encode(sha2::Sha256::digest(bytes)));
                if !state.drop_chunks {
                    state
                        .chunks
                        .entry(id.clone())
                        .or_default()
                        .insert(chunk.index, bytes.to_vec());
                }
                if let Some(release) = state.hold_first_chunk.take() {
                    drop(state);
                    wait_until("release first chunk", PATIENCE, || {
                        release.load(Ordering::SeqCst)
                    });
                    state = lock(inner);
                }
            }
            KproofChunkResponse {
                protocol_version: EDGE_PROTOCOL_VERSION,
                missing: state.missing(&id, &request.kproof),
            }
            .encode()
        }
        PATH_SUBMIT_RESULT => {
            let at = body.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
            let len = body[at..].windows(4).position(|w| w == b"\r\n--").unwrap();
            let meta = SubmitResultRequest::decode(&body[at..at + len]).unwrap();
            state.submitted_leases.push(meta.lease.clone());
            refusal?;
            if !state.started.contains(&meta.lease.lease_id) {
                return Err(EdgeErrorCode::NotStarted);
            }
            let disposition = match meta.result {
                EdgeResult::OomExceededTier(_) => SubmitDisposition::Escalated,
                EdgeResult::InfraFault(_) => SubmitDisposition::Requeued,
                _ => SubmitDisposition::Accepted,
            };
            let id = &meta.lease.lease_id;
            let inline = match &meta.result {
                EdgeResult::DraftPassed(_) => true,
                EdgeResult::KproofUploaded(report) => !report.is_chunked(),
                _ => false,
            };
            if inline && (state.busy_submits > 0 || !state.submit_attempts.is_empty()) {
                state
                    .submit_attempts
                    .push((id.clone(), Instant::now(), body.to_vec()));
                if state.busy_submits > 0 {
                    state.busy_submits -= 1;
                    if let Some((path, code)) = state.refuse_after_busy.take() {
                        state.renews_at_busy = state.renews.len();
                        state.refuse.insert(path, code);
                    }
                    return Err(EdgeErrorCode::ServerBusy);
                }
            }
            let mut hold_reply = None;
            if let EdgeResult::KproofUploaded(report) = &meta.result {
                if let Some(probe) = state.upload_probe.as_mut().filter(|_| !report.is_chunked()) {
                    probe.requests += 1;
                    if probe.busy {
                        probe.collisions += 1;
                        return Err(EdgeErrorCode::ServerBusy);
                    }
                    probe.busy = true;
                    let release = Arc::clone(&probe.release);
                    drop(state);
                    wait_until("release upload slot", PATIENCE, || {
                        release.load(Ordering::SeqCst)
                    });
                    state = lock(inner);
                    state.upload_probe.as_mut().unwrap().busy = false;
                }
                if state.too_large_at_submit {
                    return Err(EdgeErrorCode::PayloadTooLarge);
                }
                if report.is_chunked() {
                    if state.lose_at_submit > 0 {
                        state.lose_at_submit -= 1;
                        state.chunks.get_mut(id).unwrap().remove(&0);
                    }
                    if !state.missing(id, report).is_empty() {
                        return Err(EdgeErrorCode::IncompleteUpload);
                    }
                    if state.reject_whole {
                        state.chunks.remove(id);
                        return Err(EdgeErrorCode::InvalidRequest);
                    }
                    if let Some(release) = state.hold_chunk_submit.clone() {
                        state.chunk_finalizing = true;
                        drop(state);
                        wait_until("release chunk submit", PATIENCE, || {
                            release.load(Ordering::SeqCst)
                        });
                        state = lock(inner);
                        state.chunk_finalizing = false;
                    }
                    hold_reply = state.hold_chunk_reply.take();
                }
            }
            if state.chunk_owner.as_ref() == Some(&meta.lease.lease_id) {
                state.chunk_owner = None;
            }
            state.submissions.push((body.to_vec(), meta));
            if let Some(release) = hold_reply {
                drop(state);
                wait_until("release chunk reply", PATIENCE, || {
                    release.load(Ordering::SeqCst)
                });
            }
            SubmitResultResponse {
                protocol_version: EDGE_PROTOCOL_VERSION,
                disposition,
                retain_kproof_until_ms: None,
            }
            .encode()
        }
        _ => panic!("unexpected path {path}"),
    };
    Ok(Some(encoded.unwrap()))
}

#[test]
fn heartbeat_advertises_queued_and_capacity_independently() {
    let queued = format!("{HEADER_ACCEPT_QUEUED_KPROOF}: {ACCEPT_QUEUED_KPROOF_VALUE}\r\n");
    let capacity = format!("{HEADER_ACCEPT_CAPACITY_REPORT}: {ACCEPT_CAPACITY_REPORT_VALUE}\r\n");
    for (advertise_queued, advertise_capacity, expected) in [
        (false, false, String::new()),
        (true, false, queued.clone()),
        (false, true, capacity.clone()),
        (true, true, format!("{queued}{capacity}")),
    ] {
        let state = Inner {
            advertise_queued,
            advertise_capacity,
            ..Inner::default()
        };
        assert_eq!(heartbeat_offer(&state), expected);
    }
}
