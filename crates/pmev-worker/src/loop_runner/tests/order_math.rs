//! 仅供假中心演练。借用正式任务的传输格式，附件是整数算例的 JSON，
//! 不是 Lean 凭证，下面的复算也不能代替中心内核终审。

use super::*;
use base64::engine::general_purpose::STANDARD;

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SimulatedSum {
    lease: LeaseRef,
    target: TargetPayload,
    sum: u32,
}

pub(super) fn assignment(number: u64) -> ClaimAssignment {
    let mut task = job(number);
    task.execution_spec.capability = "lean4:l1".into();
    task.execution_spec.delivery_mode = DeliveryMode::KproofUploadUnder16Mb;
    task.target_payload.target_constants = vec!["SimulatedSum".into()];
    let source = format!("test-only sum 1..={}", number % 100 + 1);
    task.target_payload.assembled_lean_source_zst_b64 =
        STANDARD.encode(zstd::bulk::compress(source.as_bytes(), 1).unwrap());
    task
}

fn upper_bound(task: &ClaimAssignment) -> Option<u32> {
    if task.execution_spec.capability != "lean4:l1"
        || task.execution_spec.delivery_mode != DeliveryMode::KproofUploadUnder16Mb
        || task.target_payload.target_constants != ["SimulatedSum"]
    {
        return None;
    }
    let packed = STANDARD
        .decode(&task.target_payload.assembled_lean_source_zst_b64)
        .ok()?;
    let source = zstd::bulk::decompress(&packed, 32).ok()?;
    let n = std::str::from_utf8(&source)
        .ok()?
        .strip_prefix("test-only sum 1..=")?
        .parse::<u8>()
        .ok()?;
    (1..=100).contains(&n).then_some(u32::from(n))
}

pub(super) fn solve(task: &ClaimAssignment, wrong: bool) -> Submission {
    let Some(n) = upper_bound(task) else {
        return infra_fault(FailureClass::Environment, "invalid test sum");
    };
    // 故意算错时也按错值生成完整附件和摘要，让复核必须检查算术。
    let sum = (1..=n).sum::<u32>() + u32::from(wrong);
    let bytes = serde_json::to_vec(&SimulatedSum {
        lease: task.lease.lease_ref(),
        target: task.target_payload.clone(),
        sum,
    })
    .unwrap();
    let mut submission = Submission::from(EdgeResult::KproofUploaded(KproofReport {
        kproof_sha256: hex::encode(sha2::Sha256::digest(&bytes)),
        kproof_size_bytes: bytes.len() as u64,
        encoding: BlobEncoding::Identity,
        encoded_size_bytes: bytes.len() as u64,
    }));
    submission.attachments.push((PART_KPROOF, bytes));
    submission
}

// 只识别当前 EdgeClient 发送的两段直传格式。第一段必须与假中心解出的元数据一致。
fn prefix(marker: &str, meta: &SubmitResultRequest) -> Option<String> {
    let json = String::from_utf8(meta.encode().ok()?).ok()?;
    Some(format!(
        "{marker}\r\nContent-Disposition: form-data; name=\"{PART_META}\"\r\n\
         Content-Type: application/json\r\n\r\n{json}\r\n\
         {marker}\r\nContent-Disposition: form-data; name=\"{PART_KPROOF}\"\r\n\
         Content-Type: application/octet-stream\r\n\r\n"
    ))
}

pub(crate) fn attachment<'a>(meta: &SubmitResultRequest, body: &'a [u8]) -> Option<&'a [u8]> {
    // Only the multipart header is text. The Lean fixture may contain arbitrary bytes.
    let end = body.windows(2).position(|pair| pair == b"\r\n")?;
    let marker = std::str::from_utf8(&body[..end]).ok()?;
    if marker.strip_prefix("--")?.is_empty() {
        return None;
    }
    body.strip_prefix(prefix(marker, meta)?.as_bytes())?
        .strip_suffix(format!("\r\n{marker}--\r\n").as_bytes())
}

pub(super) fn review(task: &ClaimAssignment, meta: &SubmitResultRequest, body: &[u8]) -> bool {
    let EdgeResult::KproofUploaded(report) = &meta.result else {
        return false;
    };
    let Some(bytes) = attachment(meta, body) else {
        return false;
    };
    if meta.worker_id != edge_worker_id(TOKEN)
        || meta.lease != task.lease.lease_ref()
        || report.encoding != BlobEncoding::Identity
        || report.encoded_size_bytes != bytes.len() as u64
        || report.kproof_size_bytes != bytes.len() as u64
        || report.kproof_sha256 != hex::encode(sha2::Sha256::digest(bytes))
    {
        return false;
    }
    let Ok(received) = serde_json::from_slice::<SimulatedSum>(bytes) else {
        return false;
    };
    // 从派题时留存的原件取 n，用等差数列公式复算，不信任附件里的题目。
    received.lease == meta.lease
        && received.target == task.target_payload
        && upper_bound(task).is_some_and(|n| received.sum == n * (n + 1) / 2)
}

fn envelope(task: &ClaimAssignment, wrong: bool) -> (SubmitResultRequest, Vec<u8>) {
    let submission = solve(task, wrong);
    let meta = SubmitResultRequest {
        protocol_version: EDGE_PROTOCOL_VERSION,
        worker_id: edge_worker_id(TOKEN),
        lease: task.lease.lease_ref(),
        elapsed_ms: 1,
        result: *submission.result,
    };
    let mut body = prefix("--test", &meta).unwrap().into_bytes();
    body.extend_from_slice(&submission.attachments[0].1);
    body.extend_from_slice(b"\r\n--test--\r\n");
    (meta, body)
}

#[test]
fn simulated_worker_uses_the_claimed_input_independently_of_the_lease_number() {
    let mut task = assignment(17);
    task.target_payload = assignment(99).target_payload;
    let (meta, body) = envelope(&task, false);
    let bytes = attachment(&meta, &body).unwrap();
    let received: SimulatedSum = serde_json::from_slice(bytes).unwrap();
    assert_eq!(received.sum, 5050);
    assert!(review(&task, &meta, &body));
    task.target_payload.assembled_lean_source_zst_b64.clear();
    let missing = solve(&task, false);
    assert!(matches!(*missing.result, EdgeResult::InfraFault(_)));
}

#[test]
fn simulated_review_recomputes_even_with_a_matching_digest() {
    for number in [100, 36, 99] {
        let task = assignment(number);
        let (meta, body) = envelope(&task, false);
        assert!(review(&task, &meta, &body));
        let (wrong, body) = envelope(&task, true);
        assert!(!review(&task, &wrong, &body));
    }
}

#[test]
fn simulated_review_requires_the_original_task_lease_and_intact_attachment() {
    let task = assignment(17);
    let (meta, mut body) = envelope(&task, false);
    let mut other = task.clone();
    other.target_payload = assignment(18).target_payload;
    assert!(!review(&other, &meta, &body));
    let mut renamed = task.clone();
    renamed.target_payload.target_module = Some("Other".into());
    assert!(!review(&renamed, &meta, &body));
    // 相同题目，另一份租约。
    assert!(!review(&assignment(117), &meta, &body));
    assert!(!review(&task, &meta, &[]));
    let start = prefix("--test", &meta).unwrap().len();
    let mut mismatch = meta.clone();
    let EdgeResult::KproofUploaded(report) = &mut mismatch.result else {
        unreachable!()
    };
    report.kproof_sha256 = "0".repeat(64);
    let mut bad_digest = prefix("--test", &mismatch).unwrap().into_bytes();
    bad_digest.extend_from_slice(&body[start..]);
    assert!(!review(&task, &mismatch, &bad_digest));
    body.insert(start, b' ');
    assert!(!review(&task, &meta, &body));
    body.truncate(start);
    body.extend_from_slice(b"\r\n--test--\r\n");
    assert!(!review(&task, &meta, &body));
}
