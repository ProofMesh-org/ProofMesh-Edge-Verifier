//! 结果提交、分块续传和 R2 上传。

use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::sync::Arc;
use std::thread;
use std::time::Instant;

use pmev_contract::edge_v2::*;
use pmev_contract::pm_v1::FailureClass;

use super::{infra_fault, JobControl, JobEngine, QueuedRenewal, Runner, Submission, TICK};
use crate::client::{CallError, ChunkSession, EncodedSubmission, QueuedFaultGuard};

const CERTIFICATE_TOO_LARGE: &str = "the center refused the certificate as too large";
const UPLOAD_STOPPED: &str = "the worker shut down before the certificate was uploaded";

/// 要分块发送的凭证。
pub(super) struct ChunkedUpload {
    pub(super) report: KproofReport,
    pub(super) body: fs::File,
    /// 每一块送达后仍被要求重发的次数。
    strikes: Vec<u8>,
    /// 声称收齐、提交时又说缺块的次数。
    rounds: u8,
}

/// 分块上传没有完成的原因。
#[derive(Debug)]
pub(super) enum NotSent {
    /// 租约已失效或任务被取消，结果作废。
    LeaseOver,
    Fault(FailureClass, String),
}

impl ChunkedUpload {
    const MAX_STRIKES: u8 = 3;

    /// 凭证太大时把附件从提交里取出来，留下只含元数据的提交。
    pub(super) fn take(submission: &mut Submission) -> Option<Self> {
        let EdgeResult::KproofUploaded(report) = &*submission.result else {
            return None;
        };
        if !report.is_chunked() {
            return None;
        }
        let Some(body) = submission.chunk_file.take().filter(|file| {
            report.chunk_count() <= MAX_KPROOF_CHUNKS
                && file
                    .metadata()
                    .is_ok_and(|m| m.len() == report.encoded_size_bytes)
        }) else {
            *submission = infra_fault(FailureClass::Environment, "invalid certificate file");
            return None;
        };
        Some(Self {
            strikes: vec![0; report.chunk_count() as usize],
            rounds: 0,
            report: report.clone(),
            body,
        })
    }

    /// 中心可在提交时再次索要任意块，不能依赖上次读取的位置。
    pub(super) fn read_chunk(&mut self, index: u32, buffer: &mut Vec<u8>) -> Result<(), NotSent> {
        let unreadable = || {
            NotSent::Fault(
                FailureClass::Environment,
                "cannot read a certificate chunk".into(),
            )
        };
        let len = self.report.chunk_len(index).ok_or_else(unreadable)? as usize;
        if len > buffer.capacity() {
            buffer.try_reserve_exact(len - buffer.len()).map_err(|_| {
                NotSent::Fault(FailureClass::ResourceLimit, "chunk buffer is full".into())
            })?;
        }
        buffer.resize(len, 0);
        self.body
            .seek(SeekFrom::Start(u64::from(index) * KPROOF_CHUNK_BYTES))
            .and_then(|_| self.body.read_exact(buffer))
            .map_err(|_| unreadable())
    }

    fn strike(&mut self, index: u32) -> Result<(), NotSent> {
        let strikes = self.strikes.get_mut(index as usize);
        let spent = strikes.is_none_or(|strikes| {
            *strikes += 1;
            *strikes > Self::MAX_STRIKES
        });
        if spent {
            return Err(NotSent::Fault(
                FailureClass::Environment,
                format!("the center keeps losing chunk {index} of the certificate"),
            ));
        }
        Ok(())
    }
}

impl<E: JobEngine> Runner<'_, E> {
    /// 提交结果。响应丢失时原样重发，直到成功、被拒绝或租约到期。
    /// 装不进一个请求的凭证先分块送完。
    pub(super) fn submit(
        &self,
        lease: &LeaseRef,
        control: &JobControl,
        began: Instant,
        mut submission: Submission,
        r2_upload: bool,
    ) {
        let elapsed_ms = u64::try_from(began.elapsed().as_millis()).unwrap_or(u64::MAX);
        let mut chunks = ChunkedUpload::take(&mut submission);
        // Register once, before allocating the first chunk. Keep the same turn
        // over probes, repairs, and retries of the final (metadata-only) POST.
        let mut session = None;
        let mut queued_too_large = false;
        if let Some(upload) = &chunks {
            control.set_phase(ExecutionPhase::ExportingKproof);
            let halt = || {
                control.lease_over()
                    || self.stopping_upload()
                    || control.queued_renewal() == QueuedRenewal::TooLarge
            };
            session = self.client.chunk_session(lease, &upload.report, &halt).ok();
            // 到了队首或已经退队，续租不会再取到本单的预约头。
            // 读首块或交故障之前，等已取头的那次续租发布结果。
            queued_too_large = loop {
                let renewal = control.queued_renewal();
                if self.submission_over(control) {
                    return;
                }
                match renewal {
                    QueuedRenewal::Idle => break false,
                    QueuedRenewal::TooLarge => break true,
                    QueuedRenewal::InFlight => {
                        if self.stopping_upload() {
                            session = None;
                        }
                        thread::sleep(TICK);
                    }
                }
            };
            if queued_too_large || session.is_none() {
                session = None;
                chunks = None;
                submission = if queued_too_large {
                    infra_fault(FailureClass::ResourceLimit, CERTIFICATE_TOO_LARGE)
                } else {
                    infra_fault(FailureClass::Environment, UPLOAD_STOPPED)
                };
            }
        }
        loop {
            if let (Some(upload), Some(session)) = (&mut chunks, &session) {
                match self.send_chunks(session, control, upload) {
                    Ok(()) => {}
                    Err(NotSent::LeaseOver) => {
                        log!("{}: lease is over; certificate discarded", lease.lease_id);
                        return;
                    }
                    Err(NotSent::Fault(class, detail)) => {
                        log!("{}: certificate not uploaded: {detail}", lease.lease_id);
                        submission = infra_fault(class, &detail);
                        chunks = None;
                    }
                }
            }
            let meta = SubmitResultRequest {
                protocol_version: EDGE_PROTOCOL_VERSION,
                worker_id: self.client.worker_id().to_owned(),
                lease: lease.clone(),
                elapsed_ms,
                result: (*submission.result).clone(),
            };
            let direct = r2_upload
                && matches!(&meta.result, EdgeResult::KproofUploaded(report) if !report.is_chunked());
            if direct {
                match self.submit_r2(control, &meta, &mut submission.attachments) {
                    Ok(()) | Err(NotSent::LeaseOver) => return,
                    Err(NotSent::Fault(class, detail)) => {
                        log!("{}: direct upload failed: {detail}", lease.lease_id);
                        submission = infra_fault(class, &detail);
                        continue;
                    }
                }
            }
            let mut encoded = match EncodedSubmission::new(&meta, &submission.attachments) {
                Ok(encoded) => encoded,
                Err(error) => {
                    log!("{}: cannot encode the result: {error}", lease.lease_id);
                    return;
                }
            };
            encoded.chunk_session = session.clone();
            if queued_too_large {
                encoded.queued_fault_guard = Some(QueuedFaultGuard {
                    deadline: control.deadline(),
                    invalidated: Arc::clone(&control.lease_invalidated),
                    leave_by: Arc::clone(&self.leave_by),
                });
            }
            let refused = self.submit_encoded(lease, control, &encoded);
            // 被拒说明这次提交没有记录，可以换成别的内容。
            let Some(code) = refused else { return };
            let certificate = matches!(*submission.result, EdgeResult::KproofUploaded(_));
            let (class, detail) = match (code, &mut chunks) {
                // 直传的凭证也可能解压后超过上限。
                (EdgeErrorCode::PayloadTooLarge, _) if certificate => {
                    (FailureClass::ResourceLimit, CERTIFICATE_TOO_LARGE)
                }
                (EdgeErrorCode::IncompleteUpload, Some(upload))
                    if upload.rounds < ChunkedUpload::MAX_STRIKES =>
                {
                    upload.rounds += 1;
                    continue;
                }
                (EdgeErrorCode::IncompleteUpload, Some(_)) => (
                    FailureClass::Environment,
                    "the center keeps losing chunks of the certificate",
                ),
                // 每一块都对而整体对不上，重发同样的内容没有用。
                (EdgeErrorCode::InvalidRequest, Some(_)) => (
                    FailureClass::Environment,
                    "the center could not reassemble the certificate",
                ),
                _ => return,
            };
            submission = infra_fault(class, detail);
            chunks = None;
        }
    }

    /// 返回服务端明确拒绝时的错误码；送达或放弃时返回 `None`。
    fn submit_encoded(
        &self,
        lease: &LeaseRef,
        control: &JobControl,
        encoded: &EncodedSubmission,
    ) -> Option<EdgeErrorCode> {
        let mut backoff = self.backoff();
        let mut encoded = encoded.clone();
        encoded.compile_header = control
            .compile
            .get()
            .and_then(|s| serde_json::to_string(s).ok());
        let give_up = || self.submission_over(control);
        loop {
            if give_up() {
                return None;
            }
            let began = crate::timing::begin();
            let result = self.client.submit(&encoded, &give_up);
            crate::timing::emit(
                "submit",
                Some(&lease.lease_id),
                began,
                if result.is_ok() { "ok" } else { "error" },
                None,
            );
            match result {
                Ok(reply) => {
                    log!("{}: submitted: {:?}", lease.lease_id, reply.disposition);
                    return None;
                }
                Err(error) if error.is_transient() => {
                    log!("{}: submit failed: {error}", lease.lease_id);
                    let until = Instant::now() + backoff.after(&error);
                    while Instant::now() < until {
                        if give_up() {
                            log!("{}: gave up submitting", lease.lease_id);
                            return None;
                        }
                        thread::sleep(TICK);
                    }
                }
                Err(error) => {
                    log!("{}: result refused: {error}", lease.lease_id);
                    return match error {
                        CallError::Edge(code) => Some(code),
                        _ => None,
                    };
                }
            }
        }
    }

    fn submission_over(&self, control: &JobControl) -> bool {
        control.lease_over() || self.leave_by().is_some_and(|end| Instant::now() >= end)
    }

    /// 收到退出信号后，最晚何时放弃提交。
    fn leave_by(&self) -> Option<Instant> {
        self.stopping().then(|| {
            *self
                .leave_by
                .get_or_init(|| Instant::now() + self.settings.shutdown_submit)
        })
    }

    /// 退出时只用一半时间续传，另一半留给上报放弃。
    fn stopping_upload(&self) -> bool {
        self.leave_by()
            .is_some_and(|end| Instant::now() + self.settings.shutdown_submit / 2 >= end)
    }

    /// 失败后不把凭证重新放回中心的 multipart 通道。最多申请三次短效 PUT 授权，
    /// PUT 成功后原样重发完成消息，仅在中心明确答复未收齐时才重新申请授权。
    fn submit_r2(
        &self,
        control: &JobControl,
        meta: &SubmitResultRequest,
        attachments: &mut Vec<(&'static str, Vec<u8>)>,
    ) -> Result<(), NotSent> {
        use sha2::{Digest, Sha256};

        control.set_phase(ExecutionPhase::ExportingKproof);
        let environment = |detail: &str| NotSent::Fault(FailureClass::Environment, detail.into());
        if !matches!(attachments.as_slice(), [(PART_KPROOF, _)]) {
            return Err(environment("invalid certificate attachment"));
        }
        let body = Arc::new(attachments.remove(0).1);
        let digest = hex::encode(Sha256::digest(body.as_slice()));
        let mut backoff = self.backoff();
        let halt = || control.lease_over() || self.stopping_upload();
        let mut attempts = 0;
        loop {
            if control.lease_over() {
                return Err(NotSent::LeaseOver);
            }
            if self.stopping_upload() {
                return Err(environment("shutdown during certificate upload"));
            }
            attempts += 1;
            let error = match self.client.upload_r2(meta, &body, &digest, &halt) {
                Ok(complete) => match self.submit_encoded(&meta.lease, control, &complete) {
                    None => return Ok(()),
                    Some(code) => CallError::Edge(code),
                },
                Err(error) => error,
            };
            match error {
                CallError::Edge(EdgeErrorCode::StaleLease) => return Err(NotSent::LeaseOver),
                CallError::Edge(EdgeErrorCode::PayloadTooLarge) => {
                    return Err(NotSent::Fault(
                        FailureClass::ResourceLimit,
                        CERTIFICATE_TOO_LARGE.into(),
                    ));
                }
                CallError::Transient { .. } | CallError::Edge(EdgeErrorCode::IncompleteUpload)
                    if attempts < 3 =>
                {
                    let until = Instant::now() + backoff.after(&error);
                    while Instant::now() < until && !halt() {
                        thread::sleep(TICK);
                    }
                }
                _ if control.lease_over() => return Err(NotSent::LeaseOver),
                _ => return Err(environment(&format!("cannot upload certificate: {error}"))),
            }
        }
    }

    /// 逐块发送，直到服务端一块不缺。每次出错后先问进度，已收到的块不再发。
    fn send_chunks(
        &self,
        session: &Arc<ChunkSession>,
        control: &JobControl,
        upload: &mut ChunkedUpload,
    ) -> Result<(), NotSent> {
        let lease = &session.lease;
        let environment = |detail: String| NotSent::Fault(FailureClass::Environment, detail);
        let halt = || control.lease_over() || self.stopping_upload();
        let mut backoff = self.backoff();
        // Fresh upload (rounds == 0): start optimistically with chunk 0 to eliminate
        // one full cross-network probe RTT + SQLite write lock; probe only on resume.
        let mut next = (upload.rounds == 0).then_some(0);
        let mut buffer = Vec::new();
        let mut burst = session.burst();
        loop {
            if control.lease_over() {
                return Err(NotSent::LeaseOver);
            }
            if self.stopping_upload() {
                return Err(environment(UPLOAD_STOPPED.into()));
            }
            let chunk = if let Some(index) = next {
                upload.read_chunk(index, &mut buffer)?;
                Some((index, buffer.as_slice()))
            } else {
                None
            };
            let wait = match self
                .client
                .kproof_chunk(&mut burst, &upload.report, chunk, &halt)
            {
                Ok(missing) => {
                    let sent = std::mem::replace(&mut next, missing.first().copied());
                    match sent {
                        _ if missing.is_empty() => return Ok(()),
                        // 答复成功却仍说缺这一块。
                        Some(sent) if missing.contains(&sent) => {
                            upload.strike(sent)?;
                            backoff.next()
                        }
                        _ => {
                            backoff.reset();
                            continue;
                        }
                    }
                }
                Err(error) if error.is_transient() => {
                    if !halt() {
                        log!("{}: certificate upload: {error}", lease.lease_id);
                    }
                    next = None;
                    backoff.after(&error)
                }
                Err(CallError::Edge(EdgeErrorCode::StaleLease)) => return Err(NotSent::LeaseOver),
                Err(CallError::Edge(EdgeErrorCode::PayloadTooLarge)) => {
                    return Err(NotSent::Fault(
                        FailureClass::ResourceLimit,
                        CERTIFICATE_TOO_LARGE.into(),
                    ));
                }
                // 块在途中损坏时，服务端核对摘要会得到这个答复。
                Err(CallError::Edge(EdgeErrorCode::InvalidRequest)) if chunk.is_some() => {
                    if let Some(sent) = next.take() {
                        upload.strike(sent)?;
                    }
                    backoff.next()
                }
                Err(error) => {
                    return Err(environment(format!(
                        "cannot upload the certificate: {error}"
                    )))
                }
            };
            // Give waiting attachments a turn while no new chunk is due.
            burst = session.burst();
            let until = Instant::now() + wait;
            while Instant::now() < until && !halt() {
                thread::sleep(TICK);
            }
        }
    }
}
