//! 分段提交、凭证分块和可中断的后台上传。

use super::*;
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::sync::{mpsc, Condvar, Mutex, OnceLock, PoisonError};
use std::thread;

/// 上传期间多久看一次要不要中断。
const ABORT_POLL: Duration = Duration::from_millis(100);

/// Separate FIFOs mirror the center's per-request slot and per-lease registration.
#[derive(Debug, Default)]
pub(super) struct UploadQueue {
    name: &'static str,
    turns: Mutex<VecDeque<Arc<UploadTicket>>>,
    changed: Condvar,
}

#[derive(Debug)]
struct UploadTicket {
    // The queue holds only metadata while this task waits, never a chunk buffer.
    chunk: Option<(LeaseRef, KproofReport)>,
}

#[derive(Debug)]
struct UploadTurn {
    queue: Arc<UploadQueue>,
    ticket: Arc<UploadTicket>,
}

impl UploadQueue {
    pub(super) fn new(name: &'static str) -> Arc<Self> {
        Arc::new(Self {
            name,
            ..Self::default()
        })
    }

    fn enter(
        self: &Arc<Self>,
        lease_id: &str,
        chunk: Option<(LeaseRef, KproofReport)>,
        abort: &dyn Fn() -> bool,
    ) -> Result<UploadTurn, CallError> {
        let turn = UploadTurn {
            queue: Arc::clone(self),
            ticket: Arc::new(UploadTicket { chunk }),
        };
        let mut turns = self.turns.lock().unwrap_or_else(PoisonError::into_inner);
        turns.push_back(Arc::clone(&turn.ticket));
        if turns.len() == 1 {
            return Ok(turn);
        }
        drop(turns);
        let began = Instant::now();
        loop {
            // Neither the queue mutex nor an HTTP thread is held while
            // consulting the lease deadline, cancellation and shutdown state.
            if abort() {
                return Err(CallError::transient("upload aborted"));
            }
            let turns = self.turns.lock().unwrap_or_else(PoisonError::into_inner);
            if turns.front().is_some_and(|t| Arc::ptr_eq(t, &turn.ticket)) {
                break;
            }
            let _guard = self
                .changed
                .wait_timeout(turns, ABORT_POLL)
                .unwrap_or_else(PoisonError::into_inner);
        }
        crate::log!(
            "{lease_id}: waited {} ms for {}",
            began.elapsed().as_millis(),
            self.name
        );
        Ok(turn)
    }
}

impl Drop for UploadTurn {
    fn drop(&mut self) {
        let mut turns = self
            .queue
            .turns
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(index) = turns.iter().position(|t| Arc::ptr_eq(t, &self.ticket)) {
            turns.remove(index);
            if index == 0 && !turns.is_empty() {
                self.queue.changed.notify_all();
            }
        }
    }
}

impl EncodedSubmission {
    pub fn new(
        meta: &SubmitResultRequest,
        attachments: &[(&'static str, Vec<u8>)],
    ) -> Result<Self, EdgeCodecError> {
        let meta_bytes = meta.encode()?;
        let blobs: Vec<(&str, &[u8])> = attachments
            .iter()
            .map(|(name, bytes)| (*name, bytes.as_slice()))
            .collect();
        Ok(Self::multipart_owned(
            PATH_SUBMIT_RESULT,
            &meta.lease,
            meta_bytes,
            &blobs,
        ))
    }

    fn multipart_owned(
        path: &'static str,
        lease: &LeaseRef,
        meta: Vec<u8>,
        blobs: &[(&str, &[u8])],
    ) -> Self {
        let boundary = loop {
            let candidate = format!("pmev-{:016x}{:016x}", random_u64(), random_u64());
            let taken = |bytes: &[u8]| {
                bytes
                    .windows(candidate.len())
                    .any(|window| window == candidate.as_bytes())
            };
            if !taken(&meta) && !blobs.iter().any(|(_, bytes)| taken(bytes)) {
                break candidate;
            }
        };
        let mut segments = Vec::with_capacity(2 + blobs.len() * 3 + 1);
        segments.push(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"{PART_META}\"\r\nContent-Type: application/json\r\n\r\n"
            )
            .into_bytes(),
        );
        segments.push(meta);
        segments.push(b"\r\n".to_vec());
        for (name, bytes) in blobs {
            segments.push(
                format!(
                    "--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
                )
                .into_bytes(),
            );
            segments.push(bytes.to_vec());
            segments.push(b"\r\n".to_vec());
        }
        segments.push(format!("--{boundary}--\r\n").into_bytes());
        let total_len: usize = segments.iter().map(Vec::len).sum();
        Self {
            path,
            chunk_session: None,
            queued_fault_guard: None,
            slot_lease: (!blobs.is_empty()).then(|| lease.lease_id.clone()),
            content_type: format!("multipart/form-data; boundary={boundary}"),
            segments: Arc::new(segments),
            compile_header: None,
            total_len,
        }
    }
}

/// 64 KiB 流式发送且可随时中断的分段请求体读取器。
struct SegmentedAbortable<'a> {
    segments: &'a [Vec<u8>],
    seg_idx: usize,
    seg_off: usize,
    abort: &'a AtomicBool,
    guard: Option<&'a QueuedFaultGuard>,
}

impl<'a> SegmentedAbortable<'a> {
    fn new(encoded: &'a EncodedSubmission, abort: &'a AtomicBool) -> Self {
        Self {
            segments: &encoded.segments,
            seg_idx: 0,
            seg_off: 0,
            abort,
            guard: encoded.queued_fault_guard.as_ref(),
        }
    }
}

impl Read for SegmentedAbortable<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if self.abort.load(Ordering::SeqCst) || self.guard.is_some_and(QueuedFaultGuard::ended) {
            return Err(std::io::Error::other("upload aborted"));
        }
        while self.seg_idx < self.segments.len() {
            let cur = &self.segments[self.seg_idx];
            if self.seg_off < cur.len() {
                let avail = &cur[self.seg_off..];
                let n = avail.len().min(buffer.len()).min(64 * 1024);
                buffer[..n].copy_from_slice(&avail[..n]);
                self.seg_off += n;
                return Ok(n);
            }
            self.seg_idx += 1;
            self.seg_off = 0;
        }
        Ok(0)
    }
}

type UploadOp = Box<dyn FnOnce() + Send + 'static>;

fn upload_op_pool() -> &'static mpsc::SyncSender<UploadOp> {
    static POOL: OnceLock<mpsc::SyncSender<UploadOp>> = OnceLock::new();
    POOL.get_or_init(|| {
        let (tx, rx) = mpsc::sync_channel::<UploadOp>(8);
        let rx = Arc::new(Mutex::new(rx));
        for idx in 0..2 {
            let rx = Arc::clone(&rx);
            let _ = thread::Builder::new()
                .name(format!("pmev-upload-{idx}"))
                .spawn(move || loop {
                    let task = {
                        let guard = rx.lock().unwrap_or_else(|e| e.into_inner());
                        guard.recv()
                    };
                    match task {
                        Ok(op) => op(),
                        Err(_) => break,
                    }
                });
        }
        tx
    })
}

/// One registered certificate per worker, through the final submission.
#[derive(Debug)]
pub(crate) struct ChunkSession {
    pub(crate) lease: LeaseRef,
    _turn: UploadTurn,
}

/// Keep the attachment slot across consecutive data chunks. The session
/// survives pauses, but the slot must be returned before retry backoff.
pub(crate) struct ChunkBurst<'a> {
    session: &'a Arc<ChunkSession>,
    turn: Option<Arc<UploadTurn>>,
}

impl ChunkSession {
    pub(crate) fn burst(self: &Arc<Self>) -> ChunkBurst<'_> {
        ChunkBurst {
            session: self,
            turn: None,
        }
    }
}

impl EdgeClient {
    /// Only the immediate successor may announce its size. Clone under the
    /// lock, then release it before serialization or any network operation.
    pub(super) fn queued_kproof(&self, lease: &LeaseRef) -> Option<KproofReport> {
        let turns = self
            .chunk_sessions
            .turns
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let (waiting, report) = turns.get(1)?.chunk.as_ref()?;
        (waiting == lease).then(|| report.clone())
    }

    pub(crate) fn chunk_session(
        &self,
        lease: &LeaseRef,
        report: &KproofReport,
        abort: &dyn Fn() -> bool,
    ) -> Result<Arc<ChunkSession>, CallError> {
        let turn = self.chunk_sessions.enter(
            &lease.lease_id,
            Some((lease.clone(), report.clone())),
            abort,
        )?;
        Ok(Arc::new(ChunkSession {
            lease: lease.clone(),
            _turn: turn,
        }))
    }

    /// `abort` 的含义同 [`Self::kproof_chunk`]。
    pub fn submit(
        &self,
        submission: &EncodedSubmission,
        abort: &dyn Fn() -> bool,
    ) -> Result<SubmitResultResponse, CallError> {
        let reply = self.upload(submission, SubmitResultResponse::MAX_BYTES, abort)?;
        decode(&reply)
    }

    /// 发送凭证的一块，或只询问进度；返回服务端还缺的块，升序。
    /// `abort` 变为真时中断正在发送的请求，此时返回可重试的错误。
    pub fn kproof_chunk(
        &self,
        burst: &mut ChunkBurst<'_>,
        kproof: &KproofReport,
        chunk: Option<(u32, &[u8])>,
        abort: &dyn Fn() -> bool,
    ) -> Result<Vec<u32>, CallError> {
        let session = burst.session;
        let lease = &session.lease;
        let request = KproofChunkRequest {
            protocol_version: EDGE_PROTOCOL_VERSION,
            worker_id: self.worker_id.clone(),
            lease: lease.clone(),
            kproof: kproof.clone(),
            chunk: chunk.map(|(index, bytes)| ChunkRef {
                index,
                sha256: hex::encode(Sha256::digest(bytes)),
            }),
        };
        let blobs: Vec<_> = chunk
            .iter()
            .map(|(_, bytes)| (PART_CHUNK, *bytes))
            .collect();
        let mut encoded =
            EncodedSubmission::multipart_owned(PATH_KPROOF_CHUNK, lease, encode(&request)?, &blobs);
        encoded.chunk_session = Some(Arc::clone(session));
        let reply = self.upload_with_turn(
            &encoded,
            KproofChunkResponse::MAX_BYTES,
            abort,
            &mut burst.turn,
        )?;
        let missing = decode::<KproofChunkResponse>(&reply)?.missing;
        // 升序已由契约检查。
        if missing
            .last()
            .is_some_and(|last| *last >= kproof.chunk_count())
        {
            return Err(CallError::Protocol(
                "the server wants a chunk past the end".into(),
            ));
        }
        Ok(missing)
    }

    pub(super) fn upload(
        &self,
        encoded: &EncodedSubmission,
        max_reply: usize,
        abort: &dyn Fn() -> bool,
    ) -> Result<Reply, CallError> {
        self.upload_with_turn(encoded, max_reply, abort, &mut None)
    }

    fn upload_with_turn(
        &self,
        encoded: &EncodedSubmission,
        max_reply: usize,
        abort: &dyn Fn() -> bool,
        reserved: &mut Option<Arc<UploadTurn>>,
    ) -> Result<Reply, CallError> {
        if let (Some(lease), None) = (encoded.slot_lease.as_deref(), reserved.as_ref()) {
            *reserved = Some(Arc::new(self.uploads.enter(lease, None, abort)?));
        }
        let send = self.upload_request(encoded, max_reply, reserved.clone());
        Self::run_upload(abort, send)
    }

    fn upload_request(
        &self,
        encoded: &EncodedSubmission,
        max_reply: usize,
        turn: Option<Arc<UploadTurn>>,
    ) -> impl FnOnce(&AtomicBool) -> Result<Reply, CallError> + Send + 'static {
        let sending = Duration::from_secs(encoded.total_len as u64 / MIN_UPLOAD_BYTES_PER_SEC);
        let (client, encoded) = (self.clone(), encoded.clone());
        move |flag| {
            // Cancellation can return to the caller before the socket closes.
            // Keep the turn in the actual network operation until it ends.
            let _turn = turn;
            let _session = &encoded.chunk_session;
            // The lease can end in the pool between two abort polls.
            if encoded
                .queued_fault_guard
                .as_ref()
                .is_some_and(QueuedFaultGuard::ended)
            {
                return Err(CallError::transient("upload aborted"));
            }
            let mut reader = SegmentedAbortable::new(&encoded, flag);
            client.post_reader(
                &client.data_agent,
                encoded.path,
                &encoded.content_type,
                encoded.total_len,
                &mut reader,
                Duration::from_secs(60) + sending,
                CALL_TIMEOUT,
                max_reply,
                encoded
                    .compile_header
                    .as_deref()
                    .map(|v| (pmev_contract::metrics::COMPILE_HEADER, v)),
            )
        }
    }

    pub(super) fn run_upload<T: Send + 'static>(
        abort: &dyn Fn() -> bool,
        send: impl FnOnce(&AtomicBool) -> Result<T, CallError> + Send + 'static,
    ) -> Result<T, CallError> {
        if abort() {
            return Err(CallError::transient("upload aborted"));
        }
        let aborted = Arc::new(AtomicBool::new(false));
        let (answer, answered) = mpsc::channel();
        let flag = Arc::clone(&aborted);
        let op: UploadOp = Box::new(move || {
            if !flag.load(Ordering::SeqCst) {
                let _ = answer.send(send(&flag));
            }
        });
        if let Err(mpsc::TrySendError::Full(op) | mpsc::TrySendError::Disconnected(op)) =
            upload_op_pool().try_send(op)
        {
            thread::Builder::new()
                .name("upload-overflow".into())
                .spawn(op)
                .map_err(|error| {
                    CallError::transient(format!("upload thread: {}", error.kind()))
                })?;
        }
        loop {
            match answered.recv_timeout(ABORT_POLL) {
                Ok(reply) => return reply,
                Err(mpsc::RecvTimeoutError::Timeout) if abort() => {
                    aborted.store(true, Ordering::SeqCst);
                    return Err(CallError::transient("upload aborted"));
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(CallError::transient("the upload thread failed"));
                }
            }
        }
    }
}

#[cfg(test)]
impl EdgeClient {
    pub(crate) fn upload_depth(&self) -> usize {
        self.uploads.turns.lock().unwrap().len()
    }

    pub(crate) fn chunk_session_depth(&self) -> usize {
        self.chunk_sessions.turns.lock().unwrap().len()
    }
}

#[cfg(test)]
mod tests;
