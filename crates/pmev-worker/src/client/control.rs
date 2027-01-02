//! 心跳、领单和租约管理。

use super::*;

const RENEW_TIMEOUT: Duration = Duration::from_secs(10);
/// 长轮询之外留给网络和服务端的时间。
const CLAIM_GRACE: Duration = Duration::from_secs(20);
const CLAIM_BODY_TIMEOUT: Duration = Duration::from_secs(180);

impl EdgeClient {
    pub fn heartbeat(
        &self,
        request: &HeartbeatRequest,
        capacity: &CapacityReport,
    ) -> Result<HeartbeatResponse, CallError> {
        let body = encode(request)?;
        let report = if self.accepts_capacity_report() {
            capacity
                .validate()
                .map_err(|error| CallError::Protocol(error.to_string()))?;
            let value = serde_json::to_string(capacity)
                .map_err(|_| CallError::Protocol("cannot encode capacity report".into()))?;
            if value.len() > MAX_CAPACITY_REPORT_BYTES {
                return Err(CallError::Protocol("capacity report is too large".into()));
            }
            Some(value)
        } else {
            None
        };
        let never_abort = AtomicBool::new(false);
        let mut source = Abortable {
            bytes: &body,
            abort: &never_abort,
        };
        let reply = self.post_reader(
            &self.control_agent,
            PATH_HEARTBEAT,
            "application/json",
            body.len(),
            &mut source,
            CALL_TIMEOUT,
            CALL_TIMEOUT,
            HeartbeatResponse::MAX_BYTES,
            report
                .as_deref()
                .map(|value| (HEADER_CAPACITY_REPORT, value)),
        )?;
        decode(&reply)
    }

    /// 可由运行器在停机时中止请求体发送。已在服务端等待的响应仍由调用者用
    /// 短时窗口等待，以便在响应携带租约时先退租再退出。
    pub(crate) fn claim(
        &self,
        request: &ClaimRequest,
        memory_class: Option<MemoryClass>,
        abort: &AtomicBool,
    ) -> Result<Option<Assigned>, CallError> {
        let began = crate::timing::begin();
        let result = self.claim_once(request, memory_class, abort);
        let (lease, status) = match &result {
            Ok(Some(job)) => (Some(job.assignment.lease.lease_id.as_str()), "ok"),
            Ok(None) => (None, "empty"),
            Err(_) => (None, "error"),
        };
        crate::timing::emit("claim", lease, began, status, None);
        result
    }

    fn claim_once(
        &self,
        request: &ClaimRequest,
        memory_class: Option<MemoryClass>,
        abort: &AtomicBool,
    ) -> Result<Option<Assigned>, CallError> {
        let wait = Duration::from_secs(request.wait_secs.into()) + CLAIM_GRACE;
        let body = encode(request)?;
        let reply = self.post_reader(
            &self.control_agent,
            PATH_CLAIM,
            "application/json",
            body.len(),
            &mut Abortable {
                bytes: &body,
                abort,
            },
            wait,
            CLAIM_BODY_TIMEOUT,
            ClaimAssignment::MAX_BYTES,
            memory_class.map(|class| (HEADER_MEMORY_CLASS, class.header())),
        )?;
        if reply.status == 204 {
            return Ok(None);
        }
        let assignment: ClaimAssignment = decode(&reply)?;
        let deadline = reply.deadline(assignment.lease.expires_at_ms);
        Ok(Some(Assigned {
            assignment,
            deadline,
            r2_upload: reply.r2_upload,
        }))
    }

    pub fn start(&self, lease: &LeaseRef) -> Result<Instant, CallError> {
        let began = crate::timing::begin();
        let result = self.start_once(lease);
        let status = if result.is_ok() { "ok" } else { "error" };
        crate::timing::emit("start", Some(&lease.lease_id), began, status, None);
        result
    }

    fn start_once(&self, lease: &LeaseRef) -> Result<Instant, CallError> {
        let request = StartRequest {
            protocol_version: EDGE_PROTOCOL_VERSION,
            worker_id: self.worker_id.clone(),
            lease: lease.clone(),
        };
        let reply = self.message(PATH_START, &request, CALL_TIMEOUT, StartResponse::MAX_BYTES)?;
        let response: StartResponse = decode(&reply)?;
        Ok(reply.deadline(response.expires_at_ms))
    }

    /// Capture exactly the header this renewal will send, even if the queue
    /// or negotiated capability changes before the reply arrives.
    pub(crate) fn queued_kproof_header(
        &self,
        lease: &LeaseRef,
        phase: ExecutionPhase,
    ) -> Option<String> {
        if phase != ExecutionPhase::ExportingKproof
            || !self.accepts_queued_kproof.load(Ordering::Relaxed)
        {
            return None;
        }
        let report = self.queued_kproof(lease)?;
        serde_json::to_string(&report)
            .ok()
            .filter(|value| value.len() <= MAX_QUEUED_KPROOF_BYTES)
    }

    pub fn renew(
        &self,
        lease: &LeaseRef,
        phase: ExecutionPhase,
        psi_some_avg10: f64,
        queued: Option<&str>,
    ) -> Result<Renewed, CallError> {
        let request = RenewRequest {
            protocol_version: EDGE_PROTOCOL_VERSION,
            worker_id: self.worker_id.clone(),
            lease: lease.clone(),
            phase,
            // 沙箱只在结束时报告峰值，运行中没有实时读数；零表示未测。
            rss_mb: 0,
            zram_used_mb: 0,
            psi_some_avg10,
        };
        let body = encode(&request)?;
        let reply = self.post_reader(
            &self.control_agent,
            PATH_RENEW,
            "application/json",
            body.len(),
            &mut Abortable {
                bytes: &body,
                abort: &AtomicBool::new(false),
            },
            RENEW_TIMEOUT,
            RENEW_TIMEOUT,
            RenewResponse::MAX_BYTES,
            queued.map(|value| (HEADER_QUEUED_KPROOF, value)),
        )?;
        let response: RenewResponse = decode(&reply)?;
        Ok(Renewed {
            deadline: reply.deadline(response.expires_at_ms),
            cancel: response.cancel,
        })
    }

    pub fn decline(&self, lease: &LeaseRef, reason: DeclineReason) -> Result<(), CallError> {
        self.decline_with_timeout(lease, reason, RENEW_TIMEOUT)
    }

    /// 暂停、排空或退出时只尝试一次。message 的总超时是收发两段之和。
    pub fn decline_promptly(
        &self,
        lease: &LeaseRef,
        reason: DeclineReason,
    ) -> Result<(), CallError> {
        self.decline_with_timeout(lease, reason, Duration::from_millis(500))
    }

    fn decline_with_timeout(
        &self,
        lease: &LeaseRef,
        reason: DeclineReason,
        timeout: Duration,
    ) -> Result<(), CallError> {
        let request = DeclineRequest {
            protocol_version: EDGE_PROTOCOL_VERSION,
            worker_id: self.worker_id.clone(),
            lease: lease.clone(),
            reason,
        };
        let reply = self.message(PATH_DECLINE, &request, timeout, MAX_ERROR_BODY as usize)?;
        // 退租的确认码只有 204。其他接口使用的 200 不表示已收回租约。
        if reply.status != 204 {
            return Err(CallError::Protocol(format!(
                "unexpected decline status {}",
                reply.status
            )));
        }
        Ok(())
    }
}
