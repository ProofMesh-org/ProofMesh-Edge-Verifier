use super::*;

// ---------------------------------------------------------------- a lying node

pub(super) struct Node {
    edge: String,
    token: &'static str,
    worker_id: String,
}

impl Node {
    pub(super) fn new(server: &Process, token: &'static str) -> Self {
        Self {
            edge: format!("http://{}", server.address("edge")),
            token,
            worker_id: edge_worker_id(token),
        }
    }

    async fn send(&self, path: &str, kind: &str, body: Vec<u8>) -> (u16, Vec<u8>) {
        let mut request = reqwest::Client::builder()
            .no_proxy()
            .build()
            .unwrap()
            .post(format!("{}{path}", self.edge))
            .bearer_auth(self.token)
            .header("content-type", kind);
        if path == PATH_CLAIM {
            // Reach the statement lock even in the private-pack test lane.
            request = request.header(HEADER_PRIVATE_PACKS, PRIVATE_PACKS_R2_GET_V1);
        }
        let response = request.body(body).send().await.unwrap();
        let status = response.status().as_u16();
        (status, response.bytes().await.unwrap().to_vec())
    }

    async fn json<T: EdgeMessage>(&self, path: &str, message: &T) -> (u16, Vec<u8>) {
        let body = message.encode().unwrap();
        self.send(path, "application/json", body).await
    }

    pub(super) async fn claim(&self, wait_secs: u8) -> (u16, Vec<u8>) {
        let heartbeat = first_heartbeat(&self.worker_id);
        assert_eq!(self.json(PATH_HEARTBEAT, &heartbeat).await.0, 200);
        let claim = claim_request(&self.worker_id, FORMAL, wait_secs);
        self.json(PATH_CLAIM, &claim).await
    }

    /// Claim and start the only job there is.
    pub(super) async fn begin(&self) -> LeaseRef {
        let (status, body) = self.claim(20).await;
        assert_eq!(status, 200);
        let given = ClaimAssignment::decode(&body).unwrap().lease;
        let lease = LeaseRef {
            lease_id: given.lease_id,
            request_id: given.request_id,
            epoch: given.epoch,
            attempt: given.attempt,
        };
        let start = StartRequest {
            protocol_version: EDGE_PROTOCOL_VERSION,
            worker_id: self.worker_id.clone(),
            lease: lease.clone(),
        };
        assert_eq!(self.json(PATH_START, &start).await.0, 200);
        lease
    }

    async fn submit(&self, lease: LeaseRef, result: EdgeResult, certificate: Option<&[u8]>) {
        let (status, body) = self.try_submit(lease, result, certificate).await;
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    }

    pub(super) async fn try_submit(
        &self,
        lease: LeaseRef,
        result: EdgeResult,
        certificate: Option<&[u8]>,
    ) -> (u16, Vec<u8>) {
        let report = SubmitResultRequest {
            protocol_version: EDGE_PROTOCOL_VERSION,
            worker_id: self.worker_id.clone(),
            lease,
            elapsed_ms: 1_000,
            result,
        };
        let meta = report.encode().unwrap();
        let mut form = Vec::new();
        let parts = [(PART_META, Some(&meta[..])), (PART_KPROOF, certificate)];
        for (name, bytes) in parts {
            let Some(bytes) = bytes else { continue };
            let head = format!("--b\r\ncontent-disposition: form-data; name=\"{name}\"\r\n\r\n");
            form.extend_from_slice(head.as_bytes());
            form.extend_from_slice(bytes);
            form.extend_from_slice(b"\r\n");
        }
        form.extend_from_slice(b"--b--\r\n");
        let kind = "multipart/form-data; boundary=b";
        let (status, body) = self.send(PATH_SUBMIT_RESULT, kind, form).await;
        check_redacted(&String::from_utf8_lossy(&body));
        (status, body)
    }

    /// Claim the job and hand in a certificate that proves nothing.
    pub(super) async fn claim_success(&self) -> Vec<u8> {
        let mut certificate = KPROOF_MAGIC.to_vec();
        certificate.extend_from_slice(&[1, 1, 1]);
        certificate.resize(4_096, 7);
        self.deliver(&certificate).await;
        certificate
    }

    pub(super) async fn deliver(&self, certificate: &[u8]) {
        let lease = self.begin().await;
        let result = EdgeResult::KproofUploaded(KproofReport {
            kproof_sha256: hex::encode(Sha256::digest(certificate)),
            kproof_size_bytes: certificate.len() as u64,
            encoding: BlobEncoding::Identity,
            encoded_size_bytes: certificate.len() as u64,
        });
        self.submit(lease, result, Some(certificate)).await;
    }

    pub(super) async fn claim_fault(&self) {
        let lease = self.begin().await;
        let result = EdgeResult::InfraFault(InfraFaultReport {
            failure_class: FailureClass::Environment,
            detail: Some("disk is full".into()),
        });
        self.submit(lease, result, None).await;
    }

    pub(super) async fn claim_failure(&self) {
        let lease = self.begin().await;
        let result = EdgeResult::Failed(FailedReport {
            diagnostics: "error: type mismatch".into(),
        });
        self.submit(lease, result, None).await;
    }
}
