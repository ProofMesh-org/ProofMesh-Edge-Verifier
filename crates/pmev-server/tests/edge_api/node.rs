// ----------------------------------------------------------------- a node

struct Node<'a> {
    rig: &'a Rig,
    token: String,
    worker_id: String,
    address: String,
}

type Answer = (u16, Vec<u8>);

fn code(answer: &Answer) -> (u16, String) {
    let body: Value = serde_json::from_slice(&answer.1).unwrap_or_default();
    let error = body["error"].as_str().unwrap_or_default();
    (answer.0, error.to_owned())
}

fn refused(answer: &Answer, status: u16, error: &str) {
    assert_eq!(code(answer), (status, error.to_owned()));
}

impl Node<'_> {
    fn post(&self, path: &str) -> reqwest::RequestBuilder {
        self.rig
            .http
            .post(format!("http://{}{path}", self.rig.address))
            .bearer_auth(&self.token)
            .header("x-forwarded-for", &self.address)
    }

    async fn send(&self, path: &str, content_type: &str, body: Vec<u8>) -> Answer {
        let response = self
            .post(path)
            .header("content-type", content_type)
            .body(body)
            .send()
            .await
            .unwrap();
        let status = response.status().as_u16();
        (status, response.bytes().await.unwrap().to_vec())
    }

    async fn json<T: EdgeMessage>(&self, path: &str, message: &T) -> Answer {
        self.send(path, "application/json", message.encode().unwrap())
            .await
    }

    async fn heartbeat(&self, profile: bool) -> Answer {
        self.json(PATH_HEARTBEAT, &heartbeat(&self.worker_id, profile))
            .await
    }

    async fn heartbeat_report(
        &self,
        profile: bool,
        report: Option<&CapacityReport>,
    ) -> (Answer, Option<String>) {
        let mut request = self
            .post(PATH_HEARTBEAT)
            .header("content-type", "application/json");
        if let Some(report) = report {
            request = request.header(
                HEADER_CAPACITY_REPORT,
                serde_json::to_string(report).unwrap(),
            );
        }
        let response = request
            .body(heartbeat(&self.worker_id, profile).encode().unwrap())
            .send()
            .await
            .unwrap();
        let accepted = response
            .headers()
            .get(HEADER_ACCEPT_CAPACITY_REPORT)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let status = response.status().as_u16();
        ((status, response.bytes().await.unwrap().to_vec()), accepted)
    }

    async fn claim_for(&self, wait_secs: u8, capability: &str) -> Answer {
        let request = claim_request(&self.worker_id, wait_secs, capability);
        self.json(PATH_CLAIM, &request).await
    }

    async fn claim(&self) -> ClaimAssignment {
        let answer = self.claim_for(10, "lean4:l1").await;
        assert_eq!(answer.0, 200, "{:?}", code(&answer));
        ClaimAssignment::decode(&answer.1).unwrap()
    }

    async fn start(&self, lease: &LeaseRef) -> Answer {
        let request = StartRequest {
            protocol_version: EDGE_PROTOCOL_VERSION,
            worker_id: self.worker_id.clone(),
            lease: lease.clone(),
        };
        self.json(PATH_START, &request).await
    }

    async fn begin(&self) -> LeaseRef {
        let lease = lease_of(&self.claim().await);
        assert_eq!(self.start(&lease).await.0, 200);
        lease
    }

    async fn renew(&self, lease: &LeaseRef) -> Answer {
        self.json(PATH_RENEW, &renew_request(&self.worker_id, lease))
            .await
    }

    async fn decline(&self, lease: &LeaseRef) -> Answer {
        self.json(PATH_DECLINE, &decline_request(&self.worker_id, lease))
            .await
    }

    async fn submit(
        &self,
        lease: &LeaseRef,
        result: EdgeResult,
        files: &[(&str, &[u8])],
    ) -> Answer {
        let body = form(&submission(&self.worker_id, lease, result), files);
        self.send(PATH_SUBMIT_RESULT, &form_type(), body).await
    }

    /// Announce a large certificate and bring one chunk of it, or only ask what is missing.
    async fn chunk(
        &self,
        lease: &LeaseRef,
        kproof: &KproofReport,
        chunk: Option<(u32, &[u8])>,
    ) -> Answer {
        let request = KproofChunkRequest {
            protocol_version: EDGE_PROTOCOL_VERSION,
            worker_id: self.worker_id.clone(),
            lease: lease.clone(),
            kproof: kproof.clone(),
            chunk: chunk.map(|(index, bytes)| ChunkRef {
                index,
                sha256: sha(bytes),
            }),
        };
        let files: Vec<_> = chunk
            .iter()
            .map(|(_, bytes)| (PART_CHUNK, *bytes))
            .collect();
        let body = form(&request, &files);
        self.send(PATH_KPROOF_CHUNK, &form_type(), body).await
    }
}

fn lease_of(assignment: &ClaimAssignment) -> LeaseRef {
    LeaseRef {
        lease_id: assignment.lease.lease_id.clone(),
        request_id: assignment.lease.request_id.clone(),
        epoch: assignment.lease.epoch,
        attempt: assignment.lease.attempt,
    }
}

fn heartbeat(worker_id: &str, profile: bool) -> HeartbeatRequest {
    HeartbeatRequest {
        protocol_version: EDGE_PROTOCOL_VERSION,
        worker_id: worker_id.into(),
        free_ram_mb: 12_000,
        sandbox_slots_free: 1,
        p2p: P2pStatus {
            iroh_node_id: None,
            listen_port: None,
            nat_type: NatType::Cone,
            uplink_kbps: 20_000,
            upload_limit_kbps: 4_000,
        },
        cache: CacheReport::default(),
        profile: profile.then(|| NodeProfile {
            display_name: None,
            client_version: "0.1.0".into(),
            memory_tier: MemoryTier::T1_16G,
            total_ram_mb: 16_384,
            sandbox_cap_ram_mb: 8_192,
            zram_cap_mb: 0,
            cpu_logical_cores: 2,
            isp_region_tag: "test".into(),
        }),
        custody_response: None,
        trust_root_version: None,
    }
}

fn claim_request(worker_id: &str, wait_secs: u8, capability: &str) -> ClaimRequest {
    ClaimRequest {
        protocol_version: EDGE_PROTOCOL_VERSION,
        worker_id: worker_id.into(),
        wait_secs,
        memory_tier: MemoryTier::T1_16G,
        free_ram_mb: 12_000,
        capabilities: [capability.to_owned()].into(),
        toolchains: [TOOLCHAIN.to_owned()].into(),
    }
}

fn renew_request(worker_id: &str, lease: &LeaseRef) -> RenewRequest {
    RenewRequest {
        protocol_version: EDGE_PROTOCOL_VERSION,
        worker_id: worker_id.into(),
        lease: lease.clone(),
        phase: ExecutionPhase::FetchingDeps,
        rss_mb: 100,
        zram_used_mb: 0,
        psi_some_avg10: 0.0,
    }
}

fn decline_request(worker_id: &str, lease: &LeaseRef) -> DeclineRequest {
    DeclineRequest {
        protocol_version: EDGE_PROTOCOL_VERSION,
        worker_id: worker_id.into(),
        lease: lease.clone(),
        reason: DeclineReason::ShuttingDown,
    }
}

fn submission(worker_id: &str, lease: &LeaseRef, result: EdgeResult) -> SubmitResultRequest {
    SubmitResultRequest {
        protocol_version: EDGE_PROTOCOL_VERSION,
        worker_id: worker_id.into(),
        lease: lease.clone(),
        elapsed_ms: 1234,
        result,
    }
}

fn form_type() -> String {
    format!("multipart/form-data; boundary={BOUNDARY}")
}

fn form<T: EdgeMessage>(request: &T, files: &[(&str, &[u8])]) -> Vec<u8> {
    // Without the checks of `encode`, which a hostile node would not make.
    let meta = serde_json::to_vec(request).unwrap();
    let mut out = Vec::new();
    for (name, bytes) in std::iter::once((PART_META, &meta[..])).chain(files.iter().copied()) {
        out.extend_from_slice(
            format!("--{BOUNDARY}\r\ncontent-disposition: form-data; name=\"{name}\"\r\n\r\n")
                .as_bytes(),
        );
        out.extend_from_slice(bytes);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(format!("--{BOUNDARY}--\r\n").as_bytes());
    out
}

fn failed(text: &str) -> EdgeResult {
    EdgeResult::Failed(FailedReport {
        diagnostics: text.into(),
    })
}

/// A well-formed header and filler. The listener does not check proofs.
fn kproof(size: usize) -> Vec<u8> {
    let mut bytes = KPROOF_MAGIC.to_vec();
    bytes.extend_from_slice(&[1, 1, 1]);
    bytes.resize(size, 7);
    bytes
}

fn uploaded(plain: &[u8], sent: &[u8], encoding: BlobEncoding) -> EdgeResult {
    EdgeResult::KproofUploaded(KproofReport {
        kproof_sha256: sha(plain),
        kproof_size_bytes: plain.len() as u64,
        encoding,
        encoded_size_bytes: sent.len() as u64,
    })
}
