struct Node<'a> {
    rig: &'a Rig,
    token: String,
    worker_id: String,
    member_id: String,
    tier: MemoryTier,
    toolchain: &'static str,
    seq: AtomicU64,
}

impl Node<'_> {
    fn ram_mb(&self) -> u32 {
        // Enough for the sandbox of the tier: half of it may go there.
        2 * self.tier.sandbox_ram_mb().max(8_192)
    }

    async fn send(&self, path: &str, content_type: &str, body: Vec<u8>) -> (u16, Vec<u8>) {
        let response = self
            .rig
            .http
            .post(format!("http://{}{path}", self.rig.address))
            .bearer_auth(&self.token)
            .header("content-type", content_type)
            .body(body)
            .send()
            .await
            .unwrap();
        let status = response.status().as_u16();
        (status, response.bytes().await.unwrap().to_vec())
    }

    async fn json<T: EdgeMessage>(&self, path: &str, message: &T) -> (u16, Vec<u8>) {
        self.send(path, "application/json", message.encode().unwrap())
            .await
    }

    async fn heartbeat(
        &self,
        profile: bool,
        cache: CacheReport,
        custody_response: Option<CustodyResponse>,
    ) -> HeartbeatResponse {
        let mut request = common::first_heartbeat(&self.worker_id);
        request.free_ram_mb = self.ram_mb();
        request.cache = cache;
        request.custody_response = custody_response;
        request.profile = request.profile.filter(|_| profile).map(|p| NodeProfile {
            memory_tier: self.tier,
            total_ram_mb: self.ram_mb(),
            sandbox_cap_ram_mb: self.tier.sandbox_ram_mb(),
            cpu_logical_cores: 16,
            ..p
        });
        let (status, body) = self.json(PATH_HEARTBEAT, &request).await;
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
        HeartbeatResponse::decode(&body).unwrap()
    }

    /// Claim to hold these keys.
    async fn holds(&self, keys: &[u64]) -> HeartbeatResponse {
        let generation = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
        let filter = BaselineFilter::build(keys).unwrap();
        let cache = CacheReport {
            incarnation: 1,
            baseline: Some(BaselineDigest {
                generation,
                covers_seq: 0,
                filter_b64: STANDARD.encode(filter.encode()),
            }),
            ..CacheReport::default()
        };
        self.heartbeat(false, cache, None).await
    }

    /// A job, or `None` if there is none within the time.
    async fn claim(&self, wait_secs: u8) -> Option<ClaimAssignment> {
        let mut request = common::claim_request(&self.worker_id, "lean4:l1", wait_secs);
        request.memory_tier = self.tier;
        request.free_ram_mb = self.ram_mb();
        request.toolchains = [self.toolchain.to_owned()].into();
        let (status, body) = self.json(PATH_CLAIM, &request).await;
        if status == 204 {
            return None;
        }
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
        Some(ClaimAssignment::decode(&body).unwrap())
    }

    async fn claim_class(&self, class: MemoryClass) -> Option<pmev_store::JobLease> {
        let cap = if class == MemoryClass::Split {
            4096
        } else {
            self.tier.sandbox_ram_mb()
        };
        self.offer(class, cap).await.map(|(lease, _)| lease)
    }

    async fn offer(
        &self,
        class: MemoryClass,
        cap: u32,
    ) -> Option<(pmev_store::JobLease, ClaimAssignment)> {
        let mut request = common::claim_request(&self.worker_id, "lean4:l1", 1);
        request.memory_tier = self.tier;
        request.capabilities.insert(LARGE_SOURCE_CAPABILITY.into());
        request.free_ram_mb = if self.tier == T4 {
            cap
        } else {
            (cap * 100).div_ceil(60)
        };
        request.toolchains = [self.toolchain.to_owned()].into();
        let response = self
            .rig
            .http
            .post(format!("http://{}{PATH_CLAIM}", self.rig.address))
            .bearer_auth(&self.token)
            .header(HEADER_MEMORY_CLASS, class.header())
            .header("content-type", "application/json")
            .body(request.encode().unwrap())
            .send()
            .await
            .unwrap();
        if response.status() == StatusCode::NO_CONTENT {
            return None;
        }
        assert_eq!(response.status(), StatusCode::OK);
        let assignment = ClaimAssignment::decode(&response.bytes().await.unwrap()).unwrap();
        let held = self
            .rig
            .store
            .find_lease(&assignment.lease.lease_id)
            .unwrap()
            .unwrap();
        assert_eq!(held.memory_cap_mb, assignment.execution_spec.memory_cap_mb);
        assert_eq!(held.memory_cap_mb, cap);
        Some((held.lease, assignment))
    }

    /// The real id of the job claimed.
    async fn takes(&self, wait_secs: u8) -> Option<String> {
        let assignment = self.claim(wait_secs).await?;
        let lease = self.rig.store.find_lease(&assignment.lease.lease_id);
        Some(lease.unwrap().unwrap().lease.request_id)
    }

    /// Take a job, start it and report that its memory ran out.
    async fn runs_out_of_memory(&self) -> SubmitDisposition {
        let assignment = self.claim(10).await.expect("a job");
        let lease = LeaseRef {
            lease_id: assignment.lease.lease_id.clone(),
            request_id: assignment.lease.request_id.clone(),
            epoch: assignment.lease.epoch,
            attempt: assignment.lease.attempt,
        };
        let start = StartRequest {
            protocol_version: EDGE_PROTOCOL_VERSION,
            worker_id: self.worker_id.clone(),
            lease: lease.clone(),
        };
        assert_eq!(self.json(PATH_START, &start).await.0, 200);
        let held = self.rig.store.find_lease(&lease.lease_id).unwrap().unwrap();
        let result = SubmitResultRequest {
            protocol_version: EDGE_PROTOCOL_VERSION,
            worker_id: self.worker_id.clone(),
            lease,
            elapsed_ms: 1_000,
            result: EdgeResult::OomExceededTier(OomReport {
                trigger: OomTrigger::MemoryMax,
                peak_rss_mb: held.memory_cap_mb,
                peak_zram_mb: 0,
                samples: vec![MemorySample {
                    at_ms: 1_000,
                    rss_mb: held.memory_cap_mb,
                }],
            }),
        };
        let meta = String::from_utf8(result.encode().unwrap()).unwrap();
        let body = format!(
            "--{BOUNDARY}\r\ncontent-disposition: form-data; name=\"{PART_META}\"\r\n\r\n\
             {meta}\r\n--{BOUNDARY}--\r\n"
        );
        let form = format!("multipart/form-data; boundary={BOUNDARY}");
        let (status, body) = self
            .send(PATH_SUBMIT_RESULT, &form, body.into_bytes())
            .await;
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
        SubmitResultResponse::decode(&body).unwrap().disposition
    }
}
