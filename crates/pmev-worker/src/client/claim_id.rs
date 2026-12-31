//! 撤回只跟随发出这次领单的线程。后续心跳只影响新请求。

use std::sync::Mutex;
use std::thread::{self, ThreadId};

use super::*;
use ureq::http::HeaderMap;

pub(super) fn advertised(headers: &HeaderMap) -> bool {
    let values = headers.get_all(HEADER_ACCEPT_CLAIM_WITHDRAW);
    let mut values = values.iter();
    values
        .next()
        .is_some_and(|value| value == ACCEPT_CLAIM_WITHDRAW_VALUE)
        && values.next().is_none()
}

#[derive(Default)]
pub(super) struct ClaimIds {
    accepted: AtomicBool,
    pending: Mutex<Option<(ThreadId, Arc<str>)>>,
}

impl ClaimIds {
    pub(super) fn finish_heartbeat(
        &self,
        reply: Result<Reply, CallError>,
    ) -> Result<HeartbeatResponse, CallError> {
        let offered = reply.as_ref().is_ok_and(|r| r.accepts_claim_withdraw);
        let heartbeat = reply.and_then(|r| decode(&r));
        self.accepted
            .store(offered && heartbeat.is_ok(), Ordering::Relaxed);
        heartbeat
    }

    pub(super) fn begin(&self) -> Option<PendingClaim<'_>> {
        if !self.accepted.load(Ordering::Relaxed) {
            return None;
        }
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).ok()?;
        let id: Arc<str> = hex::encode(bytes).into();
        if !is_valid_poll_id(&id) {
            return None;
        }
        // Runner 的单轮询许可保证只有一项。意外重叠时不覆盖，也不猜测。
        let mut slot = self.pending.lock().ok()?;
        if slot.is_some() {
            return None;
        }
        *slot = Some((thread::current().id(), Arc::clone(&id)));
        Some(PendingClaim { ids: self, id })
    }
}

impl EdgeClient {
    /// 每轮领单单独 spawn。只允许对应 JoinHandle 的持有者取走一次。
    pub(super) fn pending_claim_id(&self, owner: ThreadId) -> Option<String> {
        let (_, id) = self
            .claim_ids
            .pending
            .lock()
            .ok()?
            .take_if(|(thread, _)| *thread == owner)?;
        Some(id.to_string())
    }
}

pub(super) struct PendingClaim<'a> {
    ids: &'a ClaimIds,
    id: Arc<str>,
}

impl PendingClaim<'_> {
    pub(super) fn id(&self) -> &str {
        &self.id
    }
}

impl Drop for PendingClaim<'_> {
    fn drop(&mut self) {
        if let Ok(mut slot) = self.ids.pending.lock() {
            slot.take_if(|(_, id)| Arc::ptr_eq(id, &self.id));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ureq::http::HeaderValue;

    #[test]
    fn only_one_exact_v1_offer_is_accepted() {
        let mut headers = HeaderMap::new();
        assert!(!advertised(&headers));
        for invalid in ["", "v2", "V1", "v1, v1", "v1,v2", "v1 ", " v1"] {
            headers.insert(
                HEADER_ACCEPT_CLAIM_WITHDRAW,
                HeaderValue::from_static(invalid),
            );
            assert!(!advertised(&headers));
        }
        headers.insert(HEADER_ACCEPT_CLAIM_WITHDRAW, HeaderValue::from_static("v1"));
        assert!(advertised(&headers));
        headers.append(HEADER_ACCEPT_CLAIM_WITHDRAW, HeaderValue::from_static("v1"));
        assert!(!advertised(&headers));
    }

    fn heartbeat() -> Reply {
        Reply {
            status: 200,
            body: HeartbeatResponse {
                protocol_version: EDGE_PROTOCOL_VERSION,
                drain: false,
                next_heartbeat_secs: 1,
                need_profile: false,
                need_baseline: false,
                custody_challenge: None,
                prewarm_packs: Vec::new(),
                min_trust_root_version: None,
                trust_root_base_url: None,
            }
            .encode()
            .unwrap(),
            accepts_claim_withdraw: true,
            server_ms: None,
            at: Instant::now(),
            r2_upload: false,
        }
    }

    #[test]
    fn only_valid_heartbeat_responses_enable_new_ids() {
        let ids = ClaimIds::default();
        assert!(ids.begin().is_none());
        for failure in [
            Ok(Reply {
                status: 204,
                ..heartbeat()
            }),
            Ok(Reply {
                body: b"{}".to_vec(),
                ..heartbeat()
            }),
            Err(CallError::transient("timeout")),
        ] {
            ids.finish_heartbeat(Ok(heartbeat())).unwrap();
            assert!(ids.begin().is_some());
            assert!(ids.finish_heartbeat(failure).is_err());
            assert!(ids.begin().is_none());
        }
    }

    fn client() -> EdgeClient {
        EdgeClient::new(
            "http://127.0.0.1:1",
            &Token::parse("pmt_poll_test_token").unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn local_heartbeat_errors_revoke_withdrawal_without_sending() {
        let client = client();
        let ids = &client.claim_ids;
        let mut request = HeartbeatRequest {
            protocol_version: 0,
            worker_id: client.worker_id().to_owned(),
            free_ram_mb: 1_024,
            sandbox_slots_free: 1,
            p2p: P2pStatus {
                iroh_node_id: None,
                listen_port: None,
                nat_type: NatType::Cone,
                uplink_kbps: 5_000,
                upload_limit_kbps: 1_000,
            },
            cache: CacheReport::default(),
            profile: None,
            custody_response: None,
            trust_root_version: None,
        };
        let capacity = CapacityReport {
            configured_slots: 0,
            effective_slots: 1,
            active_slots: 0,
            available_slots: 1,
            capabilities: Default::default(),
            toolchains: Default::default(),
            private_packs: false,
            capacity_reason: "ok".into(),
        };
        ids.finish_heartbeat(Ok(heartbeat())).unwrap();
        assert!(ids.begin().is_some());
        assert!(matches!(
            client.heartbeat(&request, &capacity),
            Err(CallError::Protocol(_))
        ));
        assert!(ids.begin().is_none());

        request.protocol_version = EDGE_PROTOCOL_VERSION;
        client
            .accepts_capacity_report
            .store(true, Ordering::Relaxed);
        ids.finish_heartbeat(Ok(heartbeat())).unwrap();
        assert!(matches!(
            client.heartbeat(&request, &capacity),
            Err(CallError::Protocol(_))
        ));
        assert!(ids.begin().is_none());
    }

    #[test]
    fn pending_id_is_bound_to_the_sending_thread_and_the_exact_registration() {
        let client = client();
        let ids = &client.claim_ids;
        let owner = thread::current().id();
        ids.finish_heartbeat(Ok(heartbeat())).unwrap();
        let first = ids.begin().unwrap();
        assert!(is_valid_poll_id(first.id()));
        assert!(ids.begin().is_none());
        thread::scope(|scope| {
            scope.spawn(|| assert!(client.pending_claim_id(thread::current().id()).is_none()));
        });
        let mut legacy = heartbeat();
        legacy.accepts_claim_withdraw = false;
        ids.finish_heartbeat(Ok(legacy)).unwrap();
        assert_eq!(
            client.clone().pending_claim_id(owner).as_deref(),
            Some(first.id())
        );
        assert!(client.pending_claim_id(owner).is_none());
        assert!(ids.begin().is_none());
        ids.finish_heartbeat(Ok(heartbeat())).unwrap();
        let second = ids.begin().unwrap();
        assert_ne!(first.id(), second.id());
        drop(first);
        assert_eq!(client.pending_claim_id(owner).as_deref(), Some(second.id()));
        drop(second);
        drop(ids.begin().unwrap());
        assert!(client.pending_claim_id(owner).is_none());
    }
}
