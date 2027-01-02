use super::*;
use crate::config::{LaneConfig, ReceiptKeys, Secret};
use crate::internal_api::LaneState;
use pmev_contract::edge_v2::CapacityReport;
use std::time::Duration;

fn pool(desk: &CanaryDesk, permit: &FormalPermit) -> Arc<LaneState> {
    let config = LaneConfig {
        id: "L1".into(),
        lane: LeanLane::L1,
        capability: "lean4:l1".into(),
        environment: ENV.into(),
        bind: "127.0.0.1:0".parse().unwrap(),
        submit_token: Secret::new("t".repeat(40)).unwrap(),
        receipt_keys: ReceiptKeys {
            active: Secret::new("k".repeat(40)).unwrap(),
            kid: None,
            retired: vec![],
        },
        canonical_worker_id: Some("review".into()),
        plans: None,
        large_leaf_timeout_secs: 180,
    };
    let lane = LaneState::new(
        &config,
        desk.store.clone(),
        Default::default(),
        Duration::from_secs(1),
        desk.metrics.clone(),
        Default::default(),
    );
    let reports = &desk.capacity_reports;
    for (id, central, kind) in [
        ("review", true, LeanLane::L1),
        (WORKER, false, LeanLane::L1Draft),
    ] {
        let mut current = reports.after_trust_check(id, None).unwrap();
        current.report_for_worker(
            id,
            CapacityReport {
                configured_slots: 2,
                effective_slots: 2,
                active_slots: 0,
                available_slots: 2,
                capabilities: [DRAFT_CAPABILITY.into(), "lean4:l1".into()].into(),
                toolchains: [ENV.into()].into(),
                private_packs: false,
                capacity_reason: "ok".into(),
            },
            vec![kind.name().into()],
            central,
            central,
            !central,
            !central,
            Some(16_384),
            now_ms(),
        );
        if central {
            current.reviewer_offer(id, "center".into(), 4_096);
        }
    }
    reports.formal_offer(WORKER, Some((permit.clone(), 4_096)));
    lane
}

#[test]
fn member_block_removes_both_pool_offers_despite_a_fresh_poll_and_heartbeat() {
    let dir = tempfile::tempdir().unwrap();
    let desk = open(&dir, Some(true));
    let store = &desk.store;
    let permit = qualify_draft(&desk);
    for (negative, report) in [(false, cert()), (true, rejected())] {
        submit(store, &exam(&desk, &permit, negative), report);
        desk.judge_all();
    }
    store.bind_pool("test").unwrap();
    let mut sibling = store.worker(WORKER).unwrap().unwrap().profile;
    sibling.worker_id = "edge-b".into();
    sibling.member_id = MEMBER.to_ascii_uppercase();
    store.register_worker(sibling, now_ms()).unwrap();
    let lease = draft_exam(&desk, "edge-b", true);
    submit(store, &lease, WorkerReport::DraftPassed { detail: None });

    // A pending answer alone must not disable its sibling.
    let lane = pool(&desk, &permit);
    let review = desk.review.as_deref().unwrap();
    lane.assert_member_pool(&permit, review, true);
    desk.judge_all();
    assert!(store.draft_progress("edge-b").unwrap().blocked);
    lane.assert_member_pool(&permit, review, false);
    assert!(matches!(
        store.set_formal_audit_due(&permit, true),
        Err(StoreError::RevisionConflict)
    ));
}

#[test]
fn submitted_false_pass_survives_revocation_and_member_block_in_either_order() {
    for revoke_first in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let desk = open(&dir, Some(true));
        let store = &desk.store;
        let permit = qualify_draft(&desk);
        submit(store, &exam(&desk, &permit, false), cert());
        desk.judge_all();
        submit(store, &exam(&desk, &permit, true), cert());

        let mut sibling = store.worker(WORKER).unwrap().unwrap().profile;
        sibling.worker_id = "edge-b".into();
        store.register_worker(sibling, now_ms()).unwrap();
        let lease = draft_exam(&desk, "edge-b", true);
        submit(store, &lease, WorkerReport::DraftPassed { detail: None });
        let pending = store.outstanding_draft_probe("edge-b").unwrap().unwrap();
        let revoke = || store.revoke_formal_permit(&permit, now_ms()).unwrap();
        if revoke_first {
            revoke();
        }
        assert!(store
            .settle_draft_probe(&pending.canary_id, now_ms(), |p, _| p.blocked = true)
            .unwrap());
        if !revoke_first {
            revoke();
        }
        assert!(store.formal_permit(WORKER, now_ms()).unwrap().is_none());
        assert_eq!(store.reported_canaries(2).unwrap().len(), 1);
        drop(desk);

        let desk = open(&dir, Some(true));
        desk.judge_all();
        desk.judge_all();
        let worker = desk.store.worker(WORKER).unwrap().unwrap();
        assert_eq!(worker.trust_state, TrustState::Quarantined);
        assert_eq!(worker.canary_failed, 1);
        assert_eq!(
            desk.store
                .due_quarantine_reports(now_ms(), 10)
                .unwrap()
                .len(),
            1
        );
        assert!(desk.store.reported_canaries(2).unwrap().is_empty());
    }
}
