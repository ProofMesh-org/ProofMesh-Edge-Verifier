//! Exercise idle selection and replenishment against the real store.
use super::*;
use crate::edge_api::{
    canary::{draft::Attempt, Lane},
    dispatch::Demand,
};

#[test]
fn withdrawn_first_candidate_does_not_cost_a_second_lane_its_turn() {
    let dir = tempfile::tempdir().unwrap();
    let mut desk = open(&dir, None);
    let scope = qualify_draft(&desk).scope;
    desk.lanes.push(Lane {
        id: "other".into(),
        capability: "lean4:l1".into(),
        environment: ENV.into(),
        supports_canaries: true,
    });
    let store = &desk.store;
    let mut filters = Vec::new();
    for lane in &desk.lanes {
        // Two existing reservations, each with a real sealed negative
        // control. Neither needs a new assignment from free stock.
        let mut new = (0..64)
            .find_map(|_| sample::make_for(ENV, &mut Checker, true, &scope, true))
            .unwrap();
        let sample: Sample = serde_json::from_str(&new.record).unwrap();
        let record = sample.rejection.unwrap();
        new.job.lane_id = lane.id.clone();
        new.job.schedule.canary_kind = Some(record.mutation_kind.as_str().into());
        new.record = serde_json::to_string(&record).unwrap();
        assert!(store.insert_canary(new, now_ms()).unwrap());
        assert!(store
            .assign_canary(&record.canary_id, WORKER, now_ms())
            .unwrap());
        filters.push(ClaimFilter {
            lane_id: lane.id.clone(),
            ..filter()
        });
    }
    let demand = Demand {
        worker_id: WORKER.into(),
        filters,
        restricted: None,
        pilot_reviewer: None,
        trusted: false,
        memory_cap_mb: 4096,
        idle_cap_mb: 4096,
        memory_class: None,
        active_leases: 0,
        slots: 1,
    };
    let mut reads = Vec::new();
    let result = desk
        .try_idle_with(&demand, MEMBER, |filter, now| {
            let selected = store.idle_formal_candidate(filter, None, now, 0)?.unwrap();
            reads.push(filter.lane_id.clone());
            if filter.lane_id == "L1" {
                assert!(store.withdraw_queued_formal(&selected.canary_id, now)?);
            }
            Ok(Some(selected))
        })
        .unwrap();
    assert_eq!(reads, ["L1", "other"]);
    let Attempt::Claimed(job) = result else {
        panic!("expected the other lane to grant a lease");
    };
    let granted = store
        .outstanding_canary(WORKER, "other", "lean4:l1", ENV)
        .unwrap()
        .unwrap();
    assert_eq!(job.lease.request_id, granted.request_id);
    assert_eq!(store.active_leases(WORKER, now_ms()).unwrap(), 1);
    assert_eq!(desk.metrics.idle_formal_leases.get(), 1);
    assert_eq!(desk.metrics.idle_formal_no_sample.get(), 0);
}

fn seed_signed_origins(desk: &CanaryDesk, dir: &tempfile::TempDir) {
    use pmev_arbiter::receipt_signer::{ReceiptKey, ReceiptSigner};
    use pmev_contract::pm_v1::Receipt;
    use pmev_store::Verdict;

    let scope = qualify_draft(desk).scope;
    let store = &desk.store;
    let profile = store.worker(WORKER).unwrap().unwrap().profile;
    for (id, member) in [("second", MEMBER), ("third", MEMBER), ("seed", "other")] {
        let mut w = profile.clone();
        w.worker_id = id.into();
        w.member_id = member.into();
        store.register_worker(w, now_ms()).unwrap();
    }

    // The same settlement time makes job_id the stable ordering key.
    // Newer jobs are eligible for the SQL page but their opaque IDs
    // cannot be imitated by the canary generator.
    let signer = ReceiptSigner::new(
        dir.path(),
        ReceiptKey::new(&"t".repeat(40), None).unwrap(),
        vec![],
    )
    .unwrap();
    let mut template = sample::make_for(ENV, &mut Checker, false, &scope, true)
        .unwrap()
        .job;
    template.schedule.canary_kind = None;
    template.payload.submitter_member_id = Some("author".into());
    template.payload.request.project_id = "independent".into();
    let claim = ClaimFilter {
        worker_id: "seed".into(),
        ..filter()
    };
    let settled = now_ms();
    for i in 0..=64 {
        let mut job = template.clone();
        let payload = &mut job.payload;
        let signature = format!("theorem Demo.t{i} (p q : Prop) (h : p ∧ q) : p");
        payload.source = format!("{signature} := h.1\n");
        payload.signatures = vec![signature];
        let r = &mut payload.request;
        r.content_sha256 = sha256_hex(payload.source.as_bytes());
        r.work_id = format!("work-{i}");
        r.delivery_id = format!("vj_{i:030x}af");
        r.request_id = if i == 0 {
            format!("pmjob-{i:030x}af")
        } else {
            format!("opaque-{i}")
        };
        store.enqueue(job, now_ms()).unwrap();
        let held = store.claim(claim.clone(), now_ms()).unwrap().unwrap();
        let lease = held.lease;
        submit(store, &lease, cert());
        let receipt = Receipt::from_request_and_lease(
            &held.job.request,
            &lease.execution_lease(),
            Outcome::Passed,
            None,
            true,
            None,
        );
        let signed = signer.sign(&receipt).unwrap();
        assert!(signer.verify(&signed));
        store
            .complete(&lease.lease_ref(), "seed", Verdict::Signed(signed), settled)
            .unwrap();
    }
}

#[test]
fn rotating_three_devices_reaches_the_only_usable_origin_on_turn_four() {
    let dir = tempfile::tempdir().unwrap();
    let desk = open(&dir, None);
    seed_signed_origins(&desk, &dir);
    let store = &desk.store;
    let mut cursor = None;
    let (first, damaged) = store
        .idle_canary_origins("L1", "lean4:l1", ENV, 64, (WORKER, 4096, None), &mut cursor)
        .unwrap();
    assert_eq!((first.len(), damaged), (64, 0));
    assert!(first
        .iter()
        .all(|p| p.request.request_id.starts_with("opaque-")));
    assert!(cursor.is_some());

    // No background task and no ordinary warm-up. The fourth miss
    // must resume the first worker's own page through the real queue.
    for (turn, id) in [WORKER, "second", "third", WORKER].into_iter().enumerate() {
        let w = store.worker(id).unwrap().unwrap();
        desk.need_idle_sample("L1", &w, 4096, None);
        desk.restock_waiting();
        let ready = store.ready_canaries("L1", "lean4:l1", ENV, 2).unwrap();
        if turn < 3 {
            assert!(ready.is_empty());
        } else {
            assert_eq!(ready.len(), 1);
            let produced = store.job("L1", &ready[0].request_id).unwrap().unwrap();
            assert_eq!(produced.request.work_id, "work-0");
        }
    }
}
