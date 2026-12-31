//! Exercise a real read/write race without relying on thread timing.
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
