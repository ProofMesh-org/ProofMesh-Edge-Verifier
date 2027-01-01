use super::common::*;
use pmev_contract::pm_v1::EnqueueStatus;
use pmev_store::admission::{Admission, SlotOffer};
use pmev_store::{NewJob, Store, StoreError};
use std::sync::{Arc, Barrier};

fn reserve(store: &Store, new: NewJob) -> pmev_store::Result<Admission> {
    store.admit_lean(
        new,
        "pool".into(),
        false,
        || T0,
        |worker, _| {
            (worker.worker_id == "a").then_some(SlotOffer {
                free: 1u64.saturating_sub(worker.active_lease_count),
                expires_ms: T0 + 30_000,
                permit: None,
            })
        },
    )
}

#[test]
fn competing_admissions_share_one_slot_and_failed_admission_fences_late_enqueues() {
    let fixture = Fixture::new();
    fixture.store.bind_pool("pool").unwrap();
    let barrier = Arc::new(Barrier::new(2));
    let threads = ["first", "second"].map(|id| {
        let store = fixture.store.clone();
        let start = barrier.clone();
        std::thread::spawn(move || {
            start.wait();
            (id, reserve(&store, job(id, DRAFT)).unwrap())
        })
    });
    let [first, second] = threads.map(|t| t.join().unwrap());
    let (accepted, refused) = match (first, second) {
        ((a, Admission::Accepted(_)), (r, Admission::Refused))
        | ((r, Admission::Refused), (a, Admission::Accepted(_))) => (a, r),
        got => panic!("expected one winner, got {got:?}"),
    };

    let fixture = fixture.reopen();
    let store = &fixture.store;
    store.bind_pool("pool").unwrap();
    assert!(store.bind_pool("renamed").is_err());
    assert!(matches!(
        reserve(store, job(refused, DRAFT)),
        Ok(Admission::Refused)
    ));
    let mut changed = job(refused, DRAFT);
    changed.payload.request.work_version += 1;
    assert!(matches!(
        reserve(store, changed),
        Err(StoreError::RequestConflict)
    ));
    for id in [accepted, refused] {
        let mut late = job(id, DRAFT);
        late.lane_id = "another".into();
        assert_eq!(
            store.enqueue(late.clone(), T0),
            Err(StoreError::RequestConflict)
        );
        assert_eq!(
            store.enqueue_rejected(late, "invalid source", T0),
            Err(StoreError::RequestConflict)
        );
    }
    let Admission::Accepted(replay) = reserve(store, job(accepted, DRAFT)).unwrap() else {
        panic!()
    };
    assert_eq!(replay.status, EnqueueStatus::Replayed);
    assert_eq!(store.reservations(T0).unwrap().len(), 1);
    assert!(store.job_status(LANE, refused).unwrap().is_none());

    store.enqueue(job("ordinary", DRAFT), T0).unwrap();
    let mut normal = filter("a");
    normal.request_id = Some("ordinary".into());
    assert!(store
        .claim_with_slots(normal.clone(), 1, T0)
        .unwrap()
        .is_none());
    assert!(store.claim_and_start(normal, TTL, T0).unwrap().is_none());
    let mut other = trusted("b");
    other.request_id = Some(accepted.into());
    assert!(store.claim(other, T0).unwrap().is_none());
    let mut mine = filter("a");
    mine.request_id = Some(accepted.into());
    assert!(store.claim_with_slots(mine, 1, T0).unwrap().is_some());
    assert!(store.reservations(T0).unwrap().is_empty());
    assert_eq!(store.active_leases("a", T0).unwrap(), 1);
    assert!(matches!(
        reserve(store, job("extra", DRAFT)),
        Ok(Admission::Refused)
    ));
}

#[test]
fn no_self_assignment_no_cross_lane_refusal_and_no_stale_reservation() {
    let f = Fixture::new();
    f.store.bind_pool("pool").unwrap();
    let mut own = job("own", DRAFT);
    own.payload.submitter_member_id = Some("MEMBER-A".into());
    assert!(matches!(reserve(&f.store, own), Ok(Admission::Refused)));
    let mut older = job("previous", DRAFT);
    older.lane_id = "other".into();
    f.store.enqueue(older, T0).unwrap();
    assert!(matches!(
        reserve(&f.store, job("previous", DRAFT)),
        Err(StoreError::RequestConflict)
    ));
    assert!(matches!(
        reserve(&f.store, job("accepted", DRAFT)),
        Ok(Admission::Accepted(_))
    ));
    assert!(f.store.reservations(T0 + 30_000).unwrap().is_empty());
    assert!(f.store.claim(filter("b"), T0 + 30_000).unwrap().is_some());
    assert!(matches!(
        reserve(&f.store, job("pmformal-test", DRAFT)),
        Err(StoreError::Invalid(_))
    ));
}

#[test]
fn repeated_trusted_timeout_is_sealed_before_offering_a_pilot_slot() {
    use pmev_contract::pm_v1::{FailureClass, Outcome};
    use pmev_store::WorkerReport;
    use std::sync::atomic::{AtomicBool, Ordering};

    let f = Fixture::new();
    f.store.bind_pool("pool").unwrap();
    f.enqueue("slow");
    let lease = f.run_trusted("a", T0);
    f.submit(
        &lease,
        WorkerReport::InfraFault {
            failure_class: FailureClass::Timeout,
            detail: Some("timeout".into()),
        },
        T0 + 30_000,
    )
    .unwrap();
    f.settle(
        &lease,
        Outcome::InfraFault,
        Some(FailureClass::Timeout),
        T0 + 30_000,
    )
    .unwrap();

    let mut repeat = job("slow", FORMAL);
    repeat.lane_id = "L1".into();
    repeat.payload.request.request_id = format!("pmformal-{}", sha("repeat"));
    let checked = Arc::new(AtomicBool::new(false));
    let marker = checked.clone();
    let result = f.store.admit_lean(
        repeat.clone(),
        "pool".into(),
        true,
        || T0 + 60_000,
        move |_, _| {
            marker.store(true, Ordering::SeqCst);
            None
        },
    );
    assert!(matches!(result, Ok(Admission::Refused)));
    assert!(!checked.load(Ordering::SeqCst));
    assert!(f.store.reservations(T0 + 60_000).unwrap().is_empty());
    assert_eq!(
        f.store.enqueue(repeat, T0 + 1_000_000),
        Err(StoreError::RequestConflict)
    );
}

#[test]
fn rolled_back_fence_cannot_be_reported_as_a_refusal() {
    let f = Fixture::new();
    f.store.bind_pool("pool").unwrap();
    let sql = f.sql();
    sql.execute_batch(
        "CREATE TRIGGER interrupt_test AFTER INSERT ON admission_orders
       BEGIN SELECT RAISE(ABORT,'cancel before commit'); END;",
    )
    .unwrap();
    let mut own = job("rollback", DRAFT);
    own.payload.submitter_member_id = Some("member-a".into());
    assert!(matches!(
        reserve(&f.store, own.clone()),
        Err(StoreError::Sqlite(_))
    ));
    sql.execute_batch("DROP TRIGGER interrupt_test;").unwrap();
    assert_eq!(
        f.store.enqueue(own, T0).unwrap().status,
        EnqueueStatus::Enqueued
    );
}
