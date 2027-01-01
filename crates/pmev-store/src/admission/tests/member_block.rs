use super::*;

// Outside the admission scan's two-minute window for the offline device.
const NOW: u64 = 180_000;

// Deliberately ignore draft progress and offer both physical slots. The
// writer must still enforce the block even with a stale capacity report.
fn offer(store: &Store, job: NewJob, permit: &FormalPermit) -> Result<Admission> {
    let formal = job.payload.request.capability != DRAFT_CAPABILITY;
    let p = permit.clone();
    store.admit_lean(
        job,
        "pool".into(),
        formal,
        || NOW,
        move |w, _| {
            (w.worker_id == p.worker_id).then(|| SlotOffer {
                free: 2,
                expires_ms: NOW + 10_000,
                permit: formal.then(|| p.clone()),
            })
        },
    )
}

#[test]
fn reopen_reclaims_reservations_by_member_without_changing_orders() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), Default::default()).unwrap();
    store.bind_pool("pool").unwrap();
    add(&store, "offline", "Alice");
    let sibling = add(&store, "sibling", "ALICE");
    let other = add(&store, "other", "Bob");
    for worker in [&sibling, &other] {
        store.touch_worker(&worker.worker_id, NOW).unwrap();
    }
    assert!(store.formal_eligible(&sibling, NOW).unwrap());
    assert!(matches!(
        offer(&store, task("other-draft", false), &other).unwrap(),
        Admission::Accepted(_)
    ));
    let unaffected = store.reservations(NOW).unwrap();
    let formal = |n| task(&format!("pmformal-{n:064x}"), true);
    let orders = [formal(1), task("old-draft", false)].map(|job| {
        let Admission::Accepted(ack) = offer(&store, job.clone(), &sibling).unwrap() else {
            panic!("expected a reservation before the block")
        };
        assert_eq!(ack.status, EnqueueStatus::Enqueued);
        (job, ack)
    });
    assert_eq!(store.reservations(NOW).unwrap().len(), 3);

    // Simulate a pre-upgrade block with no surviving sample or blocked_by.
    // Probe settlement is tested separately. Only open can reclaim these rows.
    drop(store);
    let db = Connection::open(dir.path().join("pmev.sqlite3")).unwrap();
    db.execute_batch(
        "UPDATE draft_restrictions SET blocked=1 WHERE worker_id='offline';
         DELETE FROM draft_progress WHERE worker_id='offline';",
    )
    .unwrap();
    drop(db);
    let store = Store::open(dir.path(), Default::default()).unwrap();
    assert_eq!(store.reservations(NOW).unwrap(), unaffected);
    assert_eq!(
        store.formal_permit("sibling", NOW).unwrap(),
        Some(sibling.clone())
    );
    assert!(!store.formal_eligible(&sibling, NOW).unwrap());

    for (mut job, mut ack) in orders {
        assert!(store.read(|conn| fenced(conn, &ack.request_id)).unwrap());
        ack.status = EnqueueStatus::Replayed;
        assert!(matches!(
            offer(&store, job.clone(), &sibling).unwrap(),
            Admission::Accepted(replay) if replay == ack
        ));
        job.payload.request.work_version += 1;
        assert!(matches!(
            offer(&store, job, &sibling),
            Err(StoreError::RequestConflict)
        ));
    }
    for job in [formal(2), task("new-draft", false)] {
        for worker in [&sibling, &other] {
            // A refusal survives a retry with a different eligible worker.
            assert!(matches!(
                offer(&store, job.clone(), worker).unwrap(),
                Admission::Refused
            ));
        }
    }
    assert_eq!(store.reservations(NOW).unwrap(), unaffected);
    assert!(matches!(
        offer(&store, formal(3), &other).unwrap(),
        Admission::Accepted(_)
    ));
}
