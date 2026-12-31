//! Real pool admission and claims. Use the grant fixture to isolate the
//! capacity races from the separately tested exam and review machinery.
use super::*;
use crate::formal_repo::tests::qualify;
use crate::{ClaimFilter, FormalPurpose, WorkerProfile};
use pmev_contract::edge_v2::NatType;
use pmev_contract::pm_v1::{LeanPayload, Request};
use pmev_contract::tier::MemoryTier;
use std::sync::{Arc, Barrier};

fn add(store: &Store, id: &str, member: &str) -> FormalPermit {
    store
        .register_worker(
            WorkerProfile {
                worker_id: id.into(),
                member_id: member.into(),
                display_name: None,
                memory_tier: MemoryTier::T1_16G,
                total_ram_mb: 16_384,
                sandbox_cap_ram_mb: 4096,
                zram_cap_mb: 0,
                cpu_logical_cores: 2,
                nat_type: NatType::Cone,
                uplink_kbps: 10_000,
                isp_region_tag: "region".into(),
                iroh_node_id: None,
            },
            1,
        )
        .unwrap();
    qualify(store, id, member, "lean-v1")
}

fn task(id: &str, formal: bool) -> NewJob {
    let source = "theorem demo : True := trivial".to_string();
    NewJob {
        lane_id: "L1".into(),
        schedule: Default::default(),
        request_envelope: None,
        payload: LeanPayload {
            request: Request {
                schema_version: 1,
                request_id: id.into(),
                project_id: "project".into(),
                bench_id: "bench".into(),
                manifest_version: "1".into(),
                work_id: id.into(),
                work_version: 1,
                delivery_id: "delivery".into(),
                environment_id: "lean-v1".into(),
                capability: if formal { "lean4:l1" } else { DRAFT_CAPABILITY }.into(),
                content_sha256: crate::payload::sha256_hex(source.as_bytes()),
            },
            source,
            signatures: vec!["theorem demo : True".into()],
            allowed_imports: None,
            required_modules: Default::default(),
            target_module: None,
            allow_sorry: false,
            submitter_member_id: Some("author".into()),
        },
    }
}

fn offer(p: FormalPermit, formal: bool) -> impl Fn(&HostCapacityWorker, u64) -> Option<SlotOffer> {
    move |w, _| {
        (w.worker_id == p.worker_id).then(|| SlotOffer {
            free: 1u64.saturating_sub(w.active_lease_count),
            expires_ms: 10_000,
            permit: formal.then(|| p.clone()),
        })
    }
}

fn reserve(store: &Store, id: &str, p: FormalPermit, formal: bool) -> Admission {
    store
        .admit_lean(
            task(id, formal),
            "pool".into(),
            formal,
            || 100,
            offer(p, formal),
        )
        .unwrap()
}

#[test]
fn draft_and_formal_compete_for_one_physical_slot() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), Default::default()).unwrap();
    store.bind_pool("pool").unwrap();
    let permit = add(&store, "device", "Alice");
    assert!(store.formal_eligible(&permit, 100).unwrap());
    let start = Arc::new(Barrier::new(2));
    let tasks = [false, true].map(|formal| {
        let store = store.clone();
        let permit = permit.clone();
        let start = start.clone();
        std::thread::spawn(move || {
            start.wait();
            let id = if formal {
                format!("pmformal-{}", "1".repeat(64))
            } else {
                "draft".into()
            };
            reserve(&store, &id, permit, formal)
        })
    });
    let results = tasks.map(|t| t.join().unwrap());
    assert_eq!(
        results
            .iter()
            .filter(|r| matches!(r, Admission::Accepted(_)))
            .count(),
        1
    );
    let stats = store.host_stats("L1", "L1", 100, 0, 0, 1).unwrap();
    assert_eq!(stats.reservations.slots.get("device"), Some(&1));
    assert_eq!(stats.draft.queued + stats.formal.queued, 1);
}

fn held_slots(store: &Store, worker: &str, now: u64) -> (u64, bool) {
    let s = store.qualification_snapshot(worker, now).unwrap();
    assert_eq!(s.active_leases, 0);
    assert!(s.formal_eligible);
    (s.reserved_slots, s.member_formal_reserved)
}

#[test]
fn draft_reservations_count_only_on_their_own_device() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), Default::default()).unwrap();
    add(&store, "device", "Alice");
    add(&store, "other", "ALICE");
    store.bind_pool("pool").unwrap();
    for id in ["draft-1", "draft-2"] {
        let decision = store
            .admit_lean(
                task(id, false),
                "pool".into(),
                false,
                || 100,
                |w, _| {
                    (w.worker_id == "device").then_some(SlotOffer {
                        free: 2,
                        expires_ms: 10_000,
                        permit: None,
                    })
                },
            )
            .unwrap();
        assert!(matches!(decision, Admission::Accepted(_)));
    }
    assert_eq!(held_slots(&store, "device", 100), (2, false));
    assert_eq!(held_slots(&store, "other", 100), (0, false));
}

#[test]
fn same_member_has_one_formal_slot_across_devices_and_lease_conversion() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), Default::default()).unwrap();
    assert!(store.reservations(0).unwrap().is_empty());
    store.bind_pool("pool").unwrap();
    let p = add(&store, "device", "Alice");
    let sibling = add(&store, "other", "ALICE");
    add(&store, "outsider", "Bob");
    let id = format!("pmformal-{}", "2".repeat(64));
    let Admission::Accepted(ack) = reserve(&store, &id, p.clone(), true) else {
        panic!()
    };
    let seq = ack.enqueue_seq.unwrap() as i64;
    // Reading at or past expiry must not delete the row, even if time rolls back.
    for now in [9_999, 10_000, 10_001, 9_999] {
        let live = now < 10_000;
        assert_eq!(held_slots(&store, "device", now), (u64::from(live), live));
        assert_eq!(held_slots(&store, "other", now), (0, live));
        assert_eq!(held_slots(&store, "outsider", now), (0, false));
        assert_eq!(admission_counts(&store), (1, 1, 1));
    }
    assert!(store.public_l1_request("L1", &id).unwrap());
    assert_eq!(
        store.public_l1_jobs(&[seq, seq + 1]).unwrap(),
        HashSet::from([seq])
    );
    let other = |n| reserve(&store, &format!("pmformal-{n:064x}"), sibling.clone(), true);
    assert!(matches!(other(3), Admission::Refused));
    let filter = ClaimFilter {
        lane_id: "L1".into(),
        worker_id: "device".into(),
        capabilities: vec!["lean4:l1".into()],
        environment_ids: vec!["lean-v1".into()],
        ip_prefix_16: "local".into(),
        start_ttl_ms: 30_000,
        trusted: false,
        memory_cap_mb: 4096,
        request_id: Some(id),
    };
    assert!(store.claim(filter.clone(), 100).unwrap().is_none());
    let claimed = store
        .claim_formal(filter, 1, &p, FormalPurpose::Work, 100)
        .unwrap()
        .unwrap();
    assert_eq!(claimed.lease.worker_id, "device");
    assert!(store.reservations(100).unwrap().is_empty());
    for (worker, active) in [("device", 1), ("other", 0)] {
        let s = store.qualification_snapshot(worker, 100).unwrap();
        assert_eq!((s.active_leases, s.reserved_slots), (active, 0));
        assert!(!s.member_formal_reserved);
        assert!(!s.formal_eligible);
    }
    assert_eq!(held_slots(&store, "outsider", 100), (0, false));
    assert!(matches!(other(4), Admission::Refused));
    assert!(matches!(
        reserve(&store, "draft", sibling.clone(), false),
        Admission::Accepted(_)
    ));
}

fn admission_counts(store: &Store) -> (u32, u32, u32) {
    store
        .read(|conn| {
            Ok(conn.query_row(
                "SELECT (SELECT COUNT(*) FROM admission_orders),
                    (SELECT COUNT(*) FROM jobs),
                    (SELECT COUNT(*) FROM admission_reservations)",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?)
        })
        .unwrap()
}

fn set_retest(store: &Store, due: i64, remaining: i64) {
    store
        .write(Durability::Full, move |conn, _| {
            conn.execute(
                "UPDATE draft_restrictions SET retest_due_ms=?1, jobs_remaining=?2 WHERE worker_id='device'",
                [due, remaining],
            )?;
            Ok(())
        })
        .unwrap();
}

fn retesting() -> (tempfile::TempDir, Store, FormalPermit, NewJob) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), Default::default()).unwrap();
    store.bind_pool("pool").unwrap();
    let permit = add(&store, "device", "Alice");
    // 435 ms after the last business draft, before either probe or a new offer.
    set_retest(&store, 65, 0);
    store.touch_worker("device", 65).unwrap();
    assert!(!store.formal_eligible(&permit, 500).unwrap());
    let new = task(&format!("pmformal-{:064x}", 5), true);
    (dir, store, permit, new)
}

fn without_offer(store: &Store, new: NewJob) -> Result<AdmissionAttempt> {
    store.admit_lean_or_wait(
        new,
        "pool".into(),
        true,
        || 500,
        |_, _| None,
        Some(|_: &HostCapacityWorker, _| true),
    )
}

#[test]
fn a_later_available_worker_precedes_any_retest_check() {
    let (_dir, store, _, new) = retesting();
    let other = add(&store, "other", "Bob");
    let result = store
        .admit_lean_or_wait(
            new.clone(),
            "pool".into(),
            true,
            || 500,
            offer(other, true),
            Some(|_: &HostCapacityWorker, _| panic!("still had a normal slot")),
        )
        .unwrap();
    let AdmissionAttempt::Decided(Admission::Accepted(ack)) = result else {
        panic!()
    };
    let seq = ack.enqueue_seq.unwrap();
    assert_eq!(
        store.reservations(500).unwrap().get(&(seq as i64)).unwrap(),
        "other"
    );
    assert!(matches!(
        without_offer(&store, new),
        Ok(AdmissionAttempt::Decided(Admission::Accepted(a)))
            if a.status == EnqueueStatus::Replayed && a.enqueue_seq == Some(seq)
    ));
}

#[test]
fn waiting_leaves_no_claim_on_the_id_when_final_admissions_race() {
    for changed in [false, true] {
        let (_dir, store, permit, new) = retesting();
        assert!(matches!(
            without_offer(&store, new.clone()),
            Ok(AdmissionAttempt::Retesting(p)) if p == permit
        ));
        assert_eq!(admission_counts(&store), (0, 0, 0));
        assert!(store.inner.payloads.list().unwrap().is_empty());

        set_retest(&store, 9000, 1);
        let mut rival = new.clone();
        if changed {
            rival.payload.submitter_member_id = Some("another".into());
        } else {
            rival.request_envelope =
                Some(serde_json::to_string_pretty(&rival.payload.request).unwrap());
        }
        let barrier = Barrier::new(2);
        let submit = |job| {
            barrier.wait();
            store.admit_lean(
                job,
                "pool".into(),
                true,
                || 4000,
                offer(permit.clone(), true),
            )
        };
        let result = std::thread::scope(|s| {
            let other = s.spawn(|| submit(rival.clone()));
            (submit(new.clone()), other.join().unwrap())
        });
        let (winner, payload, other) = match result {
            (Ok(Admission::Accepted(a)), b) if a.status == EnqueueStatus::Enqueued => {
                (a, new.payload, b)
            }
            (a, Ok(Admission::Accepted(b))) if b.status == EnqueueStatus::Enqueued => {
                (b, rival.payload, a)
            }
            got => panic!("no winner: {got:?}"),
        };
        assert_eq!(admission_counts(&store), (1, 1, 1));
        assert_eq!(
            store.load_payload("L1", &winner.request_id).unwrap(),
            payload
        );
        let held = store.reservations(4000).unwrap();
        assert_eq!(
            held.get(&(winner.enqueue_seq.unwrap() as i64)).unwrap(),
            "device"
        );
        if changed {
            assert!(matches!(other, Err(StoreError::RequestConflict)));
        } else {
            assert!(matches!(other, Ok(Admission::Accepted(a))
                if a.status == EnqueueStatus::Replayed && a.enqueue_seq == winner.enqueue_seq));
        }
    }
}

#[test]
fn a_final_refusal_survives_restart_and_fresh_capacity() {
    let (dir, store, _, mut new) = retesting();
    assert!(matches!(
        without_offer(&store, new.clone()),
        Ok(AdmissionAttempt::Retesting(_))
    ));
    assert!(matches!(
        store.admit_lean(new.clone(), "pool".into(), true, || 6500, |_, _| None),
        Ok(Admission::Refused)
    ));
    drop(store);
    let store = Store::open(dir.path(), Default::default()).unwrap();
    let other = add(&store, "other", "Bob");
    assert!(store.formal_eligible(&other, 7000).unwrap());
    let retry = |job| {
        store.admit_lean_or_wait(
            job,
            "pool".into(),
            true,
            || 7000,
            offer(other.clone(), true),
            Some(|_: &HostCapacityWorker, _| true),
        )
    };
    assert!(matches!(
        retry(new.clone()),
        Ok(AdmissionAttempt::Decided(Admission::Refused))
    ));
    new.payload.request.work_version += 1;
    assert!(matches!(retry(new), Err(StoreError::RequestConflict)));
    assert_eq!(admission_counts(&store), (1, 0, 0));
}
