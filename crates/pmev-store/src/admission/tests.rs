//! Real pool admission and claims. Use the grant fixture to isolate the
//! capacity races from the separately tested exam and review machinery.
use super::*;
use crate::formal_repo::tests::qualify;
use crate::{ClaimFilter, FormalPurpose, WorkerProfile};
use pmev_contract::edge_v2::NatType;
use pmev_contract::pm_v1::{LeanPayload, Request};
use pmev_contract::tier::MemoryTier;
use std::sync::{Arc, Barrier};

mod member_block;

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

fn reserve(store: &Store, id: &str, p: FormalPermit, formal: bool) -> Admission {
    store
        .admit_lean(
            task(id, formal),
            "pool".into(),
            formal,
            || 100,
            move |w, _| {
                (w.worker_id == p.worker_id).then(|| SlotOffer {
                    free: 1u64.saturating_sub(w.active_lease_count),
                    expires_ms: 10_000,
                    permit: formal.then(|| p.clone()),
                })
            },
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

#[test]
fn same_member_has_one_formal_slot_across_devices_and_lease_conversion() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), Default::default()).unwrap();
    assert!(store.reservations(0).unwrap().is_empty());
    store.bind_pool("pool").unwrap();
    let p = add(&store, "device", "Alice");
    let sibling = add(&store, "other", "ALICE");
    let id = format!("pmformal-{}", "2".repeat(64));
    let Admission::Accepted(ack) = reserve(&store, &id, p.clone(), true) else {
        panic!()
    };
    let seq = ack.enqueue_seq.unwrap() as i64;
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
    assert!(matches!(other(4), Admission::Refused));
    assert!(matches!(
        reserve(&store, "draft", sibling.clone(), false),
        Admission::Accepted(_)
    ));
}
