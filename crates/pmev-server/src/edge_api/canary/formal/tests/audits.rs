//! The signing key and host decisions are local test fixtures. Real
//! admission, reservation, lease, signing, mutation and judgement code.
use super::*;
use pmev_arbiter::receipt_signer::{ReceiptKey, ReceiptSigner};
use pmev_contract::pm_v1::{decision_detail, Receipt};
use pmev_store::admission::{Admission, SlotOffer};

fn admit(store: &Store, p: &FormalPermit, n: usize) -> String {
    let mut job = sample::make_for(ENV, &mut Checker, false, &p.scope, true)
        .unwrap()
        .job;
    job.schedule.canary_kind = None;
    if n == 1 {
        job.schedule.est_peak_ram_mb = 3 * 1024;
    }
    if n == 2 {
        job.schedule.est_peak_ram_mb = 4 * 1024;
    }
    job.payload.submitter_member_id = Some("author".into());
    let request = format!("pmformal-{}", sha256_hex(format!("origin-{n}").as_bytes()));
    job.payload.request.request_id = request.clone();
    job.payload.request.project_id = "independent".into();
    let now = now_ms();
    let expires_ms = now + 60_000;
    let permit = p.clone();
    let result = store
        .admit_lean(
            job,
            "test".into(),
            true,
            move || now,
            move |w, _| {
                (w.worker_id == permit.worker_id).then(|| SlotOffer {
                    free: 1,
                    expires_ms,
                    permit: Some(permit.clone()),
                })
            },
        )
        .unwrap();
    assert!(matches!(result, Admission::Accepted(_)));
    request
}

fn signed_pass(store: &Store, signer: &ReceiptSigner, lease: &JobLease, n: usize) {
    submit(store, lease, cert());
    let digest = sha256_hex(b"certificate");
    let id = format!("00000000-0000-4000-8000-{n:012x}");
    let who = &lease.worker_id;
    store
        .freeze_formal(&lease.lease_ref(), who, Some(&digest))
        .unwrap();
    store
        .decide_formal(&lease.lease_ref(), who, Some(&digest), Some(&id), now_ms())
        .unwrap();
    let request = store.job("L1", &lease.request_id).unwrap().unwrap().request;
    let receipt = Receipt::from_request_and_lease(
        &request,
        &lease.execution_lease(),
        Outcome::Passed,
        None,
        true,
        decision_detail(&id, None),
    );
    let signed = signer.sign(&receipt).unwrap();
    assert!(signer.verify(&signed));
    store
        .complete_certificate(&lease.lease_ref(), who, &digest, now_ms(), move || {
            Ok(signed)
        })
        .unwrap();
}

struct Offline;
impl TrustedChecker for Offline {
    fn environment_fingerprint(&self) -> String {
        Checker.environment_fingerprint()
    }
    fn check(&mut self, _: &EdgeTask) -> CheckVerdict {
        CheckVerdict::Inconclusive
    }
}

#[test]
fn empty_inventory_cannot_clear_a_checker_outage_without_a_fresh_control() {
    let dir = tempfile::tempdir().unwrap();
    let desk = open(&dir, Some(true));
    desk.attach(ENV, Box::new(Offline));
    desk.capacity_reports.set_audit_unavailable(true);
    desk.restock_all();
    assert!(desk.capacity_reports.audit_unavailable());
    desk.attach(ENV, Box::new(Checker));
    desk.restock_all();
    assert!(!desk.capacity_reports.audit_unavailable());
    assert!(desk
        .store
        .ready_canaries("L1", "lean4:l1", ENV, 1)
        .unwrap()
        .is_empty());
}

#[test]
fn independent_signed_origins_caught_once_without_changing_global_probation() {
    let dir = tempfile::tempdir().unwrap();
    let desk = open(&dir, Some(true));
    let store = &desk.store;
    let p = qualify_draft(&desk);
    let other = qualify_device(&desk, "edge-b", "member-b");
    for device in [&p, &other] {
        for (negative, report) in [(false, cert()), (true, rejected())] {
            let lease = exam(&desk, device, negative);
            submit(store, &lease, report);
            desk.judge_all();
        }
        assert!(store.formal_eligible(device, now_ms()).unwrap());
    }
    store.bind_pool("test").unwrap();
    let signer = ReceiptSigner::new(
        dir.path(),
        ReceiptKey::new(&"t".repeat(40), None).unwrap(),
        vec![],
    )
    .unwrap();
    let own = admit(store, &p, 0);
    let work = ClaimFilter {
        request_id: Some(own),
        ..filter()
    };
    let winner = store
        .claim_formal(work, 1, &p, FormalPurpose::Work, now_ms())
        .unwrap()
        .unwrap();
    signed_pass(store, &signer, &winner.lease, 0);
    assert_eq!(store.formal_progress(&p).unwrap().approved, 1);
    desk.attach(ENV, Box::new(Offline));
    desk.restock_all();
    assert!(desk.capacity_reports.audit_unavailable());
    assert!(desk.pick_restricted(&p, 4096, None, None).is_err());
    desk.attach(ENV, Box::new(Checker));
    desk.restock_all();
    assert!(!desk.capacity_reports.audit_unavailable());
    assert!(desk
        .pick_restricted(&p, 4096, None, None)
        .unwrap()
        .is_none());
    assert_eq!(store.formal_progress(&p).unwrap().caught, 0);
    for n in 1..=5 {
        let id = admit(store, &other, n);
        let independent = ClaimFilter {
            worker_id: other.worker_id.clone(),
            request_id: Some(id),
            ..filter()
        };
        let accepted = store
            .claim_formal(independent, 1, &other, FormalPurpose::Work, now_ms())
            .unwrap()
            .unwrap();
        signed_pass(store, &signer, &accepted.lease, n);
        assert_eq!(store.formal_progress(&other).unwrap().approved, n as u32);
        // Force a due interval to exercise the third/fourth boundary
        // deterministically. Do not seed any progress or job result.
        store.set_formal_audit_due(&p, true).unwrap();
        let waiting = admit(store, &p, 10 + n);
        desk.restock_all();
        if n <= 2 {
            use pmev_contract::edge_v2::MemoryClass;
            let pick = crate::scheduling::Pick {
                worker_id: WORKER.into(),
                lane_id: "L1".into(),
                request_id: waiting.clone(),
                is_draft: false,
                backfill_until_ms: Some(now_ms() + 10_000),
                exact_fit: false,
            };
            // A 2 GiB offer must not reserve a 3 GiB sample. A Split poll
            // must not consume a Whole sample. Both can keep the debt.
            assert!(desk
                .pick_restricted(&p, 2048, None, None)
                .unwrap()
                .is_none());
            if n == 2 {
                assert!(desk
                    .pick_restricted(&p, 4096, Some(MemoryClass::Split), None)
                    .unwrap()
                    .is_none());
            }
            assert!(desk
                .pick_restricted(&p, 4096, None, Some(&pick))
                .unwrap()
                .is_none());
            assert!(store
                .outstanding_canary(WORKER, "L1", "lean4:l1", ENV)
                .unwrap()
                .is_none());
        }
        let audit = (0..16)
            .find_map(|_| {
                desk.restock_all();
                desk.pick_restricted(&p, 4096, None, None).unwrap()
            })
            .expect("independent sample");
        if n == 5 {
            // The member touched the work on another lane between
            // reservation and claim. It cannot remain a permanent hold.
            let source = store.job("L1", &audit).unwrap().unwrap().request;
            let mut sibling = sample::make_for(ENV, &mut Checker, false, &p.scope, true)
                .unwrap()
                .job;
            sibling.schedule.canary_kind = None;
            sibling.payload.request.capability = DRAFT_CAPABILITY.into();
            sibling.payload.request.project_id = source.project_id;
            sibling.payload.request.work_id = source.work_id;
            sibling.payload.submitter_member_id = Some(MEMBER.to_ascii_uppercase());
            store.enqueue(sibling, now_ms()).unwrap();
            assert!(store
                .claim_audit(
                    ClaimFilter {
                        request_id: Some(audit),
                        ..filter()
                    },
                    1,
                    &p,
                    &waiting,
                    now_ms()
                )
                .unwrap()
                .is_none());
            assert!(store
                .outstanding_canary(WORKER, "L1", "lean4:l1", ENV)
                .unwrap()
                .is_none());
            let q = store.formal_progress(&p).unwrap();
            assert_eq!(q.caught, 4);
            assert!(q.audit_due);
            break;
        }
        let claimed = store
            .claim_audit(
                ClaimFilter {
                    request_id: Some(audit),
                    ..filter()
                },
                1,
                &p,
                &waiting,
                now_ms(),
            )
            .unwrap()
            .unwrap();
        submit(store, &claimed.lease, rejected());
        desk.judge_all();
        desk.judge_all();
        let q = store.formal_progress(&p).unwrap();
        assert_eq!(q.caught, n as u32);
        assert!(!q.audit_due);
        let w = store.worker(WORKER).unwrap().unwrap();
        assert_eq!((w.trust_state, w.canary_passed), (TrustState::Probation, 0));
        assert_eq!(formal_promoted(&q, &w), n == 4);
        assert_eq!(desk.formal_promoted(&p).unwrap(), n == 4);
        assert_eq!(
            store.job("L1", &waiting).unwrap().unwrap().state,
            pmev_contract::pm_v1::InternalJobState::Queued
        );
    }
}
