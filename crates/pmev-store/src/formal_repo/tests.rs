//! SQLite tests for the claim and arbitration boundaries. The fixture
//! represents a worker after the separate canary suite has qualified it.
use super::*;
mod member_block;
mod verdicts;

pub(crate) fn qualify(
    store: &Store,
    worker: &str,
    member: &str,
    environment: &str,
) -> FormalPermit {
    let p = FormalPermit {
        permit_id: format!("test-{worker}"),
        worker_id: worker.to_owned(),
        member_id: member.to_owned(),
        environment_id: environment.to_owned(),
        generation: 1,
        expires_at_ms: 1_000_000,
        scope: crate::payload::sha256_hex(b"formal-v1\ntest-draft"),
    };
    assert!(store.record_formal_permit(&p, 1).unwrap());
    let permit = p.clone();
    store.write(Durability::Full,move |conn,_|{
        let w=&permit.worker_id;
        crate::canary_repo::ensure_draft_storage(conn)?;
        conn.execute("UPDATE workers SET client_version=COALESCE(client_version,'0.4.0') WHERE worker_id=?1",[w])?;
        conn.execute("INSERT OR IGNORE INTO draft_restrictions VALUES (?1,0,NULL,0,0,0,0,0,0,0,0)",[w])?;
        conn.execute("INSERT OR IGNORE INTO draft_progress VALUES (?1,'test-draft',4,4,1,1)",[w])?;
        progress::initialize(conn,&permit)?;
        conn.execute("UPDATE formal_progress SET positive=1,negative=1 WHERE permit_id=?1",[permit.permit_id])?;
        Ok(())
    }).unwrap();
    p
}

pub(crate) fn mark(store: &Store, request_id: &str) {
    let request = request_id.to_owned();
    store.write(Durability::Full,move|conn,_|{
        crate::admission::ensure_storage(conn)?;
        conn.execute("INSERT OR IGNORE INTO admission_pool VALUES(1,'test-pool')",[])?;
        let n=conn.execute("INSERT INTO admission_orders(request_id,lane_id,payload_sha256,public_l1,job_id,decided_ms)
          SELECT request_id,lane_id,payload_sha256,1,job_id,1 FROM jobs WHERE request_id=?1",[request])?;
        assert_eq!(n,1);
        Ok(())
    }).unwrap();
}
use crate::payload::sha256_hex;
use crate::{ClaimFilter, JobLease, NewJob, StoreOptions, Submission, WorkerProfile, WorkerReport};
use pmev_contract::edge_v2::NatType;
use pmev_contract::pm_v1::{
    decision_detail, LeanPayload, Outcome, Receipt, Request, SignedReceipt, DRAFT_CAPABILITY,
};
use pmev_contract::tier::MemoryTier;
use tempfile::TempDir;

fn open() -> (TempDir, Store) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), StoreOptions::default()).unwrap();
    for (worker, member) in [("edge", "Ada"), ("other", "ADA"), ("center", "Carol")] {
        store
            .register_worker(
                WorkerProfile {
                    worker_id: worker.into(),
                    member_id: member.into(),
                    display_name: None,
                    memory_tier: MemoryTier::T1_16G,
                    total_ram_mb: 16384,
                    sandbox_cap_ram_mb: 4096,
                    zram_cap_mb: 0,
                    cpu_logical_cores: 4,
                    nat_type: NatType::Cone,
                    uplink_kbps: 10000,
                    isp_region_tag: "region".into(),
                    iroh_node_id: None,
                },
                1,
            )
            .unwrap();
    }
    (dir, store)
}

fn job(id: &str, submitter: Option<&str>, draft: bool) -> NewJob {
    let source = format!("theorem t : True := trivial -- {id}");
    let payload = LeanPayload {
        request: Request {
            schema_version: 1,
            request_id: id.into(),
            project_id: "project".into(),
            bench_id: "bench".into(),
            manifest_version: "one".into(),
            work_id: id.into(),
            work_version: 1,
            delivery_id: "delivery".into(),
            capability: if draft { DRAFT_CAPABILITY } else { "lean4:l1" }.into(),
            environment_id: "env".into(),
            content_sha256: sha256_hex(source.as_bytes()),
        },
        source,
        signatures: vec!["theorem t : True".into()],
        allowed_imports: None,
        required_modules: Default::default(),
        target_module: None,
        allow_sorry: false,
        submitter_member_id: submitter.map(str::to_owned),
    };
    NewJob {
        lane_id: "L1".into(),
        payload,
        request_envelope: None,
        schedule: Default::default(),
    }
}

fn enqueue(store: &Store, id: &str, submitter: Option<&str>, draft: bool) {
    store.enqueue(job(id, submitter, draft), 2).unwrap();
}

fn filter(worker: &str, id: &str) -> ClaimFilter {
    ClaimFilter {
        lane_id: "L1".into(),
        worker_id: worker.into(),
        capabilities: vec!["lean4:l1".into()],
        ip_prefix_16: "local".into(),
        environment_ids: vec!["env".into()],
        start_ttl_ms: 60000,
        trusted: worker == "center",
        memory_cap_mb: 4096,
        request_id: Some(id.into()),
    }
}

fn work(store: &Store, permit: &FormalPermit, id: &str) -> Option<JobLease> {
    store
        .claim_formal(
            filter(&permit.worker_id, id),
            2,
            permit,
            FormalPurpose::Work,
            3,
        )
        .unwrap()
        .map(|c| c.lease)
}

fn report(store: &Store, lease: &JobLease) -> String {
    let digest = sha256_hex(b"certificate");
    let start = lease.acquired_at_ms + 1;
    store
        .start(&lease.lease_ref(), &lease.worker_id, 60000, start)
        .unwrap();
    store
        .submit(
            Submission {
                lease: lease.lease_ref(),
                worker_id: lease.worker_id.clone(),
                digest: sha256_hex(b"report"),
                report: WorkerReport::KproofUploaded {
                    sha256: digest.clone(),
                    size_bytes: 42,
                },
            },
            start + 1,
        )
        .unwrap();
    digest
}

#[test]
fn generation_version_and_membership_are_fenced() {
    let (dir, store) = open();
    assert!(store.formal_permit("edge", 1).unwrap().is_none());
    let p = qualify(&store, "edge", "Ada", "env");
    assert!(store.formal_eligible(&p, 2).unwrap());
    for changed in [
        FormalPermit {
            scope: "foreign".into(),
            ..p.clone()
        },
        FormalPermit {
            member_id: "Mallory".into(),
            ..p.clone()
        },
    ] {
        assert!(!store.record_formal_permit(&changed, 3).unwrap());
        assert!(!store.formal_eligible(&changed, 3).unwrap());
    }
    assert!(!store.formal_eligible(&p, p.expires_at_ms).unwrap());
    let delayed = FormalPermit {
        expires_at_ms: p.expires_at_ms + 10,
        ..p.clone()
    };
    assert!(!store
        .record_formal_permit(&delayed, p.expires_at_ms)
        .unwrap());
    let too_large = FormalPermit {
        generation: u64::MAX,
        ..p.clone()
    };
    assert!(store.record_formal_permit(&too_large, 3).is_err());
    store
        .touch_worker_with_version("edge", Some("0.4.1"), 4, 0)
        .unwrap();
    assert!(!store.formal_eligible(&p, 4).unwrap());
    store.revoke_formal_permit(&p, 5).unwrap();
    drop(store);
    let store = Store::open(dir.path(), StoreOptions::default()).unwrap();
    assert!(!store.record_formal_permit(&p, 6).unwrap());
    let new = FormalPermit {
        generation: 2,
        permit_id: "second".into(),
        ..p.clone()
    };
    assert!(store.record_formal_permit(&new, 7).unwrap());
    assert!(!store.formal_eligible(&new, 7).unwrap());
    assert!(!store.record_formal_permit(&p, 8).unwrap());
    store.revoke_formal_permit(&p, 9).unwrap();
    assert_eq!(store.formal_permit("edge", 9).unwrap(), Some(new));
}

#[test]
fn reopen_rejects_an_incomplete_extension_or_missing_live_binding() {
    for damage in [
        "DELETE FROM formal_leases",
        "DELETE FROM admission_orders",
        "DELETE FROM meta WHERE key='formal_extension_version'",
        "DROP INDEX idx_formal_pending",
    ] {
        let (dir, store) = open();
        let p = qualify(&store, "edge", "Ada", "env");
        enqueue(&store, "job", Some("Bob"), false);
        mark(&store, "job");
        work(&store, &p, "job").unwrap();
        drop(store);
        let db = Connection::open(dir.path().join("pmev.sqlite3")).unwrap();
        db.execute_batch(damage).unwrap();
        drop(db);
        assert!(
            matches!(
                Store::open(dir.path(), StoreOptions::default()),
                Err(StoreError::DatabaseCorrupt(_))
            ),
            "{damage}"
        );
    }
}

#[test]
fn an_empty_business_queue_allows_only_scoped_ordered_exercises() {
    let (dir, store) = open();
    let original = qualify(&store, "edge", "Ada", "env");
    let p = FormalPermit {
        permit_id: "fresh".into(),
        generation: 2,
        ..original
    };
    assert!(store.record_formal_permit(&p, 2).unwrap());
    for (id, negative) in [("pos", false), ("neg", true)] {
        let mut job = job(id, None, false);
        job.payload.request.project_id = "local-admission".into();
        job.schedule.canary_kind = Some("formal_probe".into());
        job.schedule.est_peak_ram_mb = pmev_contract::tier::HOME_SMALL_LEAF_ESTIMATE_MB;
        job.schedule.max_attempts = 1;
        let record =
            serde_json::json!({"scope":p.scope,"rejection":negative.then(||serde_json::json!({}))})
                .to_string();
        assert!(store
            .insert_canary(
                crate::NewCanary {
                    canary_id: id.into(),
                    record,
                    job
                },
                2
            )
            .unwrap());
    }
    let claim = |id| {
        store
            .claim_formal(filter("edge", id), 1, &p, FormalPurpose::Probe, 3)
            .unwrap()
    };
    assert!(claim("neg").is_none());
    // The center returned an undelivered exercise before a clock correction.
    let first = claim("pos").unwrap().lease;
    store
        .give_back(&first.lease_ref(), "edge", 0, 2_003)
        .unwrap();
    assert!(!store.formal_live(&first.lease_ref(), &p, 3).unwrap());
    assert!(store.claim(filter("edge", "pos"), 3).unwrap().is_none());
    let lease = claim("pos").unwrap().lease;
    assert_eq!(lease.epoch, first.epoch + 1);
    assert_eq!(lease.attempt, first.attempt);
    assert!(store.formal_live(&lease.lease_ref(), &p, 3).unwrap());
    report(&store, &lease);
    drop(store);
    let store = Store::open(dir.path(), StoreOptions::default()).unwrap();
    let probe = store.reported_canaries(1).unwrap().pop().unwrap();
    assert!(store
        .settle_formal_probe(probe.clone(), true, true, None, 6)
        .unwrap());
    assert!(!store
        .settle_formal_probe(probe, true, true, None, 6)
        .unwrap());
    assert!(!store.formal_eligible(&p, 6).unwrap());
    let l = store
        .claim_formal(filter("edge", "neg"), 1, &p, FormalPurpose::Probe, 7)
        .unwrap()
        .unwrap()
        .lease;
    store.start(&l.lease_ref(), "edge", 60000, 8).unwrap();
    store
        .submit(
            Submission {
                lease: l.lease_ref(),
                worker_id: "edge".into(),
                digest: sha256_hex(b"negative"),
                report: WorkerReport::Failed {
                    detail: "type mismatch".into(),
                    confirmations: 1,
                },
            },
            9,
        )
        .unwrap();
    let probe = store.reported_canaries(1).unwrap().pop().unwrap();
    assert!(store
        .settle_formal_probe(probe, false, true, None, 10)
        .unwrap());
    assert!(store.formal_eligible(&p, 10).unwrap());
    assert_eq!(
        store.formal_progress(&p).unwrap(),
        FormalProgress {
            positive: 1,
            negative: 1,
            ..Default::default()
        }
    );
}

#[test]
fn unmarked_self_unknown_and_legacy_routes_cannot_bypass_admission() {
    let (_dir, store) = open();
    let p = qualify(&store, "edge", "Ada", "env");
    for (id, author) in [
        ("self", Some("aDa")),
        ("unknown", None),
        ("other", Some("Bob")),
    ] {
        enqueue(&store, id, author, false);
        assert!(work(&store, &p, id).is_none());
        mark(&store, id);
        let f = filter("edge", id);
        assert!(store.claim(f.clone(), 3).unwrap().is_none());
        assert!(store.claim_and_start(f, 60000, 3).unwrap().is_none());
        assert_eq!(work(&store, &p, id).is_some(), id == "other");
    }
}

#[test]
fn two_devices_share_slot_even_after_submission_and_freeze() {
    let (dir, store) = open();
    let a = qualify(&store, "edge", "ada", "env");
    let b = qualify(&store, "other", "ADA", "env");
    for id in ["one", "two"] {
        enqueue(&store, id, Some("Bob"), false);
        mark(&store, id);
    }
    let jobs = std::thread::scope(|s| {
        let one = s.spawn(|| work(&store, &a, "one"));
        let two = s.spawn(|| work(&store, &b, "two"));
        [one.join().unwrap(), two.join().unwrap()]
    });
    let mut leases = jobs.into_iter().flatten();
    let lease = leases.next().unwrap();
    assert!(leases.next().is_none());
    let worker = &lease.worker_id;
    let p = if worker == "edge" { &a } else { &b };
    let digest = report(&store, &lease);
    let l = lease.lease_ref();
    assert!(!store.formal_eligible(&a, 6).unwrap() && !store.formal_eligible(&b, 6).unwrap());
    assert!(store
        .freeze_formal(&l, worker, Some(&sha256_hex(b"other")))
        .is_err());
    store.freeze_formal(&l, worker, Some(&digest)).unwrap();
    store.revoke_formal_permit(p, 7).unwrap();
    store
        .quarantine_worker(
            crate::QuarantineOrder {
                worker_id: worker.clone(),
                reason: "test".into(),
                canary_kind: None,
                sample_request_id: None,
            },
            8,
        )
        .unwrap();
    drop(store);
    let store = Store::open(dir.path(), StoreOptions::default()).unwrap();
    assert_eq!(store.pending_verifications(None, 10).unwrap().len(), 1);
    assert!(matches!(
        store.complete_certificate(&l, worker, &digest, 9, || panic!("unsigned host decision")),
        Err(StoreError::VerdictNotPermitted(_))
    ));
    store.freeze_formal(&l, worker, Some(&digest)).unwrap();
    let decision = "12345678-0000-0000-0000-123456789abc";
    store
        .decide_formal(&l, worker, Some(&digest), Some(decision), 10)
        .unwrap();
    assert!(store
        .decide_formal(&l, worker, Some(&digest), None, 10)
        .is_err());
    assert!(store
        .complete_certificate(&l, worker, &digest, 11, || Err(StoreError::Io(
            "sidecar".into()
        )))
        .is_err());
    assert_eq!(store.formal_progress(p).unwrap().approved, 0);
    let signed = passed_receipt(&store, &lease, decision);
    store
        .complete_certificate(&l, worker, &digest, 12, move || Ok(signed))
        .unwrap();
    assert!(matches!(
        store.complete_certificate(&l, worker, &digest, 13, || panic!("duplicate")),
        Err(StoreError::AlreadySettled)
    ));
    assert_eq!(store.formal_progress(p).unwrap().approved, 1);
    drop(store);
    let store = Store::open(dir.path(), StoreOptions::default()).unwrap();
    assert_eq!(store.formal_progress(p).unwrap().approved, 1);
}

fn passed_receipt(store: &Store, lease: &JobLease, decision: &str) -> SignedReceipt {
    let request = store.job("L1", &lease.request_id).unwrap().unwrap().request;
    let receipt = Receipt::from_request_and_lease(
        &request,
        &lease.execution_lease(),
        Outcome::Passed,
        None,
        true,
        decision_detail(decision, None),
    );
    let fields: std::collections::BTreeMap<String, serde_json::Value> =
        serde_json::from_value(serde_json::to_value(receipt).unwrap()).unwrap();
    SignedReceipt {
        payload: serde_json::to_string(&fields).unwrap(),
        mac: sha256_hex(b"mac"),
        kid: None,
    }
}

#[test]
fn pre_freeze_revocation_and_host_denial_both_return_only_work_to_center() {
    for denied in [false, true] {
        let (_dir, store) = open();
        let p = qualify(&store, "edge", "Ada", "env");
        enqueue(&store, "job", Some("Bob"), false);
        mark(&store, "job");
        enqueue(&store, "draft", Some("Bob"), true);
        let draft = store
            .claim(
                ClaimFilter {
                    capabilities: vec![DRAFT_CAPABILITY.into()],
                    ..filter("edge", "draft")
                },
                2,
            )
            .unwrap()
            .unwrap()
            .lease;
        let lease = work(&store, &p, "job").unwrap();
        let l = lease.lease_ref();
        let digest = report(&store, &lease);
        if denied {
            store.freeze_formal(&l, "edge", Some(&digest)).unwrap();
            store
                .decide_formal(&l, "edge", Some(&digest), None, 6)
                .unwrap();
        } else {
            store.revoke_formal_permit(&p, 6).unwrap();
        }
        assert!(store.freeze_formal(&l, "edge", Some(&digest)).is_err());
        store.start(&draft.lease_ref(), "edge", 60000, 7).unwrap();
        assert!(store.claim(filter("other", "job"), 8).unwrap().is_none());
        assert!(store.claim(filter("center", "job"), 8).unwrap().is_none());
        assert!(store
            .claim_and_start(filter("center", "job"), 60_000, 8)
            .unwrap()
            .is_none());
        assert!(store
            .claim_reviewer(filter("center", "job"), 1, "other", 8)
            .unwrap()
            .is_none());
        let replacement = store
            .claim_reviewer(filter("center", "job"), 1, "center", 8)
            .unwrap()
            .unwrap()
            .lease;
        assert_eq!(replacement.attempt, 1);
        assert!(replacement.epoch > lease.epoch);
        assert_eq!(store.formal_progress(&p).unwrap().approved, 0);
    }
}

#[test]
fn explicit_retirement_fences_late_results_without_a_winner() {
    let (dir, store) = open();
    let p = qualify(&store, "edge", "Ada", "env");
    enqueue(&store, "retired", Some("Bob"), false);
    mark(&store, "retired");
    let lease = work(&store, &p, "retired").unwrap();
    let digest = report(&store, &lease);
    let l = lease.lease_ref();
    assert_eq!(store.formal_decision(&l.lease_id).unwrap(), None);
    store.freeze_formal(&l, "edge", Some(&digest)).unwrap();
    assert_eq!(store.formal_decision(&l.lease_id).unwrap(), Some(None));
    drop(store);
    let store = Store::open(dir.path(), StoreOptions::default()).unwrap();
    assert!(store.retire_formal(&l, "edge", None, 7).is_err());
    assert_eq!(store.formal_decision(&l.lease_id).unwrap(), Some(None));
    store.retire_formal(&l, "edge", Some(&digest), 8).unwrap();
    assert!(store.formal_eligible(&p, 9).unwrap());
    assert_eq!(store.formal_progress(&p).unwrap().approved, 0);
    assert_eq!(store.formal_decision(&l.lease_id).unwrap(), None);
    assert!(store.freeze_formal(&l, "edge", Some(&digest)).is_err());
    drop(store);
    let store = Store::open(dir.path(), StoreOptions::default()).unwrap();
    let view = store.job_status("L1", "retired").unwrap().unwrap().view;
    assert_eq!(view.state, pmev_contract::pm_v1::JobState::Exhausted);
    assert!(view.signed.is_none());
    assert!(store.pending_verifications(None, 10).unwrap().is_empty());
}

fn reserve(store: &Store, p: &FormalPermit, expiry: u64) -> String {
    use crate::admission::{Admission, SlotOffer};
    store.bind_pool("formal-pool").unwrap();
    let id = format!("pmformal-{}", sha256_hex(b"reservation"));
    let offer = p.clone();
    let ack = store
        .admit_lean(
            job(&id, Some("Bob"), false),
            "formal-pool".into(),
            true,
            || 2,
            move |worker, _| {
                (worker.worker_id == offer.worker_id).then(|| SlotOffer {
                    free: 1,
                    expires_ms: expiry,
                    permit: Some(offer.clone()),
                })
            },
        )
        .unwrap();
    assert!(matches!(ack, Admission::Accepted(_)));
    id
}

fn audit_stock() -> (TempDir, Store, FormalPermit, String) {
    let (dir, store) = open();
    let a = qualify(&store, "edge", "Ada", "env");
    let mut profile = store.worker("edge").unwrap().unwrap().profile;
    profile.worker_id = "auditor".into();
    profile.member_id = "Dee".into();
    store.register_worker(profile, 1).unwrap();
    let b = qualify(&store, "auditor", "Dee", "env");
    let id = reserve(&store, &b, 40_000);
    enqueue(&store, "origin", Some("Bob"), false);
    mark(&store, "origin");
    let origin = work(&store, &a, "origin").unwrap();
    let digest = report(&store, &origin);
    let key = origin.lease_ref();
    let decision = "12345678-0000-0000-0000-123456789abc";
    store.freeze_formal(&key, "edge", Some(&digest)).unwrap();
    store
        .decide_formal(&key, "edge", Some(&digest), Some(decision), 6)
        .unwrap();
    let receipt = passed_receipt(&store, &origin, decision);
    store
        .complete_certificate(&key, "edge", &digest, 7, move || Ok(receipt))
        .unwrap();
    let mut sample = job("audit", Some("Bob"), false);
    sample.schedule.canary_kind = Some("mutation".into());
    sample.payload.request.work_id = "origin".into();
    let test = crate::NewCanary {
        canary_id: "audit".into(),
        record: r#"{"origin_request_id":"origin"}"#.into(),
        job: sample,
    };
    assert!(store.stock_formal_canary(test, "origin", None, 8).unwrap());
    (dir, store, b, id)
}

fn submit_audit(store: &Store, b: &FormalPermit, id: &str) {
    assert!(store
        .assign_restricted_canary_if_fits("audit", "auditor", 4096, 9)
        .unwrap());
    let l = store
        .claim_audit(filter("auditor", "audit"), 1, b, id, 10)
        .unwrap()
        .unwrap()
        .lease;
    assert!(store.reservations(11).unwrap().is_empty());
    store.start(&l.lease_ref(), "auditor", 60_000, 11).unwrap();
    store
        .submit(
            Submission {
                lease: l.lease_ref(),
                worker_id: "auditor".into(),
                digest: sha256_hex(b"reject"),
                report: WorkerReport::Failed {
                    detail: "type mismatch".into(),
                    confirmations: 1,
                },
            },
            12,
        )
        .unwrap();
}

#[test]
fn audit_substitution_survives_restart_without_a_center_takeover() {
    let (dir, store, b, id) = audit_stock();
    submit_audit(&store, &b, &id);
    drop(store);
    let store = Store::open(dir.path(), StoreOptions::default()).unwrap();
    assert!(store
        .recover_pilot(filter("center", &id), 1, "center", false, 41_000)
        .unwrap()
        .is_none());
    assert!(store
        .settle_canary("audit", 41_001, |_| panic!("no global credit"))
        .unwrap());
    assert_eq!(store.formal_progress(&b).unwrap().caught, 1);
    drop(store);
    let store = Store::open(dir.path(), StoreOptions::default()).unwrap();
    assert!(store
        .recover_pilot(filter("center", &id), 1, "center", false, 71_000)
        .unwrap()
        .is_none());
    let first = store
        .claim_formal(filter("auditor", &id), 1, &b, FormalPurpose::Work, 71_001)
        .unwrap()
        .unwrap();
    assert_eq!(first.lease.epoch, 1);
}

#[test]
fn expired_reservation_and_restart_do_not_authorize_an_early_first_attempt() {
    let (dir, store) = open();
    let permit = qualify(&store, "edge", "Ada", "env");
    let id = reserve(&store, &permit, 10);
    assert!(store
        .recover_pilot(filter("center", &id), 1, "center", true, 3)
        .unwrap()
        .is_none());
    assert!(store
        .claim_reviewer(filter("center", &id), 1, "center", 11)
        .unwrap()
        .is_none());
    drop(store);
    let store = Store::open(dir.path(), StoreOptions::default()).unwrap();
    assert_eq!(store.reconcile_reviewer("center", 12).unwrap(), 0);
    assert!(store
        .recover_pilot(filter("center", &id), 1, "center", false, 13)
        .unwrap()
        .is_none());
    let claimed = store
        .claim_formal(filter("edge", &id), 1, &permit, FormalPurpose::Work, 14)
        .unwrap()
        .unwrap();
    assert_eq!(claimed.lease.epoch, 1);
    store.revoke_formal_permit(&permit, 15).unwrap();
    let next = store
        .claim_reviewer(filter("center", &id), 1, "center", 16)
        .unwrap()
        .unwrap();
    assert_eq!(next.lease.epoch, 2);
    assert_eq!(next.lease.attempt, 1);
}

#[test]
fn an_early_pre_upgrade_center_hold_is_returned_without_barring_later_reruns() {
    let (dir, store) = open();
    let p = qualify(&store, "edge", "Ada", "env");
    enqueue(&store, "legacy", Some("Bob"), false);
    // An older writer allowed a designated center to claim with no rerun
    // flag. Apply the fixture marker after the claim to reproduce that state.
    let lease = store
        .claim(filter("center", "legacy"), 3)
        .unwrap()
        .unwrap()
        .lease;
    mark(&store, "legacy");
    let digest = report(&store, &lease);
    assert!(store
        .freeze_formal(&lease.lease_ref(), "center", Some(&digest))
        .is_err());
    drop(store);
    let store = Store::open(dir.path(), StoreOptions::default()).unwrap();
    assert_eq!(store.reconcile_reviewer("center", 6).unwrap(), 1);
    assert!(store
        .claim_reviewer(filter("center", "legacy"), 1, "center", 7)
        .unwrap()
        .is_none());
    let first = store
        .claim_formal(filter("edge", "legacy"), 1, &p, FormalPurpose::Work, 8)
        .unwrap()
        .unwrap();
    assert_eq!(first.lease.attempt, 1);
    store.revoke_formal_permit(&p, 9).unwrap();
    let retry = store
        .claim_reviewer(filter("center", "legacy"), 1, "center", 10)
        .unwrap()
        .unwrap();
    assert_eq!(retry.lease.epoch, 3);
    assert_eq!(retry.lease.attempt, 1);
}

#[test]
fn stalled_and_stopped_orders_fall_back_only_after_the_reservation() {
    for (stopped, expiry, at) in [(false, 9, 30_002), (false, 42_000, 42_000), (true, 9, 9)] {
        let (dir, store) = open();
        let permit = qualify(&store, "edge", "Ada", "env");
        let id = reserve(&store, &permit, expiry);
        assert!(store
            .recover_pilot(filter("center", &id), 1, "center", stopped, at - 1)
            .unwrap()
            .is_none());
        let lease = store
            .recover_pilot(filter("center", &id), 1, "center", stopped, at)
            .unwrap()
            .unwrap()
            .lease;
        drop(store);
        let store = Store::open(dir.path(), StoreOptions::default()).unwrap();
        assert_eq!(store.reconcile_reviewer("center", at + 1).unwrap(), 0);
        let digest = report(&store, &lease);
        assert!(store
            .freeze_formal(&lease.lease_ref(), "center", Some(&digest))
            .unwrap()
            .is_none());
    }
}

#[test]
fn changed_reviewer_recovers_only_unfrozen_center_holds() {
    let (dir, store) = open();
    let mut replacement = store.worker("center").unwrap().unwrap().profile;
    replacement.worker_id = "replacement".into();
    store.register_worker(replacement, 1).unwrap();
    let p = qualify(&store, "edge", "Ada", "env");
    for id in ["old", "locked"] {
        enqueue(&store, id, Some("Bob"), false);
        mark(&store, id);
        let restricted = work(&store, &p, id).unwrap();
        let digest = report(&store, &restricted);
        store
            .freeze_formal(&restricted.lease_ref(), "edge", Some(&digest))
            .unwrap();
        store
            .decide_formal(&restricted.lease_ref(), "edge", Some(&digest), None, 6)
            .unwrap();
        let lease = store
            .claim_reviewer(filter("center", id), 2, "center", 7)
            .unwrap()
            .unwrap()
            .lease;
        let digest = report(&store, &lease);
        if id == "locked" {
            store
                .freeze_formal(&lease.lease_ref(), "center", Some(&digest))
                .unwrap();
        }
    }
    assert_eq!(store.reconcile_reviewer("center", 8).unwrap(), 0);
    assert_eq!(store.reconcile_reviewer("replacement", 9).unwrap(), 1);
    assert!(store
        .recover_pilot(filter("center", "old"), 1, "replacement", false, 9)
        .unwrap()
        .is_none());
    let pending = store.pending_verifications(None, 10).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].lease.request_id, "locked");
    let l = pending[0].lease.lease_ref();
    store
        .retire_formal(&l, "center", Some(&sha256_hex(b"certificate")), 10)
        .unwrap();
    assert!(store.pending_verifications(None, 10).unwrap().is_empty());
    let next = store
        .claim_reviewer(
            ClaimFilter {
                trusted: true,
                ..filter("replacement", "old")
            },
            1,
            "replacement",
            11,
        )
        .unwrap()
        .unwrap()
        .lease;
    assert_eq!(next.attempt, 1);
    assert_eq!(next.epoch, 3);

    // A temporary replacement must not strand the order on failback.
    drop(store);
    let store = Store::open(dir.path(), StoreOptions::default()).unwrap();
    assert_eq!(store.reconcile_reviewer("center", 12).unwrap(), 1);
    assert_eq!(store.reconcile_reviewer("center", 12).unwrap(), 0);
    assert!(matches!(
        store.start(&next.lease_ref(), "replacement", 60_000, 13),
        Err(StoreError::StaleLease(_))
    ));
    assert!(store.claim(filter("center", "old"), 13).unwrap().is_none());
    let restored = store
        .recover_pilot(filter("center", "old"), 1, "center", false, 13)
        .unwrap()
        .expect("the configured reviewer can reclaim this order")
        .lease;
    assert_eq!(restored.attempt, 1);
    assert_eq!(restored.epoch, 4);
}
