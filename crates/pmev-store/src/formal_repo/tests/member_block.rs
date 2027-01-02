use super::*;

fn restricted(store: &Store, worker: &str, member: &str, id: &str) -> (FormalPermit, JobLease) {
    let permit = qualify(store, worker, member, "env");
    enqueue(store, id, Some("Bob"), false);
    mark(store, id);
    let lease = work(store, &permit, id).unwrap();
    (permit, lease)
}

fn block_edge(store: &Store) {
    block_device(store, "edge");
}

fn block_device(store: &Store, worker: &str) {
    let mut probe = job("probe", None, true);
    probe.payload.source = "theorem t : True := 0".into();
    probe.payload.request.content_sha256 = sha256_hex(probe.payload.source.as_bytes());
    probe.schedule.canary_kind = Some("draft_probe".into());
    probe.schedule.max_attempts = 1;
    let sample = crate::NewCanary {
        canary_id: "probe".into(),
        record: r#"{"rejection":{}}"#.into(),
        job: probe,
    };
    assert!(store.insert_canary(sample, 7).unwrap());
    let mut f = filter(worker, "probe");
    f.capabilities = vec![DRAFT_CAPABILITY.into()];
    let expected = store.draft_progress(worker).unwrap();
    let lease = store
        .claim_draft_probe(f, &expected, 7)
        .unwrap()
        .unwrap()
        .lease;
    store.start(&lease.lease_ref(), worker, 60_000, 8).unwrap();
    let answer = Submission {
        lease: lease.lease_ref(),
        worker_id: worker.into(),
        digest: sha256_hex(b"false pass"),
        report: WorkerReport::DraftPassed { detail: None },
    };
    store.submit(answer, 9).unwrap();
    assert!(store
        .settle_draft_probe("probe", 10, |p, _| p.blocked = true)
        .unwrap());
}

#[test]
fn blocked_auditor_cannot_trigger_refill_from_an_available_public_origin() {
    let (_dir, store, permit, _) = audit_stock();
    store.withdraw_unused_canary("audit", 9).unwrap();
    store.set_formal_audit_due(&permit, true).unwrap();
    let mut twin = store.worker("auditor").unwrap().unwrap().profile;
    twin.worker_id = "twin".into();
    store.register_worker(twin, 1).unwrap();
    let sources = || {
        store
            .restricted_canary_origins(&permit, 4096, None, 8, &mut None, 13)
            .unwrap()
            .0
    };
    let before = sources();
    assert_eq!(before.len(), 1);
    assert_eq!(before[0].request.request_id, "origin");
    block_device(&store, "twin");
    assert_eq!(
        store.formal_permit("auditor", 13).unwrap(),
        Some(permit.clone())
    );
    assert!(store.formal_progress(&permit).unwrap().audit_due);
    assert!(sources().is_empty());
}

#[test]
fn blocked_member_cannot_reserve_audit_stock_but_submitted_evidence_survives() {
    for submitted in [false, true] {
        let (dir, store, permit, id) = audit_stock();
        let mut twin = store.worker("auditor").unwrap().unwrap().profile;
        twin.worker_id = "twin".into();
        store.register_worker(twin, 1).unwrap();
        if submitted {
            submit_audit(&store, &permit, &id);
        }
        block_device(&store, "twin");
        if !submitted {
            assert!(!store
                .assign_restricted_canary_if_fits("audit", "auditor", 4096, 13)
                .unwrap());
            assert!(store
                .assign_formal_canary_if_fits("audit", "auditor", 4096, 13)
                .unwrap());
            continue;
        }
        store.revoke_formal_permit(&permit, 13).unwrap();
        drop(store);
        let store = Store::open(dir.path(), StoreOptions::default()).unwrap();
        assert!(store.formal_permit("auditor", 14).unwrap().is_none());
        assert!(store
            .settle_canary("audit", 14, |_| panic!("no global credit"))
            .unwrap());
        assert!(!store
            .settle_canary("audit", 15, |_| panic!("no replay"))
            .unwrap());
    }
}

#[test]
fn sibling_block_returns_started_and_submitted_work_only_to_center() {
    for submitted in [false, true] {
        let (_dir, store) = open();
        let (p, lease) = restricted(&store, "other", "ADA", "order");
        let mut peer = store.worker("center").unwrap().unwrap().profile;
        peer.worker_id = "peer".into();
        store.register_worker(peer, 1).unwrap();
        let (unrelated, keep) = restricted(&store, "peer", "Carol", "independent");
        let key = lease.lease_ref();
        store.start(&key, "other", 60_000, 4).unwrap();
        assert!(store.formal_live(&key, &p, 4).unwrap());
        let digest = sha256_hex(b"certificate");
        let result = Submission {
            lease: key.clone(),
            worker_id: "other".into(),
            digest: sha256_hex(b"report"),
            report: WorkerReport::KproofUploaded {
                sha256: digest.clone(),
                size_bytes: 42,
            },
        };
        if submitted {
            store.submit(result.clone(), 5).unwrap();
        }
        block_edge(&store);
        assert!(store
            .formal_live(&keep.lease_ref(), &unrelated, 11)
            .unwrap());
        assert!(!store.formal_live(&key, &p, 11).unwrap());
        assert!(!store.formal_eligible(&p, 11).unwrap());
        assert_eq!(store.formal_permit("other", 11).unwrap(), Some(p.clone()));
        assert!(matches!(
            store.renew(&key, "other", 60_000, 11),
            Err(StoreError::StaleLease(_))
        ));
        let retry = store.submit(result, 11);
        if submitted {
            assert!(retry.unwrap().replayed);
        } else {
            assert!(matches!(retry, Err(StoreError::StaleLease(_))));
        }
        assert!(matches!(
            store.freeze_formal(&key, "other", Some(&digest)),
            Err(StoreError::StaleLease(_))
        ));
        assert!(store.pending_verifications(None, 1).unwrap().is_empty());
        assert_eq!(store.formal_progress(&p).unwrap().approved, 0);
        assert!(store
            .claim(filter("center", "order"), 11)
            .unwrap()
            .is_none());
        let next = store
            .claim_reviewer(filter("center", "order"), 1, "center", 12)
            .unwrap()
            .unwrap()
            .lease;
        assert_eq!(next.attempt, 1);
        assert!(next.epoch > key.epoch);
        store
            .start(&next.lease_ref(), "center", 60_000, 13)
            .unwrap();
    }
}

#[test]
fn sibling_block_preserves_pending_and_approved_freezes_across_restart() {
    let decision = "12345678-0000-0000-0000-123456789abc";
    for prior in [None, Some(decision)] {
        let (dir, store) = open();
        let (p, lease) = restricted(&store, "other", "ADA", "order");
        let key = lease.lease_ref();
        let digest = report(&store, &lease);
        let grant = store
            .freeze_formal(&key, "other", Some(&digest))
            .unwrap()
            .unwrap();
        if prior.is_some() {
            store
                .decide_formal(&key, "other", Some(&digest), prior, 6)
                .unwrap();
        }
        block_edge(&store);
        drop(store);
        let store = Store::open(dir.path(), StoreOptions::default()).unwrap();
        assert_eq!(
            store.formal_decision(&key.lease_id).unwrap(),
            Some(prior.map(str::to_owned))
        );
        assert_eq!(
            store.freeze_formal(&key, "other", Some(&digest)).unwrap(),
            Some(grant)
        );
        store
            .decide_formal(&key, "other", Some(&digest), Some(decision), 11)
            .unwrap();
        assert!(store
            .decide_formal(&key, "other", Some(&digest), None, 12)
            .is_err());
        let signed = passed_receipt(&store, &lease, decision);
        store
            .complete_certificate(&key, "other", &digest, 13, move || Ok(signed))
            .unwrap();
        assert!(matches!(
            store.complete_certificate(&key, "other", &digest, 14, || panic!("duplicate")),
            Err(StoreError::AlreadySettled)
        ));
        assert_eq!(store.formal_progress(&p).unwrap().approved, 1);
        assert!(!store.formal_eligible(&p, 15).unwrap());
    }
}
