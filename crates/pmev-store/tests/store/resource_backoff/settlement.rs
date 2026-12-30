#[test]
fn untrusted_report_cannot_end_formal_or_seed_global_evidence() {
    let f = Fixture::new();
    let mut j = same("first");
    j.schedule.max_attempts = 1;
    f.store.enqueue(j, T0).unwrap();
    let a = f.run("a", T0);
    assert!(matches!(
        f.submit(&a, limited(), T0 + 1).unwrap(),
        SubmitOutcome::Requeued { .. }
    ));
    assert!(f.try_claim("b", T0 + 2).is_none());
    let b = f.run_trusted("b", T0 + 2);
    assert_eq!(f.submit(&b, limited(), T0 + 3).unwrap(), END);
    settle_limit(&f, &b, T0 + 4);
    f.store.enqueue(same("second"), T0 + 5).unwrap();
    assert!(eligible(&f, "second", filter("a"), T0 + 5));
}

#[test]
fn a_larger_actual_offer_is_a_new_trial_even_on_the_same_tier() {
    let f = Fixture::new();
    f.store.enqueue(same("resource"), T0).unwrap();
    let a = f.run_trusted("a", T0);
    assert!(matches!(
        f.submit(&a, limited(), T0 + 1).unwrap(),
        SubmitOutcome::Requeued { .. }
    ));
    let mut offer = trusted("b");
    offer.memory_cap_mb = 8192;
    let b = f
        .store
        .claim_and_start(offer, TTL, T0 + 2)
        .unwrap()
        .unwrap()
        .lease;
    assert!(matches!(
        f.submit(&b, limited(), T0 + 3).unwrap(),
        SubmitOutcome::Requeued { .. }
    ));
    let c = f.run_trusted("c", T0 + 4);
    assert_eq!(f.submit(&c, limited(), T0 + 5).unwrap(), END);
    assert_eq!(f.attempts("resource"), 3);
}
