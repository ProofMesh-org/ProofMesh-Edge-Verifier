use super::*;
use pmev_contract::edge_v2::MemoryClass;

fn offer(worker: &str) -> ClaimFilter {
    ClaimFilter {
        capabilities: vec![FORMAL.into()],
        ..filter(worker)
    }
}

fn seed(f: &Fixture, id: &str, ram: u32) {
    signed_source(f, id, "b", "Author", ram);
    let mut sample = canary(id);
    sample.record = format!(r#"{{"origin_request_id":"{id}"}}"#);
    sample.job.schedule.est_peak_ram_mb = ram;
    assert!(f.store.stock_formal_canary(sample, id, None, T0).unwrap());
}

fn named(worker: &str, id: &str) -> ClaimFilter {
    ClaimFilter {
        request_id: Some(format!("req-{id}")),
        ..offer(worker)
    }
}

#[test]
fn filters_exposure_memory_and_trust_before_sampling_and_again_on_claim() {
    let f = Fixture::new();
    use MemoryClass::{Split, Whole};
    seed(&f, "little", 2048);
    seed(&f, "big", 4096);
    let sample = |worker, class| {
        f.store
            .idle_formal_candidate(&offer(worker), class, T0, 5)
            .unwrap()
            .map(|s| s.canary_id)
    };
    assert!(sample("b", None).is_none(), "origin verifier");
    assert_eq!(sample("a", Some(Split)).as_deref(), Some("little"));
    assert_eq!(sample("a", Some(Whole)).as_deref(), Some("big"));
    let take = |worker, id, class, expected| {
        f.store
            .claim_idle_formal(named(worker, id), class, expected, T0)
            .unwrap()
    };
    assert!(take("a", "big", Some(Split), "big").is_none());
    assert!(take("a", "little", None, "big").is_none());
    assert!(take("b", "little", None, "little").is_none());
    let mut central = named("a", "little");
    central.trusted = true;
    assert!(f
        .store
        .claim_idle_formal(central, None, "little", T0)
        .is_err());
    f.store
        .update_trust("a", |t| t.state = TrustState::Active)
        .unwrap();
    assert!(take("a", "little", None, "little").is_none());
    assert!(sample("a", None).is_none());
    assert_eq!(ready(&f).len(), 2);
}

#[test]
fn idle_acquisition_cannot_displace_real_work_or_reserve_two_exams() {
    let f = Fixture::new();
    seed(&f, "one", 2048);
    seed(&f, "two", 2048);
    f.store.update_trust("a", |t| t.canary_due = false).unwrap();
    let take = |id| {
        f.store
            .claim_idle_formal(named("a", id), None, id, T0)
            .unwrap()
    };
    f.enqueue("business");
    let held = f.run("a", T0);
    assert!(take("one").is_none());
    assert_eq!(ready(&f).len(), 2);
    assert!(!f.store.worker("a").unwrap().unwrap().canary_due);
    f.submit(&held, kproof(), T0).unwrap();
    f.settle(&held, Outcome::Passed, None, T0).unwrap();
    let (left, right) = std::thread::scope(|scope| {
        let x = scope.spawn(|| take("one"));
        let y = scope.spawn(|| take("two"));
        (x.join().unwrap(), y.join().unwrap())
    });
    assert_ne!(left.is_some(), right.is_some());
    let id = if left.is_some() { "one" } else { "two" };
    assert!(f.store.worker("a").unwrap().unwrap().canary_due);
    assert!(!f.store.withdraw_queued_formal(id, T0).unwrap());
    assert_eq!(outstanding(&f, "a").unwrap().canary_id, id);
    assert_eq!(ready(&f).len(), 1);
}

#[test]
fn a_live_origin_and_independent_member_are_rechecked_in_the_writer() {
    let f = Fixture::new();
    seed(&f, "old", 2048);
    let sample = f
        .store
        .idle_formal_candidate(&offer("a"), None, T0, 0)
        .unwrap()
        .unwrap();
    assert_eq!(sample.canary_id, "old");
    f.store.prune_settled(T0 + 1, 10).unwrap();
    assert!(f
        .store
        .claim_idle_formal(named("a", "old"), None, "old", T0 + 2)
        .unwrap()
        .is_none());
    assert_eq!(ready(&f), ["old"]);
    assert!(f.store.withdraw_queued_formal("old", T0 + 2).unwrap());
    assert!(ready(&f).is_empty());
}

#[test]
fn rotation_considers_probation_between_draws_and_respects_the_offered_class() {
    let f = Fixture::new();
    seed(&f, "small", 2048);
    seed(&f, "large", 4096);
    for w in ["a", "c"] {
        f.store.update_trust(w, |t| t.canary_due = false).unwrap();
    }
    let need = |worker: &str, class| StockOffer {
        worker: worker.to_owned(),
        cap: 4096,
        class: Some(class),
        purpose: StockPurpose::Probation,
    };
    let small = need("a", MemoryClass::Split);
    let large = need("c", MemoryClass::Whole);
    let rotate = |waiting: &[StockOffer]| {
        f.store
            .formal_replacement(LANE, FORMAL, "lean436", waiting)
            .unwrap()
    };
    assert_eq!(
        rotate(std::slice::from_ref(&small)).as_deref(),
        Some("large")
    );
    assert!(rotate(&[small, large]).is_none());
}

fn probation_offer(worker: &str) -> StockOffer {
    StockOffer {
        worker: worker.to_owned(),
        cap: 4096,
        purpose: StockPurpose::Probation,
        class: None,
    }
}

#[test]
fn a_second_device_with_other_capacity_cannot_hide_an_idle_offers_only_sample() {
    let f = Fixture::new();
    seed(&f, "small", 2048);
    seed(&f, "large", 4096);
    signed_source(&f, "fresh", "b", "Author", 4096);
    let mut device = profile("also-a", MemoryTier::T1_16G);
    device.member_id = f
        .store
        .worker("a")
        .unwrap()
        .unwrap()
        .profile
        .member_id
        .to_ascii_uppercase();
    f.store.register_worker(device, T0).unwrap();
    f.store
        .update_trust("also-a", |t| t.canary_due = true)
        .unwrap();
    let idle = StockOffer {
        cap: 2048,
        class: Some(MemoryClass::Split),
        ..probation_offer("a")
    };
    let business = StockOffer {
        purpose: StockPurpose::Business,
        ..probation_offer("also-a")
    };
    let replace = |old, waiting: &[StockOffer]| {
        let mut new = canary("fresh");
        new.record = r#"{"origin_request_id":"fresh"}"#.into();
        new.job.schedule.est_peak_ram_mb = 4096;
        f.store
            .stock_formal_canary_for(new, "fresh", Some(old), waiting, T0)
            .unwrap()
    };
    // A new offer arrived while the old nomination was being forged.
    let waiting = [idle.clone(), business.clone(), idle];
    assert!(!replace("small", &waiting));
    let mut before = ready(&f);
    before.sort();
    assert_eq!(before, ["large", "small"]);
    let rotate = |offers: &[StockOffer]| {
        f.store
            .formal_replacement(LANE, FORMAL, "lean436", offers)
            .unwrap()
    };
    assert_eq!(rotate(&waiting).as_deref(), Some("large"));
    let whole = StockOffer {
        class: Some(MemoryClass::Whole),
        ..business
    };
    assert_eq!(rotate(&[waiting[0].clone(), whole.clone()]), None);
    assert!(!replace("large", &[waiting[0].clone(), whole]));
    assert!(replace("large", &waiting));
    let mut after = ready(&f);
    after.sort();
    assert_eq!(after, ["fresh", "small"]);
}

#[test]
fn every_one_of_sixteen_samples_can_be_someones_last_choice() {
    let f = Fixture::new();
    for n in 0..16 {
        seed(&f, &format!("sample-{n}"), 2048);
    }
    let mut waiting = Vec::new();
    for n in 0..16 {
        let who = profile(&format!("examinee-{n}"), MemoryTier::T1_16G);
        waiting.push(probation_offer(&who.worker_id));
        f.store.register_worker(who.clone(), T0).unwrap();
        // This member submitted all but one of the original works.
        for j in (0..16).filter(|j| *j != n) {
            let mut seen = job(&format!("seen-{n}-{j}"), FORMAL);
            seen.payload.request.work_id = format!("work-sample-{j}");
            seen.payload.submitter_member_id = Some(who.member_id.clone());
            f.store.enqueue(seen, T0).unwrap();
        }
    }
    let rotate = |offers: &[StockOffer]| {
        f.store
            .formal_replacement(LANE, FORMAL, "lean436", offers)
            .unwrap()
    };
    assert_eq!(
        f.store
            .ready_canaries(LANE, FORMAL, "lean436", 64)
            .unwrap()
            .len(),
        16
    );
    assert_eq!(rotate(&waiting), None);
    // Repeated polls cannot double-count a member's one available sample.
    waiting.push(waiting[0].clone());
    assert_eq!(rotate(&waiting), None);
    waiting.remove(7);
    assert_eq!(rotate(&waiting).as_deref(), Some("sample-7"));
}

#[test]
fn pruning_an_alternative_origin_during_forging_protects_the_last_live_question() {
    let f = Fixture::new();
    // Insert the second question's origin first so retention prunes it first.
    signed_source(&f, "alternate", "b", "Author", 2048);
    seed(&f, "oldest", 2048);
    let mut second = canary("alternate");
    second.record = r#"{"origin_request_id":"alternate"}"#.into();
    second.job.schedule.est_peak_ram_mb = 2048;
    assert!(f
        .store
        .stock_formal_canary(second, "alternate", None, T0)
        .unwrap());
    signed_source(&f, "fresh", "b", "Author", 2048);
    // Public admission records outlive their underlying signed jobs.
    f.store.bind_pool("test").unwrap();
    assert_eq!(f.sql().execute(
        "INSERT INTO admission_orders (request_id, lane_id, payload_sha256, public_l1, job_id, decided_ms)
         SELECT request_id, lane_id, payload_sha256, 1, job_id, 0 FROM jobs WHERE canary_kind IS NULL", []
    ).unwrap(), 3);
    let offers = [
        StockPurpose::Business,
        StockPurpose::PublicAudit,
        StockPurpose::Probation,
    ]
    .map(|purpose| StockOffer {
        purpose,
        ..probation_offer("a")
    });
    let rotate = |offer: &StockOffer| {
        f.store
            .formal_replacement(LANE, FORMAL, "lean436", std::slice::from_ref(offer))
            .unwrap()
    };
    for offer in &offers {
        assert_eq!(rotate(offer).as_deref(), Some("oldest"));
    }
    assert_eq!(
        f.store.prune_settled(T0 + 1, 1).unwrap(),
        [(LANE.into(), "alternate".into())]
    );
    assert!(f.store.formal_canary_source_present("oldest").unwrap());
    assert!(!f.store.formal_canary_source_present("alternate").unwrap());
    for offer in offers {
        let mut new = canary("fresh");
        new.record = r#"{"origin_request_id":"fresh"}"#.into();
        assert_ne!(rotate(&offer).as_deref(), Some("oldest"));
        assert!(!f
            .store
            .stock_formal_canary_for(new, "fresh", Some("oldest"), &[offer], T0 + 2)
            .unwrap());
    }
    assert_eq!(ready(&f), ["alternate", "oldest"]);
}

#[test]
fn replacement_rechecks_coverage_if_another_question_was_taken_during_forging() {
    let f = Fixture::new();
    seed(&f, "oldest", 2048);
    seed(&f, "other", 2048);
    signed_source(&f, "fresh", "b", "Author", 2048);
    let waiting = [probation_offer("a")];
    let old = f
        .store
        .formal_replacement(LANE, FORMAL, "lean436", &waiting)
        .unwrap()
        .unwrap();
    assert_eq!(old, "oldest");
    // The nominated sample is still unassigned, but it has become A's last one.
    assert!(f.store.assign_canary("other", "c", T0).unwrap());
    let replace = |offers: &[StockOffer]| {
        let mut new = canary("fresh");
        new.record = r#"{"origin_request_id":"fresh"}"#.into();
        f.store
            .stock_formal_canary_for(new, "fresh", Some(&old), offers, T0)
            .unwrap()
    };
    assert!(!replace(&waiting));
    assert_eq!(ready(&f), ["oldest"]);
    assert_eq!(outstanding(&f, "c").unwrap().canary_id, "other");
    // B saw the old original and has no claim on the unused sample.
    assert!(replace(&[probation_offer("b")]));
    assert_eq!(ready(&f), ["fresh"]);
    assert_eq!(outstanding(&f, "c").unwrap().canary_id, "other");
}
