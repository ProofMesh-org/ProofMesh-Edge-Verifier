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
