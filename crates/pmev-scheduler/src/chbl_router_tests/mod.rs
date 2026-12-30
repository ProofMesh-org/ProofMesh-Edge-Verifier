use super::MemoryTier::{T1_16G as T1, T2_32G as T2, T3_64G as T3, T4_128G as T4};
use super::*;
use crate::digest::{Baseline, BaselineFilter, MAX_REPORTED_KEYS};

const MIB: u64 = 1 << 20;

fn module(key: u64, mib: u64) -> ModuleWeight {
    ModuleWeight {
        key: mix64(key),
        bytes: mib * MIB,
    }
}

fn closure(keys: std::ops::Range<u64>, mib: u64) -> Closure {
    let modules: Vec<_> = keys.map(|k| module(k, mib)).collect();
    Closure::new(&[], &modules).unwrap()
}

fn job(closure: Closure) -> JobDemand {
    JobDemand {
        submitter: Some("submitter".into()),
        ..JobDemand::new(Arc::new(closure), T1)
    }
}

fn add(router: &mut Router, id: &str, tier: MemoryTier, slots: u32) {
    let spec = NodeSpec {
        worker_id: id.into(),
        member_id: format!("m-{id}"),
        tier,
        slots,
        trusted: false,
    };
    router.register(spec, 0).unwrap();
    router.set_waiting(id, true);
}

fn cache(router: &mut Router, id: &str, generation: u64, closure: &Closure) {
    let keys: Vec<u64> = closure.sample.iter().map(|m| m.key).collect();
    let baseline = Baseline {
        incarnation: 1,
        generation,
        covers_seq: 0,
        filter: BaselineFilter::build(&keys).unwrap(),
    };
    router.apply_baseline(id, baseline).unwrap().unwrap();
}

fn placed(route: Route) -> Placement {
    match route {
        Route::Assigned(p) => p,
        other => panic!("expected a placement, got {other:?}"),
    }
}

fn chosen(router: &mut Router, job: &JobDemand, now: u64) -> String {
    placed(router.route(job, now)).worker_id
}

/// Recomputes the load totals from scratch.
fn check_totals(router: &Router) {
    let mut expected = [TierLoad::default(); 4];
    for node in router.nodes.iter().flatten() {
        Router::account(&mut expected, node, true);
    }
    assert_eq!(format!("{expected:?}"), format!("{:?}", router.load));
}

// Keep every case in chbl_router::tests for existing test filters.
include!("affinity.rs");
include!("eligibility.rs");
include!("placement.rs");
include!("membership.rs");
