use crate::common::*;
use pmev_contract::{pm_v1::EnqueueStatus, tier::MemoryTier};
use pmev_store::*;
use std::{collections::BTreeSet, sync::Barrier, thread};

const THREADS: usize = 16;

#[test]
fn one_of_many_equal_enqueues_wins() {
    let f = Fixture::new();
    for round in 0..20 {
        let id = format!("r{round}");
        let barrier = Barrier::new(THREADS);
        let results: Vec<_> = thread::scope(|s| {
            let handles: Vec<_> = (0..THREADS)
                .map(|n| {
                    let (f, id, barrier) = (&f, &id, &barrier);
                    s.spawn(move || {
                        // Half of the threads send another payload under the same ID.
                        let mut new = job(id, FORMAL);
                        if n % 2 == 1 {
                            new.payload.submitter_member_id = None;
                        }
                        barrier.wait();
                        (n % 2, f.store.enqueue(new, T0).map(|ack| ack.status))
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let winners: Vec<_> = results
            .iter()
            .filter(|r| r.1 == Ok(EnqueueStatus::Enqueued))
            .collect();
        assert_eq!(winners.len(), 1);
        for (kind, result) in &results {
            if *kind != winners[0].0 {
                assert_eq!(*result, Err(StoreError::RequestConflict));
            } else {
                assert!(result.is_ok());
            }
        }
    }
    assert_eq!(f.store.lane_stats(LANE, T0).unwrap().formal.queued, 20);
}

#[test]
fn racing_claims_never_share_a_job() {
    let f = Fixture::new();
    const JOBS: usize = 200;
    for n in 0..JOBS {
        f.enqueue(&format!("r{n}"));
    }
    for n in 0..THREADS {
        f.store
            .register_worker(profile(&format!("w{n}"), MemoryTier::T1_16G), T0)
            .unwrap();
    }
    let barrier = Barrier::new(THREADS);
    let leases: Vec<JobLease> = thread::scope(|s| {
        let handles: Vec<_> = (0..THREADS)
            .map(|n| {
                let (f, barrier) = (&f, &barrier);
                s.spawn(move || {
                    let worker = format!("w{n}");
                    let mut mine = Vec::new();
                    barrier.wait();
                    while let Some(claimed) = f.try_claim(&worker, T0) {
                        mine.push(claimed.lease);
                    }
                    mine
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap())
            .collect()
    });
    assert_eq!(leases.len(), JOBS);
    let distinct =
        |key: fn(&JobLease) -> &String| leases.iter().map(key).collect::<BTreeSet<_>>().len();
    assert_eq!(distinct(|l| &l.request_id), JOBS);
    assert_eq!(distinct(|l| &l.lease_id), JOBS);
}

#[test]
fn overlapping_polls_cannot_both_commit_the_last_worker_slot() {
    let f = Fixture::new();
    let jobs = ["draft-one", "draft-two"];
    for id in jobs {
        f.store.enqueue(job(id, DRAFT), T0).unwrap();
    }
    let polled = Barrier::new(2);
    let poll = |id: &str| {
        let mut named = filter("a");
        named.request_id = Some(id.to_owned());
        assert_eq!(f.store.active_leases("a", T0), Ok(0));
        assert_eq!(f.store.candidates(&named, T0, 1).unwrap().len(), 1);
        polled.wait();
        f.store.claim_with_slots(named, 1, T0).unwrap()
    };
    let offers = thread::scope(|s| {
        let a = s.spawn(|| poll(jobs[0]));
        let b = s.spawn(|| poll(jobs[1]));
        [a.join().unwrap(), b.join().unwrap()]
    });
    assert_eq!(offers.iter().flatten().count(), 1);
    assert_eq!(f.store.active_leases("a", T0), Ok(1));
    assert_eq!(f.store.lane_stats(LANE, T0).unwrap().draft.queued, 1);
}
