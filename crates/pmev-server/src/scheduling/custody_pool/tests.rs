use super::*;
use pmev_cas::packfile::Codec;
use std::sync::Barrier;

pub(in crate::scheduling) fn test_reference(scheduler: &Scheduler, exhausted: bool) {
    use pmev_cas::packfile::FileKind;
    let refs = scheduler.references.as_ref().unwrap();
    let large = vec![5; 2 << 20];
    let small = vec![7; 128];
    let make = |kind, raw: &[u8], stored_len| FileEntry {
        kind,
        raw_len: raw.len() as u64,
        hash: blake3::hash(raw),
        codec: Codec::OleanzGroupMember,
        offset: 0,
        stored_len,
        target_base_addr: 0,
    };
    let mut leader = make(FileKind::Olean, &small, 2 << 20);
    leader.codec = Codec::OleanzS11;
    let group: Arc<[FileEntry]> = vec![leader, make(FileKind::OleanServer, &large, 0)].into();
    let files = [small, large]
        .iter()
        .enumerate()
        .map(|(i, raw)| ReferenceFile {
            source: ResampleSource::new(group.clone(), i, None).unwrap(),
            samples: Mutex::new(if exhausted && i == 1 {
                vec![]
            } else {
                scheduler
                    .samples(&mut refs.pool.reserve(SAMPLES).unwrap(), &group[i], raw)
                    .unwrap()
            }),
        })
        .collect();
    refs.held().push(Arc::new(Reference {
        pack: [1; 32],
        module: "M".into(),
        files,
    }));
}

#[test]
fn bounded_concurrent_slices_zero_and_return_on_unwind_and_error() {
    let pool = CustodySlicePool::new(4);
    let barrier = Barrier::new(5);
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                let sample = pool.take(42, &[7; 4096]).unwrap();
                barrier.wait();
                barrier.wait();
                drop(sample);
            });
        }
        barrier.wait();
        assert!(pool.take(0, &[0]).is_none());
        barrier.wait();
    });
    let failed = std::panic::catch_unwind(|| {
        let _sample = pool.take(0, &[23; 4096]).unwrap();
        panic!("interrupted");
    });
    assert!(failed.is_err());
    let fail = || -> Result<(), ()> {
        let _sample = pool.take(0, &[37; 4096]).unwrap();
        Err(())
    };
    assert!(fail().is_err());
    let samples: Vec<_> = (0..4).map(|_| pool.take(1, &[55]).unwrap()).collect();
    for sample in &samples {
        assert_eq!(sample.len, 1);
        assert_eq!(sample.data[0], 55);
        assert!(sample.data[1..].iter().all(|b| *b == 0));
    }
    drop(samples);
    let buffers = pool.buffers.lock().unwrap();
    assert_eq!((buffers.allocated, buffers.free.len()), (4, 4));
}

#[test]
fn saturated_pool_prefers_replicas_and_does_not_partially_evict_on_deferral() {
    use pmev_cas::packfile::FileKind;
    let refs = References::scaled(3);
    let entry = FileEntry {
        kind: FileKind::Olean,
        raw_len: 1,
        hash: blake3::hash(&[7]),
        codec: Codec::Raw,
        offset: 0,
        stored_len: 1,
        target_base_addr: 0,
    };
    for (pack, module) in [(1, "Only"), (2, "First"), (2, "Second")] {
        let samples = refs
            .pool
            .reserve(SAMPLES)
            .unwrap()
            .into_iter()
            .map(|s| s.fill(0, &[7]).unwrap())
            .collect();
        refs.held().push(Arc::new(Reference {
            pack: [pack; 32],
            module: module.into(),
            files: vec![ReferenceFile {
                source: ResampleSource::new(vec![entry.clone()].into(), 0, None).unwrap(),
                samples: Mutex::new(samples),
            }],
        }));
    }
    let reader = refs.held()[1].clone();
    assert!(refs.reserve_module([3; 32], "Large", 3 * SAMPLES).is_none());
    assert_eq!(refs.held().len(), 3);
    assert_eq!(refs.pool.available(), 0);
    let batch = refs.reserve_module([3; 32], "Small", SAMPLES).unwrap();
    let names: Vec<_> = refs.held().iter().map(|r| r.module.clone()).collect();
    assert_eq!(names, ["Only", "First"]);
    assert_eq!(refs.pool.available(), 0);
    drop(reader);
    drop(batch);
    assert_eq!(refs.pool.available(), SAMPLES);
}

#[test]
fn rolling_refill_budget_is_per_pack() {
    let refs = References::default();
    for n in 0..BURST {
        assert!(refs.spend([1; 32], n as u64));
    }
    assert!(!refs.spend([1; 32], WINDOW - 1));
    assert!(refs.spend([2; 32], 1));
    assert!(refs.spend([1; 32], WINDOW));
    assert!(!refs.spend([1; 32], WINDOW));
}
