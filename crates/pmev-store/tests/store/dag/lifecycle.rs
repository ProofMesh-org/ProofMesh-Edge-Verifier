#[test]
fn a_dag_is_stored_with_sources_and_progress() {
    let f = Fixture::new();
    let ack = f.store.enqueue_dag(dag("d", &["A", "B", "A"]), T0).unwrap();
    assert_eq!(ack.status, EnqueueStatus::Enqueued);
    assert_eq!(f.store.save_dag(LANE, "d", 1, "half".into(), T0 + 1), Ok(2));

    // Repeating the request changes nothing, whatever progress it brings.
    let again = f.store.enqueue_dag(dag("d", &["B", "A"]), T0 + 2).unwrap();
    assert_eq!(again.status, EnqueueStatus::Replayed);
    for other in [&["A"][..], &["A", "B", "C"], &["A", "C"]] {
        assert_eq!(
            f.store.enqueue_dag(dag("d", other), T0),
            Err(StoreError::RequestConflict)
        );
    }
    let mut other = dag("d", &["A", "B"]);
    other.job.payload.signatures.push("theorem u : True".into());
    assert_eq!(
        f.store.enqueue_dag(other, T0),
        Err(StoreError::RequestConflict)
    );

    let f = f.reopen();
    let found = f.store.dag(LANE, "d").unwrap().unwrap();
    assert_eq!(found.payload, dag_job("d").payload);
    assert_eq!((found.progress.as_str(), found.revision), ("half", 2));
    assert_eq!(found.state, InternalJobState::Queued);
    assert_eq!(f.store.dag_source(LANE, "d", &sha("B")).unwrap(), "B");
    assert_eq!(f.store.open_dags(LANE, 10).unwrap(), ["d"]);
    assert_eq!(f.store.open_dags("other", 10).unwrap(), [""; 0]);
    assert_eq!(f.store.dag(LANE, "none").unwrap(), None);
}

#[test]
fn a_dag_reveals_only_its_own_sources() {
    let f = Fixture::new();
    f.store.enqueue_dag(dag("one", &["A"]), T0).unwrap();
    f.store.enqueue_dag(dag("two", &["B"]), T0).unwrap();
    for digest in [sha("B"), "../../meta".into(), String::new()] {
        assert!(matches!(
            f.store.dag_source(LANE, "one", &digest),
            Err(StoreError::Invalid(_))
        ));
    }
    assert_eq!(
        f.store.dag_source("other", "one", &sha("A")),
        Err(StoreError::UnknownJob)
    );
    f.enqueue("plain");
    assert_eq!(
        f.store.dag_source(LANE, "plain", &sha("A")),
        Err(StoreError::UnknownJob)
    );
}

#[test]
fn progress_needs_the_current_revision() {
    let f = Fixture::new();
    f.store.enqueue_dag(dag("d", &["A"]), T0).unwrap();
    let results: Vec<_> = std::thread::scope(|s| {
        let threads: Vec<_> = (0..8)
            .map(|n| {
                let store = &f.store;
                s.spawn(move || store.save_dag(LANE, "d", 1, n.to_string(), T0))
            })
            .collect();
        threads.into_iter().map(|t| t.join().unwrap()).collect()
    });
    assert_eq!(results.iter().filter(|r| **r == Ok(2)).count(), 1);
    let lost = Err(StoreError::RevisionConflict);
    assert_eq!(results.iter().filter(|r| **r == lost).count(), 7);
    assert_eq!(
        f.store.save_dag(LANE, "none", 1, String::new(), T0),
        Err(StoreError::UnknownJob)
    );
}

#[test]
fn dags_are_bounded() {
    let f = Fixture::new();
    let long = |bytes: usize| "x".repeat(bytes);
    let mib = 1024 * 1024;
    let with = |sources: Vec<String>, progress: String| NewDag {
        job: dag_job("d"),
        sources,
        progress,
    };
    let many = |n: usize| (0..n).map(|i| i.to_string()).collect::<Vec<_>>();
    let mut plain = dag("d", &["A"]);
    plain.job = job("d", FORMAL);
    let exact_max_sources = {
        let mut list: Vec<String> = (0..4)
            .map(|i| format!("{i}{}", long(4 * mib - 1)))
            .collect();
        list.push(long(64 * 1024));
        list
    };
    let over_max_sources = {
        let mut list = exact_max_sources.clone();
        list[4].push('x');
        list
    };
    for bad in [
        with(Vec::new(), String::new()),
        with(many(66), String::new()),
        with(vec![long(4 * mib + 1)], String::new()),
        with(over_max_sources, String::new()),
        with(many(1), long(2 * mib + 1)),
        plain,
    ] {
        assert!(matches!(
            f.store.enqueue_dag(bad, T0),
            Err(StoreError::Invalid(_))
        ));
    }
    assert!(matches!(
        f.store.enqueue(dag_job("d"), T0),
        Err(StoreError::Invalid(_))
    ));
    f.store
        .enqueue_dag(with(many(65), long(2 * mib)), T0)
        .unwrap();
    let mut anchored = NewDag {
        job: dag_job("d-16m-anchor"),
        sources: exact_max_sources,
        progress: String::new(),
    };
    anchored.progress = "ok".into();
    f.store.enqueue_dag(anchored, T0).unwrap();
    assert!(matches!(
        f.store.save_dag(LANE, "d", 1, long(2 * mib + 1), T0),
        Err(StoreError::Invalid(_))
    ));
}

#[test]
fn no_worker_gets_a_dag() {
    let f = Fixture::new();
    f.store.enqueue_dag(dag("d", &["A"]), T0).unwrap();
    let mut wants = filter("a");
    wants.capabilities.push(DAG.into());
    assert_eq!(f.store.candidates(&wants, T0, 10).unwrap(), []);
    assert_eq!(f.store.claim(wants.clone(), T0), Ok(None));
    wants.request_id = Some("d".into());
    assert_eq!(f.store.claim(wants, T0), Ok(None));
    assert_eq!(f.store.waiting_jobs(LANE, None, 10, T0).unwrap(), []);
    assert_eq!(f.store.lane_stats(LANE, T0).unwrap().formal.queued, 1);
    // Other jobs pass it.
    f.enqueue("plain");
    assert_eq!(f.claim("a", T0).request_id, "plain");
}

#[test]
fn sources_live_as_long_as_a_dag_uses_them() {
    let f = Fixture::new();
    f.store
        .enqueue_dag(dag("one", &["A", "shared"]), T0)
        .unwrap();
    f.store
        .enqueue_dag(dag("two", &["B", "shared"]), T0)
        .unwrap();
    assert_eq!(blobs(&f), 5);
    f.store.sweep_payloads().unwrap();
    assert_eq!(blobs(&f), 5);

    let lease = f.store.settle_dag(LANE, "one", "center", T0).unwrap();
    let class = Some(FailureClass::ProofRejected);
    f.settle(&lease, Outcome::Failed, class, T0).unwrap();
    f.store.prune_settled(T0 + 1, 10).unwrap();
    assert_eq!(f.store.dag(LANE, "one").unwrap(), None);
    assert_eq!(blobs(&f), 3);
    f.store.sweep_payloads().unwrap();
    assert_eq!(blobs(&f), 3);
    for source in ["B", "shared"] {
        assert_eq!(
            f.store.dag_source(LANE, "two", &sha(source)).unwrap(),
            source
        );
    }
}
