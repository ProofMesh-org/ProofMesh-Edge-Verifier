/// Private memory of this process, in bytes.
fn private_memory() -> u64 {
    if cfg!(windows) {
        let query = format!(
            "(Get-Process -Id {}).PrivateMemorySize64",
            std::process::id()
        );
        let output = std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &query])
            .output()
            .unwrap();
        return String::from_utf8(output.stdout)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
    }
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|l| l.starts_with("RssAnon:")).unwrap();
    line.split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<u64>()
        .unwrap()
        * 1024
}

/// What 2,000 nodes cost in memory. Run it alone and in release mode:
/// `cargo test --release -p pmev-server --test scheduling memory_of -- --ignored --nocapture`
#[test]
#[ignore = "a measurement"]
fn memory_of_two_thousand_nodes() {
    const NODES: u64 = 2_000;
    let ids: Vec<String> = (0..NODES)
        .map(|i| edge_worker_id(&format!("node-{i}")))
        .collect();
    for keys in [0u64, 100, 8_000, 32_768] {
        let dir = TempDir::new().unwrap();
        let store = Store::open(dir.path(), StoreOptions::default()).unwrap();
        ids.iter().for_each(|id| common::register(&store, id));
        let scheduler = Scheduler::new(
            store,
            &BTreeMap::new(),
            Arc::new(now_ms),
            Arc::new(|bytes| getrandom::fill(bytes).is_ok()),
        );
        let before = private_memory();
        for (i, worker_id) in (0u64..).zip(&ids) {
            let mut request = common::first_heartbeat(worker_id);
            request.cache.incarnation = 1;
            let base = (i + 1) << 32;
            let held: Vec<u64> = (base..base + keys).collect();
            request.cache.baseline = (keys > 0).then(|| BaselineDigest {
                generation: 1,
                covers_seq: 0,
                filter_b64: STANDARD.encode(BaselineFilter::build(&held).unwrap().encode()),
            });
            // Full overlays as well: that is the worst a node can do.
            if keys == 32_768 {
                request.cache.delta_seq = 1;
                request.cache.delta_added = (base + keys..base + keys + 2_000).collect();
            }
            scheduler.heartbeat(false, &request).unwrap();
        }
        let after = private_memory();
        let used = scheduler.digest_bytes();
        println!(
            "{keys:>6} keys per node: digests {:.1} MiB, process {:.1} -> {:.1} MiB",
            used as f64 / 1_048_576.0,
            before as f64 / 1_048_576.0,
            after as f64 / 1_048_576.0,
        );
        assert!(used <= pmev_scheduler::chbl_router::DIGEST_BUDGET_BYTES);
        assert!(after.saturating_sub(before) < 250 << 20);
    }
}
