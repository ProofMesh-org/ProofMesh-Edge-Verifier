const CRASH_DIR: &str = "PMEV_STORE_CRASH_DIR";

/// Body of the child process of the test below; does nothing in a normal run.
#[test]
fn crash_child() {
    let Some(dir) = std::env::var_os(CRASH_DIR) else {
        return;
    };
    let store = Store::open(Path::new(&dir), StoreOptions::default()).unwrap();
    let f = Fixture {
        store,
        dir: tempfile::tempdir().unwrap(),
    };
    f.store
        .register_worker(profile("a", pmev_contract::tier::MemoryTier::T1_16G), T0)
        .unwrap();
    for n in 0u64..=u64::MAX {
        let id = format!("r{n}");
        f.enqueue(&id);
        println!("ACK enqueued {id}");
        let lease = f.run("a", T0);
        println!("ACK lease {}", lease.lease_id);
        if n % 2 == 0 {
            f.submit(&lease, kproof(), T0).unwrap();
            f.settle(&lease, Outcome::Passed, None, T0).unwrap();
            println!("ACK completed {id}");
        }
    }
}

#[test]
fn acknowledged_work_survives_a_killed_process() {
    let dir = tempfile::tempdir().unwrap();
    let mut last_lease = String::new();
    for round in 1..=3_usize {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "durability::crash_child", "--nocapture"])
            .env(CRASH_DIR, dir.path().join(round.to_string()))
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let mut acks = Vec::new();
        while acks.len() < 40 * round {
            let line = lines.next().expect("child ended early").unwrap();
            if let Some(at) = line.find("ACK ") {
                acks.push(line[at + 4..].to_owned());
            }
        }
        child.kill().unwrap();
        child.wait().unwrap();
        // The pipe may hold further acknowledgements.
        for line in lines.map_while(|l| l.ok()) {
            if let Some(ack) = line.strip_prefix("ACK ") {
                acks.push(ack.to_owned());
            }
        }

        let store =
            Store::open(&dir.path().join(round.to_string()), StoreOptions::default()).unwrap();
        store.integrity_check().unwrap();
        last_lease.clear();
        for ack in &acks {
            let (kind, id) = ack.split_once(' ').unwrap();
            match kind {
                "enqueued" => assert!(store.job_status(LANE, id).unwrap().is_some(), "{id}"),
                "completed" => {
                    let view = store.job_status(LANE, id).unwrap().unwrap().view;
                    view.validate().unwrap();
                    assert!(view.signed.is_some(), "{id}");
                }
                "lease" => last_lease = id.to_owned(),
                // The line cut off by the kill.
                _ => {}
            }
        }
        // Work continues with fresh numbers.
        store.reap_expired(T0 + TTL, 1_000).unwrap();
        let next = profile("b", pmev_contract::tier::MemoryTier::T1_16G);
        store.register_worker(next, T0).unwrap();
        let mut wants = filter("b");
        wants.request_id = None;
        let next = store.claim(wants, T0 + 10 * TTL).unwrap().unwrap().lease;
        assert!(is_valid_lease_id(&next.lease_id));
        assert!(next.lease_id > last_lease);
        store.sweep_payloads().unwrap();
    }
}

#[test]
fn leases_and_central_work_survive_a_restart() {
    let f = Fixture::new();
    f.enqueue("running");
    f.enqueue("central");
    let running = f.run("a", T0);
    let central = f.run("b", T0);
    f.submit(&central, kproof(), T0).unwrap();
    let f = f.reopen();
    let pending = f.store.pending_verifications(None, 10).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].lease.lease_ref(), central.lease_ref());
    assert_eq!(
        pending[0].kproof_sha256.as_deref(),
        Some(sha("kproof").as_str())
    );
    f.settle(&central, Outcome::Passed, None, T0 + 5 * TTL)
        .unwrap();
    f.store
        .renew(&running.lease_ref(), "a", TTL, T0 + 1)
        .unwrap();
    f.submit(&running, kproof(), T0 + 2).unwrap();
}

#[test]
fn pending_verifications_survive_the_v1_upgrade_and_settle_in_pages() {
    let f = Fixture::new();
    f.enqueue("done");
    let done = f.run("a", T0);
    f.submit(&done, kproof(), T0).unwrap();
    f.settle(&done, Outcome::Passed, None, T0).unwrap();
    let history = f.store.lease_history(LANE, "done").unwrap();
    let status = f.store.job_status(LANE, "done").unwrap().unwrap();
    assert!(status.view.signed.is_some());
    for id in ["first", "second", "third"] {
        f.enqueue(id);
        f.submit(&f.run("a", T0), kproof(), T0).unwrap();
    }
    f.enqueue("queued");
    // Roll the on-disk schema back to v1 so reopening exercises v1 -> v2 -> v3
    // with completed (immutable), verifying_central, and queued rows present.
    f.sql()
        .execute_batch(
            "DROP INDEX idx_jobs_claim_resource_history;
             DROP INDEX idx_leases_pending_verifications;
             ALTER TABLE job_leases DROP COLUMN claim_resource_profile;
             DROP INDEX idx_jobs_dispatch;
             DROP INDEX idx_jobs_waiting;
             ALTER TABLE jobs DROP COLUMN queue_at_ms;
             ALTER TABLE workers DROP COLUMN client_version;
             CREATE INDEX idx_jobs_dispatch
                 ON jobs (lane_id, capability, min_memory_tier, priority DESC, created_at_ms)
                 WHERE state = 'queued' AND canary_kind IS NULL;
             CREATE INDEX idx_jobs_waiting
                 ON jobs (lane_id, priority DESC, created_at_ms)
                 WHERE state = 'queued' AND canary_kind IS NULL;
             PRAGMA user_version = 1;",
        )
        .unwrap();
    let pending = f.store.pending_verifications(None, 10).unwrap();
    assert_eq!(pending.len(), 3);

    let f = f.reopen();
    let version: i64 = f
        .sql()
        .query_row(
            "SELECT user_version FROM pragma_user_version, pragma_index_list('job_leases')
             WHERE name = 'idx_leases_pending_verifications' AND partial = 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(version, 7);
    assert_eq!(f.store.lease_history(LANE, "done").unwrap(), history);
    assert_eq!(f.store.job_status(LANE, "done").unwrap(), Some(status));
    let waiting = f.store.waiting_jobs(LANE, None, 10, T0).unwrap();
    assert_eq!(waiting.len(), 1);
    assert_eq!(waiting[0].request_id, "queued");
    assert_eq!(waiting[0].created_at_ms, T0);

    let mut after = None;
    for expected in pending.chunks(2) {
        let page = f.store.pending_verifications(after, 2).unwrap();
        assert_eq!(page, expected);
        for item in page {
            f.settle(&item.lease, Outcome::Passed, None, T0 + TTL)
                .unwrap();
        }
        after = Some(expected.last().unwrap().lease.lease_id.as_str());
    }
    let f = f.reopen();
    assert!(f.store.pending_verifications(None, 10).unwrap().is_empty());
    f.store.integrity_check().unwrap();
}
