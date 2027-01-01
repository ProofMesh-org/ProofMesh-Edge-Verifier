//! Empty-queue probation with real workers and signed, centrally checked
//! Lean origins. The only stand-in service is the member lookup. All database
//! observations go through a read-only connection.
use super::*;

async fn seed(rig: &RealChain, worker: &Process, numbers: impl IntoIterator<Item = u32>) {
    for n in numbers {
        let tail = format!("{n:02x}").repeat(15) + "af";
        let mut j = job(
            &format!("pmjob-{tail}"),
            FORMAL,
            &format!("theorem Demo.example{n} (p q : Prop) (h : p ∧ q) : p"),
            "h.1",
            &[],
        );
        j["request"]["work_id"] = json!(format!("work-{n}"));
        j["request"]["delivery_id"] = json!(format!("vj_{tail}"));
        let (code, view) = rig.host.enqueue(&j).await;
        assert_eq!(code, 200, "{view:?}");
        let result = until(150, "no signed seed", [&rig.server, worker], async || {
            let status = judged(&rig.host, &j).await;
            (!matches!(status, TrustedJobStatus::Pending { .. })).then_some(status)
        })
        .await;
        assert!(says_passed(&result), "{result:?}");
        println!("signed origin {n}");
    }
}

fn stock(db: &rusqlite::Connection) -> u32 {
    db.query_row(
        "SELECT count(*) FROM canaries c JOIN jobs j USING(job_id)
        WHERE c.worker_id IS NULL AND j.state='queued' AND j.capability='lean4:l1'
        AND j.canary_kind NOT IN ('draft_probe','formal_probe')",
        [],
        |r| r.get(0),
    )
    .unwrap()
}

fn score(db: &rusqlite::Connection, token: &str) -> Option<(String, u32, u32)> {
    use rusqlite::OptionalExtension;
    db.query_row(
        "SELECT trust_state,canary_passed,canary_failed FROM workers WHERE worker_id=?1",
        [edge_worker_id(token)],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )
    .optional()
    .unwrap()
}

async fn qualify(rig: &RealChain, worker: &Process, token: &str, expected: &[u32]) {
    let db = probe_db(rig);
    let start = Instant::now();
    let mut last = None;
    let mut leased = false;
    until(
        240,
        "no independent exams",
        [&rig.server, worker],
        async || {
            let current = score(&db, token)?;
            if !leased {
                leased = db
                    .query_row(
                        "SELECT EXISTS (SELECT 1 FROM job_leases l JOIN canaries c USING(job_id)
                     WHERE c.worker_id=?1)",
                        [edge_worker_id(token)],
                        |r| r.get(0),
                    )
                    .unwrap();
                if leased {
                    println!(
                        "first lease observed after {}ms",
                        start.elapsed().as_millis()
                    );
                }
            }
            if last.as_ref() != Some(&current) {
                println!(
                    "after {}ms score={current:?} ready={}",
                    start.elapsed().as_millis(),
                    stock(&db)
                );
                last = Some(current.clone());
            }
            assert_eq!(current.2, 0);
            (current.0 == "active").then_some(())
        },
    )
    .await;
    let (business, exams, rejected, signed): (u32,u32,u32,u32) = db.query_row(
        "SELECT count(*) FILTER (WHERE j.canary_kind IS NULL AND j.state NOT IN ('completed','exhausted')),
                count(*) FILTER (WHERE c.worker_id=?1),
                count(*) FILTER (WHERE c.worker_id=?1 AND j.state='completed' AND j.outcome='failed'),
                count(*) FILTER (WHERE j.canary_kind IS NOT NULL AND (signed_payload IS NOT NULL OR signed_mac IS NOT NULL))
         FROM jobs j LEFT JOIN canaries c USING(job_id)", [edge_worker_id(token)],
         |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).unwrap();
    assert_eq!((business, exams, rejected, signed), (0, 4, 4, 0));
    let mut q = db
        .prepare(
            "SELECT json_extract(j.request_envelope,'$.work_id')
                    FROM jobs j JOIN canaries c USING(job_id) WHERE c.worker_id=?1",
        )
        .unwrap();
    let used = q
        .query_map([edge_worker_id(token)], |row| row.get::<_, String>(0))
        .unwrap()
        .collect::<Result<BTreeSet<_>, _>>()
        .unwrap();
    println!("independent work {used:?}");
    assert_eq!(used.len(), 4);
    assert!(used
        .iter()
        .all(|id| expected.iter().any(|n| *id == format!("work-{n}"))));
}

fn second(rig: &RealChain) -> (tempfile::TempDir, Process) {
    let home = tempfile::tempdir().unwrap();
    let config = home.path().join("worker.json");
    fs::copy(&rig.config, &config).unwrap();
    let worker = start_member(home.path(), &config, OTHER_TOKEN);
    (home, worker)
}

fn stock_ids(db: &rusqlite::Connection) -> BTreeSet<String> {
    db.prepare(
        "SELECT c.canary_id FROM canaries c JOIN jobs j USING(job_id)
       WHERE c.worker_id IS NULL AND j.state='queued' AND j.capability='lean4:l1'",
    )
    .unwrap()
    .query_map([], |r| r.get(0))
    .unwrap()
    .collect::<Result<_, _>>()
    .unwrap()
}

async fn full_stock(rig: &RealChain, worker: &Process, db: &rusqlite::Connection) {
    let mut ready = 0;
    until(
        720,
        "ordinary stock never filled",
        [&rig.server, worker],
        async || {
            let n = stock(db);
            if n != ready {
                ready = n;
                println!("ordinary stock {n}");
            }
            assert!(n <= 16);
            (n == 16).then_some(())
        },
    )
    .await;
}

// Hold both the history and the examination stock constant. When the
// switch is off, even an eligible, connected worker must not learn the
// idle timing signal. Turning it on requires no new submission.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs full_chain tools, natural warm-up and 135s of real idle polling"]
async fn sixteen_ready_questions_across_an_opt_in_restart() {
    let mut rig = real_chain(false).await;
    let db = probe_db(&rig);
    let first = start_worker(rig.home.path(), &rig.config);
    let ids: Vec<u32> = (1..=32).collect();
    seed(&rig, &first, ids.iter().copied()).await;
    full_stock(&rig, &first, &db).await;
    drop(first);
    let old = stock_ids(&db);
    assert_eq!(old.len(), 16);
    let (home, second) = second(&rig);
    let seen = || -> i64 {
        db.query_row(
            "SELECT last_seen_at_ms FROM workers WHERE worker_id=?1",
            [edge_worker_id(OTHER_TOKEN)],
            |r| r.get(0),
        )
        .unwrap()
    };
    let initial = until(
        60,
        "worker not registered",
        [&rig.server, &second],
        async || score(&db, OTHER_TOKEN).map(|_| seen()),
    )
    .await;
    tokio::time::sleep(Duration::from_secs(135)).await;
    let online = seen().saturating_sub(initial);
    assert!(online >= 90_000, "heartbeat did not advance: {online}");
    assert_eq!(score(&db, OTHER_TOKEN), Some(("probation".into(), 0, 0)));
    assert_eq!(stock_ids(&db), old);
    println!("default off: 135s, heartbeats advanced {online}ms, same 16 questions, 0 exams");
    drop(second);
    drop(db);
    drop(rig.server);

    rig.vars
        .insert("PM_VERIFY_EDGE_IDLE_FORMAL_PROBATION".into(), "1".into());
    rig.server = launch_real_center(&rig.vars).await;
    rig.host = Host::new(rig.server.address("L1"), SUBMIT);
    let cfg = home.path().join("worker.json");
    let mut config: Value = serde_json::from_slice(&fs::read(&cfg).unwrap()).unwrap();
    config["server_url"] = json!(format!("http://{}", rig.server.address("edge")));
    fs::write(&cfg, config.to_string()).unwrap();
    let db = probe_db(&rig);
    assert_eq!(stock_ids(&db), old);
    let returning = start_member(home.path(), &cfg, OTHER_TOKEN);
    qualify(&rig, &returning, OTHER_TOKEN, &ids).await;
    let used: BTreeSet<String> = db
        .prepare("SELECT canary_id FROM canaries WHERE worker_id=?1")
        .unwrap()
        .query_map([edge_worker_id(OTHER_TOKEN)], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(used.len(), 4);
    // Acquiring the first question wakes normal refill. The next three
    // draws may use that new stock, but all must still be derived from
    // the same 32 previously signed jobs and no new orders.
    let first: String = db
        .query_row(
            "SELECT c.canary_id FROM canaries c JOIN job_leases l USING(job_id)
         WHERE c.worker_id=?1 ORDER BY l.acquired_at_ms LIMIT 1",
            [edge_worker_id(OTHER_TOKEN)],
            |r| r.get(0),
        )
        .unwrap();
    assert!(old.contains(&first));
    let (total, signed): (u32, u32) = db
        .query_row(
            "SELECT count(*), count(*) FILTER (WHERE state='completed' AND outcome='passed'
         AND signed_payload IS NOT NULL AND signed_mac IS NOT NULL)
         FROM jobs WHERE canary_kind IS NULL",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!((total, signed), (32, 32));
    println!("opted in: first from original stock, initial samples used={}, total signed origins={signed}",used.intersection(&old).count());
}
