#[test]
fn closures_are_deduplicated_and_validated() {
    let c = Closure::new(&[module(1, 5)], &[module(2, 9), module(1, 5), module(2, 9)]).unwrap();
    assert_eq!(c.total_bytes(), 14 * MIB);
    assert_eq!(c.sample, [module(2, 9), module(1, 5)]);
    assert_eq!(
        Closure::new(&[module(1, 5)], &[module(1, 6)]).unwrap_err(),
        RouterError::ConflictingSize(mix64(1))
    );
    let many: Vec<_> = (0..=MAX_CLOSURE_MODULES as u64)
        .map(|k| module(k, 1))
        .collect();
    assert_eq!(
        Closure::new(&[], &many).unwrap_err(),
        RouterError::TooManyModules
    );
    let huge = [1, 2].map(|key| ModuleWeight {
        key,
        bytes: u64::MAX,
    });
    assert_eq!(Closure::new(&[], &huge).unwrap().total_bytes(), u64::MAX);
    Closure::new(&[], &[]).unwrap();
}

#[test]
fn sampled_cost_stays_close_to_the_exact_cost() {
    let mut x = 3;
    let modules: Vec<_> = (0..8_000u64)
        .map(|k| {
            x = mix64(x);
            ModuleWeight {
                key: mix64(k),
                bytes: (1 << (14 + x % 10)) + (x >> 50),
            }
        })
        .collect();
    let c = Closure::new(&[], &modules).unwrap();
    assert!(c.sample.len() <= SAMPLE);
    let weight: u64 = c.sample.iter().map(|m| m.bytes).sum();
    assert!(weight <= c.total_bytes() && c.total_bytes() - weight < SAMPLE as u64);
    let mut r = Router::new();
    add(&mut r, "a", T1, 1);
    for percent in [0, 10, 50, 90, 100] {
        let (held, lost): (Vec<_>, Vec<_>) =
            modules.iter().partition(|m| mix64(m.key) % 100 < percent);
        let keys: Vec<u64> = held.iter().map(|m: &ModuleWeight| m.key).collect();
        let baseline = Baseline {
            incarnation: 1,
            generation: percent + 1,
            covers_seq: 0,
            filter: BaselineFilter::build(&keys).unwrap(),
        };
        r.apply_baseline("a", baseline).unwrap().unwrap();
        let exact: u64 = lost.iter().map(|m: &ModuleWeight| m.bytes).sum();
        let estimate = placed(r.route(&job(c.clone()), u64::MAX)).missing_bytes;
        let error = exact.abs_diff(estimate) as f64 / c.total_bytes() as f64;
        assert!(error < 0.15, "{percent}%: error {error}");
    }
    // Zero-size modules must not loop or divide by zero.
    let empty: Vec<_> = (0..500).map(|key| ModuleWeight { key, bytes: 0 }).collect();
    assert_eq!(Closure::new(&[], &empty).unwrap().total_bytes(), 0);
}

#[test]
fn anchors_track_weighted_similarity_and_ignore_the_shared_base() {
    let base: Vec<_> = (0..50).map(|k| module(k, 100)).collect();
    let agreement = |shared_mib: u64| {
        let mut same = 0;
        for i in 0..400u64 {
            let k = 1_000 + i * 10;
            // One shared module against one private module of 10 MiB on each side.
            let shared = module(k, shared_mib);
            let a = Closure::new(&base, &[shared, module(k + 1, 10)]).unwrap();
            let b = Closure::new(&base, &[module(k + 2, 10), shared]).unwrap();
            same += (0..ANCHORS)
                .filter(|&j| a.anchors[j] == b.anchors[j])
                .count();
        }
        same as f64 / (400 * ANCHORS) as f64
    };
    // Weighted Jaccard: 80 / 100 and 5 / 25.
    assert!((agreement(80) - 0.8).abs() < 0.05);
    assert!((agreement(5) - 0.2).abs() < 0.05);
}

#[test]
fn fewest_missing_bytes_wins_over_module_count() {
    let mut r = Router::new();
    add(&mut r, "many-small", T1, 1);
    add(&mut r, "one-big", T1, 1);
    let small: Vec<_> = (0..50).map(|k| module(k, 1)).collect();
    let big = module(99, 500);
    cache(&mut r, "many-small", 1, &Closure::new(&[], &small).unwrap());
    cache(&mut r, "one-big", 1, &Closure::new(&[], &[big]).unwrap());
    let j = job(Closure::new(&[big], &small).unwrap());
    let p = placed(r.route(&j, 0));
    assert_eq!(p.worker_id, "one-big");
    // Filter false positives can only lower the reported amount.
    assert!(p.missing_bytes <= 50 * MIB && p.missing_bytes > 40 * MIB);
    assert_eq!(p.total_bytes, 550 * MIB);
}

/// The budget holds for any number of nodes, and untrusted ones cannot use all of it.
#[test]
fn digests_share_one_memory_budget() {
    const BUDGET: usize = 4 << 20;
    let mut r = Router::with_digest_budget(BUDGET);
    let keys: Vec<u64> = (0..MAX_REPORTED_KEYS as u64).map(mix64).collect();
    let filter = BaselineFilter::build(&keys).unwrap();
    let fill = |r: &mut Router, id: &str, trusted: bool| {
        let spec = NodeSpec {
            worker_id: id.into(),
            member_id: id.into(),
            tier: T1,
            slots: 1,
            trusted,
        };
        r.register(spec, 0).unwrap();
        let wanted = r.wants_baseline(id);
        let baseline = Baseline {
            incarnation: 1,
            generation: 1,
            covers_seq: 0,
            filter: filter.clone(),
        };
        r.apply_baseline(id, baseline).unwrap().unwrap();
        let held = r.digest(id).unwrap().contains(keys[0]);
        // Whatever is asked for also fits.
        assert!(held || !wanted);
        held
    };
    let crowd = (0..200)
        .filter(|i| fill(&mut r, &format!("u{i}"), false))
        .count();
    // Three quarters of the budget, at 9 bits and a little more per key.
    assert!((70..90).contains(&crowd), "{crowd}");
    assert!(!r.wants_baseline("u199"));
    assert!(fill(&mut r, "center", true));
    assert!(r.digest_bytes() <= BUDGET);
    // Leaving makes room again.
    for i in 0..10 {
        r.remove(&format!("u{i}"));
    }
    assert!(r.wants_baseline("u199"));
    r.reset_digest("center");
    for i in 10..200 {
        r.remove(&format!("u{i}"));
    }
    assert_eq!((r.digest_bytes(), r.untrusted_digest_bytes), (0, 0));
}

#[test]
fn losing_affinity_removes_the_benefit_of_a_forged_digest() {
    let mut r = Router::new();
    let c = closure(0..10, 100);
    add(&mut r, "liar", T1, 1);
    add(&mut r, "honest", T1, 1);
    cache(&mut r, "liar", 1, &c);
    cache(&mut r, "honest", 1, &closure(0..5, 100));
    let j = job(c);
    assert_eq!(chosen(&mut r, &j, 0), "liar");
    r.set_affinity("liar", false);
    assert_eq!(chosen(&mut r, &j, 0), "honest");
}

/// 60 nodes, 40 projects with a skewed popularity, room for 4 projects per node. Affinity
/// must beat uniformly random placement by a wide margin. This is a model, not a
/// measurement of real traffic.
#[test]
fn affinity_beats_random_placement_in_simulation() {
    fn simulate(affine: bool) -> f64 {
        let projects: Vec<Closure> = (0..40u64)
            .map(|p| closure(p * 100..p * 100 + 20, 10))
            .collect();
        let ids: Vec<String> = (0..60).map(|i| format!("n{i}")).collect();
        let mut r = Router::new();
        for id in &ids {
            add(&mut r, id, T1, 1);
        }
        let mut held: Vec<Vec<usize>> = vec![Vec::new(); 60];
        let mut running = std::collections::VecDeque::new();
        let (mut warm, mut total) = (0, 0);
        let mut x = 7;
        for step in 0..6_000u64 {
            x = mix64(x);
            let u = (x >> 11) as f64 / (1u64 << 53) as f64;
            let project = (u * u * 40.0) as usize;
            let j = job(projects[project].clone());
            let worker = if affine {
                chosen(&mut r, &j, u64::MAX)
            } else {
                let free: Vec<&String> = ids
                    .iter()
                    .filter(|id| r.node(r.index[*id]).unwrap().ready())
                    .collect();
                free[(mix64(x) % free.len() as u64) as usize].clone()
            };
            let n = r.index[&worker] as usize;
            if step >= 1_000 {
                total += 1;
                warm += usize::from(held[n].contains(&project));
            }
            held[n].retain(|&p| p != project);
            held[n].push(project);
            if held[n].len() > 4 {
                held[n].remove(0);
            }
            let modules: Vec<_> = held[n]
                .iter()
                .flat_map(|&p| projects[p].sample.clone())
                .collect();
            cache(
                &mut r,
                &worker,
                step + 1,
                &Closure::new(&[], &modules).unwrap(),
            );
            r.commit(&worker);
            running.push_back(worker);
            // Half of the nodes are busy at any time.
            if running.len() > 30 {
                let done = running.pop_front().unwrap();
                r.release(&done);
                r.set_waiting(&done, true);
            }
        }
        f64::from(warm as u32) / f64::from(total as u32)
    }
    let (affine, random) = (simulate(true), simulate(false));
    println!("warm placements: affinity {affine:.3}, random {random:.3}");
    assert!(
        affine > 0.8 && affine > random + 0.4,
        "{affine} vs {random}"
    );
}
