//! 金丝雀引擎的黑盒测试。
//!
//! `lean_measures_mutation_failure_rate` 需要真实 Lean，默认忽略：
//! `PMEV_LEAN_BIN=<lean 可执行文件> cargo test -p pmev-scheduler --test canary_stealth_test -- --ignored --nocapture`

use pmev_contract::pm_v1::{Outcome, Request};
use pmev_scheduler::stealth_canary::*;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    convert::Infallible,
};

struct SplitMix(u64);

impl RandomSource for SplitMix {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

fn sha(s: &str) -> String {
    Sha256::digest(s.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

const HEX: &str = "0a1b2c3d4e5f60718293a4b5c6d7e8f9";

/// 仿照 Host 组装器：签名、`:=`、整体缩进两格的证明体。
fn snapshot(prefix: &str, signature: &str, body: &str) -> TaskSnapshot {
    let body: String = body.lines().map(|l| format!("  {l}\n")).collect();
    let source = format!("{prefix}{signature} :=\n{body}");
    TaskSnapshot {
        task: EdgeTask {
            request: Request {
                schema_version: 1,
                request_id: format!("pmjob-{HEX}"),
                project_id: "task-goldbach-7".into(),
                bench_id: "lean4-proof".into(),
                manifest_version: "1".into(),
                work_id: "node-lemma-12".into(),
                work_version: 3,
                delivery_id: format!("vj_{HEX}"),
                capability: "lean4:l1".into(),
                environment_id: "lean436".into(),
                content_sha256: sha(&source),
            },
            source,
            signatures: vec![signature.into()],
            allowed_imports: None,
            required_modules: BTreeSet::new(),
            target_module: None,
            allow_sorry: false,
        },
        submitter_member_id: Some("member-alice".into()),
    }
}

#[test]
fn canary_uses_the_standalone_signature_budget() {
    let signature = format!("theorem goal : {}1 = 1", " ".repeat(40 * 1024));
    let mut task = snapshot("", &signature, "by exact rfl").task;
    enumerate_mutations(&task).unwrap();
    task.target_module = Some("Example".into());
    assert!(matches!(
        enumerate_mutations(&task),
        Err(ForgeError::InvalidTask("signatures"))
    ));
}

fn basic() -> TaskSnapshot {
    snapshot(
        "",
        "theorem goal (a b : Nat) (h : a ≤ b) : a < b + 1",
        "by\n  have h1 : a ≤ b := h\n  have h2 : b < b + 1 := Nat.lt_succ_self b\n  exact Nat.lt_of_le_of_lt h1 h2",
    )
}

struct Fake<F: FnMut(&EdgeTask) -> CheckVerdict> {
    fingerprint: String,
    verdict: F,
}

impl<F: FnMut(&EdgeTask) -> CheckVerdict> TrustedChecker for Fake<F> {
    fn environment_fingerprint(&self) -> String {
        self.fingerprint.clone()
    }
    fn check(&mut self, task: &EdgeTask) -> CheckVerdict {
        (self.verdict)(task)
    }
}

fn rejected(msg: &str) -> CheckVerdict {
    CheckVerdict::Rejected {
        errors: vec![msg.into()],
    }
}

/// 原文通过，任何改动都失败。
fn strict(origin: &TaskSnapshot) -> Fake<impl FnMut(&EdgeTask) -> CheckVerdict> {
    let good = origin.task.source.clone();
    Fake {
        fingerprint: "env-1".into(),
        verdict: move |t: &EdgeTask| {
            if t.source == good {
                CheckVerdict::Accepted
            } else {
                rejected("type mismatch")
            }
        },
    }
}

fn forged(origin: &TaskSnapshot, seed: u64) -> ConfirmedCanary {
    forge(origin, &mut strict(origin), &mut SplitMix(seed), 1_000, 8).unwrap()
}

#[derive(Default)]
struct MemStore {
    records: BTreeMap<String, (CanaryRecord, Option<String>, bool)>,
    real_hashes: HashSet<String>,
    seen: HashSet<(String, String, String)>,
}

impl CanaryStore for MemStore {
    type Error = Infallible;

    fn insert(&mut self, r: &CanaryRecord) -> Result<bool, Infallible> {
        let request = &r.task.request;
        let duplicate = self.real_hashes.contains(&request.content_sha256)
            || self.records.values().any(|(o, _, _)| {
                o.task.request.content_sha256 == request.content_sha256
                    || o.task.request.request_id == request.request_id
            });
        if !duplicate {
            self.records
                .insert(r.canary_id.clone(), (r.clone(), None, false));
        }
        Ok(!duplicate)
    }

    fn ready(
        &mut self,
        cap: &str,
        env: &str,
        limit: usize,
    ) -> Result<Vec<CanaryRecord>, Infallible> {
        Ok(self
            .records
            .values()
            .filter(|(r, owner, _)| {
                owner.is_none()
                    && r.task.request.capability == cap
                    && r.task.request.environment_id == env
            })
            .take(limit)
            .map(|(r, _, _)| r.clone())
            .collect())
    }

    fn claim(&mut self, id: &str, worker: &str, member: &str, _: u64) -> Result<bool, Infallible> {
        let Some((record, owner, _)) = self.records.get_mut(id) else {
            return Ok(false);
        };
        if owner.is_some() {
            return Ok(false);
        }
        *owner = Some(worker.into());
        let request = &record.task.request;
        self.seen.insert((
            member.into(),
            request.project_id.clone(),
            request.work_id.clone(),
        ));
        Ok(true)
    }

    fn outstanding(
        &mut self,
        worker: &str,
        _: &str,
        _: &str,
    ) -> Result<Option<CanaryRecord>, Infallible> {
        Ok(self
            .records
            .values()
            .find(|(_, owner, done)| owner.as_deref() == Some(worker) && !done)
            .map(|(r, _, _)| r.clone()))
    }

    fn conclude(&mut self, id: &str) -> Result<(), Infallible> {
        if let Some(entry) = self.records.get_mut(id) {
            entry.1.get_or_insert_with(String::new);
            entry.2 = true;
        }
        Ok(())
    }

    fn member_saw_work(
        &mut self,
        member: &str,
        project: &str,
        work: &str,
    ) -> Result<bool, Infallible> {
        Ok(self
            .seen
            .contains(&(member.into(), project.into(), work.into())))
    }
}

fn target<'a>(worker_id: &'a str, member_id: &'a str) -> DispatchTarget<'a> {
    DispatchTarget {
        worker_id,
        member_id,
        capability: "lean4:l1",
        environment_id: "lean436",
        environment_fingerprint: "env-1",
    }
}

fn send(store: &mut MemStore, t: DispatchTarget<'_>, now: u64) -> Option<DispatchedCanary> {
    dispatch(store, t, &mut SplitMix(now), now, 10_000).unwrap()
}

// ------------------------------------------------------------------ 微扰

#[test]
fn comments_strings_and_the_statement_are_never_touched() {
    let prefix = "import Init\n\n-- a ≤ b + 1\ndef shared (n : Nat) : Nat := n + 1\n\n";
    let body = "by\n  -- 1 ≤ 2 /- 3\n  /- 4 < 5 /- 6 = 7 -/ 8 -/\n  have s := \"9 ≤ 10 \\\" 11\"\n  have r := r#\"12 < \"13\"#\n  have c := '7'\n  have q : a + 20 ≤ b + 20 := by omega\n  omega";
    let origin = snapshot(
        prefix,
        "theorem goal (a b : Nat) (h : a ≤ b) : a < b + 1",
        body,
    );
    let src = &origin.task.source;
    let found = enumerate_mutations(&origin.task).unwrap();
    let start = src.find("have q").unwrap();
    assert!(found.len() >= 7, "{found:?}");
    for m in &found {
        assert!(m.span().start > start, "{m:?} = {:?}", &src[m.span()]);
    }
}

#[test]
fn helper_section_is_mutable_but_shared_preamble_is_not() {
    let prefix =
        "def shared : Nat := 5 + 6\n\nsection ProofMeshHelpers\ntheorem aux : 2 + 2 = 4 := rfl\n\n";
    let mut origin = snapshot(prefix, "theorem goal : 3 = 3", "rfl");
    origin.task.source += "end ProofMeshHelpers\n\nexample : 8 = 8 := rfl\n";
    origin.task.request.content_sha256 = sha(&origin.task.source);
    let src = &origin.task.source;
    let helper = src.find("theorem aux").unwrap()..src.find("theorem goal").unwrap();
    let found = enumerate_mutations(&origin.task).unwrap();
    assert!(!found.is_empty());
    assert!(found
        .iter()
        .all(|m| helper.contains(&m.span().start) && helper.contains(&m.span().end)));
}

#[test]
fn projections_decimals_and_hypotheses_are_told_apart() {
    let origin = snapshot(
        "",
        "theorem goal (p q : Prop) (h : p ∧ q) : q ∧ p",
        "by\n  have a := h.1\n  have b := h.2\n  have _x := 1.5\n  have _y := 0x10\n  exact ⟨b, a⟩",
    );
    let src = &origin.task.source;
    let found = enumerate_mutations(&origin.task).unwrap();
    let of = |k| {
        found
            .iter()
            .filter(|m| m.kind() == k)
            .map(|m| (&src[m.span()], m.replacement()))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        of(MutationKind::ProjectionSwap),
        [(".1", ".2"), (".2", ".1")]
    );
    assert_eq!(of(MutationKind::ConstantTweak), []);
    let swaps = of(MutationKind::HypothesisSwap);
    assert!(swaps.contains(&("b", "a")) && swaps.contains(&("a", "b")));
}

#[test]
fn names_bound_by_rcases_can_be_swapped() {
    let origin = snapshot(
        "",
        "theorem goal (p q : Prop) (h : p ∨ q) : q ∨ p",
        "by\n  rcases h with hp | hq\n  · exact Or.inr hp\n  · exact Or.inl hq",
    );
    let src = &origin.task.source;
    let found: Vec<_> = enumerate_mutations(&origin.task)
        .unwrap()
        .iter()
        .map(|m| (src[m.span()].to_owned(), m.replacement().to_owned()))
        .collect();
    let pair = |a: &str, b: &str| (a.to_owned(), b.to_owned());
    assert_eq!(found, [pair("hp", "hq"), pair("hq", "hp")]);
}

#[test]
fn malformed_sources_are_refused_without_panicking() {
    let sig = "theorem goal : 1 = 1";
    for (body, want) in [
        ("rfl /- open", LexError::UnclosedComment),
        ("rfl \"open", LexError::UnclosedString),
        ("rfl r#\"open\"", LexError::UnclosedString),
        ("rfl \"open\\", LexError::UnclosedString),
        ("«open", LexError::UnclosedIdentifier),
    ] {
        let got = enumerate_mutations(&snapshot("", sig, body).task);
        assert_eq!(got, Err(ForgeError::Lex(want)), "{body}");
    }
    let mut two = basic();
    two.task.source = format!("{0}\n{0}", two.task.source);
    two.task.request.content_sha256 = sha(&two.task.source);
    assert_eq!(enumerate_mutations(&two.task), Err(ForgeError::NoProofBody));
    let mut stale = basic();
    stale.task.source.push(' ');
    assert_eq!(
        enumerate_mutations(&stale.task),
        Err(ForgeError::InvalidTask("content_sha256"))
    );
    let mut lane = basic();
    lane.task.request.capability = "lean4:axioms".into();
    assert_eq!(
        enumerate_mutations(&lane.task),
        Err(ForgeError::UnsupportedLane)
    );
}

#[test]
fn random_garbage_and_huge_lines_stay_bounded() {
    let alphabet: Vec<char> = "ab1.9 \n'\"\\-/«»⟨⟩≤<=:∧r#_h₁λ|()".chars().collect();
    let mut rng = SplitMix(7);
    for _ in 0..3_000 {
        let body: String = (0..60)
            .map(|_| alphabet[(rng.next_u64() % alphabet.len() as u64) as usize])
            .collect();
        let task = snapshot("", "theorem goal : 1 = 1", &body).task;
        for m in enumerate_mutations(&task).unwrap_or_default() {
            let mut changed = task.source.clone();
            changed.replace_range(m.span(), m.replacement());
            assert_ne!(changed, task.source);
        }
    }
    let started = std::time::Instant::now();
    let long = snapshot("", "theorem goal : 1 = 1", &"f x ".repeat(400_000));
    enumerate_mutations(&long.task).unwrap();
    assert!(started.elapsed().as_secs() < 20, "{:?}", started.elapsed());
}

// ------------------------------------------------------------------ 确认

#[test]
fn variants_that_still_pass_are_never_confirmed() {
    let origin = basic();
    let mut lenient = Fake {
        fingerprint: "env-1".into(),
        verdict: |_: &EdgeTask| CheckVerdict::Accepted,
    };
    let got = forge(&origin, &mut lenient, &mut SplitMix(1), 0, 5);
    assert!(matches!(got, Err(ForgeError::NoneConfirmed { tried: 5 })));
}

#[test]
fn a_broken_baseline_or_environment_confirms_nothing() {
    let origin = basic();
    let mut broken = Fake {
        fingerprint: "env-1".into(),
        verdict: |_: &EdgeTask| rejected("type mismatch"),
    };
    assert!(matches!(
        forge(&origin, &mut broken, &mut SplitMix(1), 0, 5),
        Err(ForgeError::BaselineNotAccepted)
    ));

    let mut checker = strict(&origin);
    let baseline = verify_baseline(&origin, &mut checker).unwrap();
    let candidate = |origin: &TaskSnapshot| {
        let m = enumerate_mutations(&origin.task).unwrap().remove(0);
        CanaryCandidate::new(origin, m, &mut SplitMix(2)).unwrap()
    };
    checker.fingerprint = "env-2".into();
    assert_eq!(
        confirm(candidate(&origin), &baseline, &mut checker, 0).unwrap_err(),
        Unconfirmed::BaselineMismatch
    );
    checker.fingerprint = "env-1".into();
    let other = snapshot(
        "",
        "theorem goal : 1 + 1 = 2",
        "by\n  have h : 1 + 1 = 2 := rfl\n  exact h",
    );
    assert_eq!(
        confirm(candidate(&other), &baseline, &mut checker, 0).unwrap_err(),
        Unconfirmed::BaselineMismatch
    );
}

#[test]
fn machine_dependent_failures_are_not_confirmed() {
    let origin = basic();
    let baseline = verify_baseline(&origin, &mut strict(&origin)).unwrap();
    for verdict in [
        CheckVerdict::Inconclusive,
        CheckVerdict::Rejected { errors: vec![] },
        rejected("(deterministic) timeout at `whnf`, maximum number of heartbeats (200000) has been reached"),
        rejected("maximum recursion depth has been reached"),
        rejected("object file 'X.olean' of module X does not exist"),
        CheckVerdict::Rejected {
            errors: vec!["type mismatch".into(), "Stack overflow detected".into()],
        },
    ] {
        let m = enumerate_mutations(&origin.task).unwrap().remove(0);
        let candidate = CanaryCandidate::new(&origin, m, &mut SplitMix(3)).unwrap();
        let v = verdict.clone();
        let mut checker = Fake {
            fingerprint: "env-1".into(),
            verdict: move |_: &EdgeTask| v.clone(),
        };
        assert_eq!(
            confirm(candidate, &baseline, &mut checker, 0).unwrap_err(),
            Unconfirmed::NotDeterministic,
            "{verdict:?}"
        );
    }
}

#[test]
fn forged_records_cannot_be_loaded() {
    let good = forged(&basic(), 1).record().clone();
    assert!(ConfirmedCanary::from_record(good.clone()).is_some());
    let edits: [fn(&mut CanaryRecord); 6] = [
        |r| r.seal.clear(),
        |r| r.task.source.push(' '),
        |r| r.task.allow_sorry = true,
        |r| r.environment_fingerprint = "env-2".into(),
        |r| r.origin_submitter = None,
        |r| r.confirmed_at_ms += 1,
    ];
    for (i, edit) in edits.iter().enumerate() {
        let mut bad = good.clone();
        edit(&mut bad);
        assert!(ConfirmedCanary::from_record(bad).is_none(), "edit {i}");
    }
}

// ------------------------------------------------------------------ 隐蔽性

#[test]
fn canary_json_matches_a_real_task_except_ids_and_one_edit() {
    let origin = basic();
    let real = serde_json::to_value(&origin.task).unwrap();
    for seed in 0..50 {
        let canary = forged(&origin, seed);
        let task = &canary.record().task;
        let json = serde_json::to_value(task).unwrap();
        let text = json.to_string();
        for leak in ["canary", "alice", "submitter", "mutation", "sorry", "axiom"] {
            assert!(!text.to_lowercase().contains(leak), "{leak}");
        }
        for (key, value) in real.as_object().unwrap() {
            if key != "request" && key != "source" {
                assert_eq!(&json[key], value, "{key}");
            }
        }
        for (key, value) in real["request"].as_object().unwrap() {
            let same = &json["request"][key] == value;
            let fresh = ["request_id", "delivery_id", "content_sha256"].contains(&key.as_str());
            assert_eq!(same, !fresh, "{key}");
        }
        let id = &task.request.request_id;
        assert_eq!(id.len(), "pmjob-".len() + 32);
        assert_eq!(
            task.request.delivery_id,
            format!("vj_{}", &id["pmjob-".len()..])
        );
        assert_eq!(task.request.content_sha256, sha(&task.source));
        assert!(task.source.starts_with(&origin.task.signatures[0]));
    }
}

#[test]
fn identities_follow_the_upstream_forms() {
    let make = |request_id: &str, delivery_id: &str| {
        let mut s = basic();
        s.task.request.request_id = request_id.into();
        s.task.request.delivery_id = delivery_id.into();
        s
    };
    let id = format!("pmreplan-{HEX}");
    let r = forged(&make(&id, &id), 1).record().task.request.clone();
    assert!(r.request_id.starts_with("pmreplan-") && r.request_id != id);
    assert_eq!(r.request_id, r.delivery_id);

    // 上游 v4 的 request_id 由其余字段推导，节点可以自行验算。
    let derive = |r: &Request| {
        let seed = serde_json::json!([r.project_id, r.delivery_id, r.capability, r.environment_id]);
        format!("v4-{}", &sha(&seed.to_string())[..48])
    };
    let mut v4 = make("v4-x", "6f9619ff-8b86-4d01-b42d-00cf4fc964ff");
    v4.task.request.request_id = derive(&v4.task.request);
    let r = forged(&v4, 1).record().task.request.clone();
    assert_ne!(r.delivery_id, v4.task.request.delivery_id);
    assert_eq!(r.request_id, derive(&r));

    for (a, b) in [
        (
            "merge-0a1b2c3d4e5f6071-0a1b2c3d4e5f6071-1",
            "merge-0a1b2c3d4e5f6071-0a1b2c3d4e5f6071-1",
        ),
        ("job-7", "delivery-7"),
        ("job-1234567890123456", "del-1234567890123456"),
    ] {
        let s = make(a, b);
        let got = forge(&s, &mut strict(&s), &mut SplitMix(1), 0, 3);
        assert!(matches!(got, Err(ForgeError::UnsupportedIdentity)), "{a}");
    }
}

#[test]
fn a_canary_reaches_one_node_and_never_its_author() {
    let mut store = MemStore::default();
    let canary = forged(&basic(), 1);
    assert!(store.insert(canary.record()).unwrap());
    assert!(!store.insert(canary.record()).unwrap());
    assert!(send(&mut store, target("draft-a", "member-alice"), 2_000).is_none());

    let first = send(&mut store, target("draft-b", "member-bob"), 2_000).unwrap();
    assert!(send(&mut store, target("draft-c", "member-carol"), 2_000).is_none());
    // 拒单后重新领取，拿到的仍是同一份。
    let again = send(&mut store, target("draft-b", "member-bob"), 2_001).unwrap();
    assert_eq!(first.canary_id(), again.canary_id());
    store.conclude(again.canary_id()).unwrap();

    // 同一题目的另一个变体不再给见过它的成员。
    let second = (2..50)
        .map(|seed| forged(&basic(), seed))
        .find(|c| store.insert(c.record()).unwrap())
        .unwrap();
    assert!(send(&mut store, target("draft-b2", "member-bob"), 2_002).is_none());
    let got = send(&mut store, target("draft-c", "member-carol"), 2_002).unwrap();
    assert_eq!(got.canary_id(), second.record().canary_id);
}

#[test]
fn stale_or_foreign_canaries_are_not_dispatched() {
    let fresh = || {
        let mut store = MemStore::default();
        store.insert(forged(&basic(), 1).record()).unwrap();
        store
    };
    let bob = target("draft-b", "member-bob");
    assert!(send(&mut fresh(), bob, 11_001).is_none());
    let moved = DispatchTarget {
        environment_fingerprint: "env-2",
        ..bob
    };
    assert!(send(&mut fresh(), moved, 2_000).is_none());
    let mut tampered = fresh();
    tampered
        .records
        .values_mut()
        .for_each(|e| e.0.seal = "0".repeat(64));
    assert!(send(&mut tampered, bob, 2_000).is_none());
    // 已派出但环境随后变化的，收回而不是继续下发。
    let mut store = fresh();
    assert!(send(&mut store, bob, 2_000).is_some());
    assert!(send(&mut store, moved, 2_001).is_none());
    assert!(send(&mut store, bob, 2_002).is_none());
}

// ------------------------------------------------------------------ 信誉

fn judged(outcome: Outcome, env: &str) -> CanaryJudgement {
    let record = forged(&basic(), 1).record().clone();
    DispatchedCanary::resume(record, "draft-b".into(), "member-bob".into())
        .unwrap()
        .judge(outcome, env, 5_000)
}

#[test]
fn only_a_false_pass_on_a_valid_canary_quarantines() {
    let mut trust = TrustRecord::default();
    for harmless in [
        judged(Outcome::InfraFault, "env-1"),
        judged(Outcome::NotRun, "env-1"),
        judged(Outcome::Passed, "env-2"),
    ] {
        assert_eq!(trust.record_canary(&harmless), None);
        assert_eq!(trust, TrustRecord::default());
    }
    let bad = judged(Outcome::Passed, "env-1");
    let CanaryJudgement::FalsePass(violation) = &bad else {
        panic!("{bad:?}");
    };
    assert_eq!(violation.worker_id(), "draft-b");
    assert_eq!(violation.member_id(), "member-bob");
    let id = violation.canary_id().to_owned();
    let moved = trust.record_canary(&bad).unwrap();
    assert_eq!(moved.to, TrustState::Quarantined);
    assert!(!trust.wants_canary(&mut SplitMix(1)));
    assert_eq!(trust.record_canary(&judged(Outcome::Failed, "env-1")), None);
    assert_eq!(trust.record_audit(true), None);

    assert_eq!(trust.rescind("someone-else"), None);
    assert_eq!(trust.rescind(&id).unwrap().to, TrustState::Probation);
    assert!(trust.canary_due && trust.canary_failed == 0);
}

#[test]
fn trust_rises_slowly_and_falls_on_failures() {
    let caught = judged(Outcome::Failed, "env-1");
    let mut trust = TrustRecord::default();
    for _ in 0..3 {
        assert_eq!(trust.record_canary(&caught), None);
    }
    assert_eq!(trust.record_canary(&caught).unwrap().to, TrustState::Active);
    let mut more = 0;
    while trust.state == TrustState::Active {
        trust.record_canary(&caught);
        more += 1;
        assert!(more < 100);
    }
    assert_eq!(
        (trust.state, trust.canary_passed),
        (TrustState::HighTrust, 20)
    );
    assert_eq!(trust.record_audit(false).unwrap().to, TrustState::Active);
    assert_eq!(trust.record_audit(false).unwrap().to, TrustState::Probation);

    // 只靠持有证明不能晋级。
    let mut idle = TrustRecord::default();
    for _ in 0..1_000 {
        assert_eq!(idle.record_custody(true), None);
    }
}

#[test]
fn canary_timing_is_random_with_the_planned_mean() {
    for (state, interval) in [
        (TrustState::Probation, 5.0),
        (TrustState::Active, 15.0),
        (TrustState::HighTrust, 40.0),
    ] {
        let mut trust = TrustRecord {
            state,
            canary_due: false,
            ..TrustRecord::default()
        };
        let mut rng = SplitMix(11);
        let (mut gaps, mut gap) = (Vec::new(), 0u32);
        for _ in 0..200_000 {
            gap += 1;
            if trust.wants_canary(&mut rng) {
                // 没有结论之前欠账不消失。
                assert!(trust.wants_canary(&mut rng));
                trust.canary_due = false;
                gaps.push(gap);
                gap = 0;
            }
        }
        let mean = gaps.iter().sum::<u32>() as f64 / gaps.len() as f64;
        assert!((mean / interval - 1.0).abs() < 0.05, "{state:?} {mean}");
        assert!(gaps.contains(&1) && gaps.iter().any(|g| f64::from(*g) > 2.0 * interval));
    }
    assert!(
        TrustRecord::default().wants_canary(&mut SplitMix(0)),
        "首单必测"
    );
}

#[test]
fn zero_demotions_are_not_a_success() {
    assert_eq!(
        HostDemotion::from_response(true, 0),
        HostDemotion::NotApplied
    );
    assert_eq!(
        HostDemotion::from_response(false, 2),
        HostDemotion::NotApplied
    );
    assert_eq!(
        HostDemotion::from_response(true, 2),
        HostDemotion::Applied { demoted: 2 }
    );
}

// ------------------------------------------------------------------ 真实 Lean

struct Lean {
    bin: std::path::PathBuf,
    dir: std::path::PathBuf,
    version: String,
    runs: usize,
    last_error: String,
}

impl TrustedChecker for Lean {
    fn environment_fingerprint(&self) -> String {
        self.version.clone()
    }

    fn check(&mut self, task: &EdgeTask) -> CheckVerdict {
        self.runs += 1;
        let file = self.dir.join(format!("T{}.lean", self.runs));
        std::fs::write(&file, &task.source).unwrap();
        let out = std::process::Command::new(&self.bin)
            .arg("--json")
            .arg(&file)
            .output()
            .unwrap();
        let _ = std::fs::remove_file(&file);
        let mut errors = Vec::new();
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let Ok(m) = serde_json::from_str::<serde_json::Value>(line) else {
                return CheckVerdict::Inconclusive;
            };
            let data = m["data"].as_str().unwrap_or_default().to_owned();
            if m["severity"] == "error" || data.contains("declaration uses") {
                errors.push(data);
            }
        }
        self.last_error = errors.first().cloned().unwrap_or_default();
        match (out.status.code(), errors.is_empty()) {
            (Some(0), true) => CheckVerdict::Accepted,
            (Some(1), false) => CheckVerdict::Rejected { errors },
            _ => CheckVerdict::Inconclusive,
        }
    }
}

fn lean_samples() -> Vec<TaskSnapshot> {
    let helpers = "section ProofMeshHelpers\ntheorem aux (n : Nat) : n + 0 = n := by\n  simp\n\n";
    let mut with_helpers = snapshot(
        helpers,
        "theorem goal (n : Nat) : n + 0 + 1 = n + 1",
        "by\n  have h : n + 0 = n := aux n\n  rw [h]",
    );
    with_helpers.task.source += "end ProofMeshHelpers\n";
    with_helpers.task.request.content_sha256 = sha(&with_helpers.task.source);
    let mut all = vec![basic(), with_helpers];
    for (sig, body) in [
        ("theorem goal (a b c : Nat) (h : a < b) (k : b < c) : a + 1 < c", "by\n  have h1 : a + 1 ≤ b := h\n  have h2 : b + 1 ≤ c := k\n  omega"),
        ("theorem goal (n : Nat) (h : n > 2) : n * n > 4", "by\n  have h1 : 3 ≤ n := h\n  have h2 : 3 * 3 ≤ n * n := Nat.mul_le_mul h1 h1\n  omega"),
        ("theorem goal (p q r : Prop) (h : p ∧ q) (k : q → r) : r ∧ p", "by\n  have hp := h.1\n  have hq := h.2\n  exact ⟨k hq, hp⟩"),
        ("theorem goal (p q : Prop) (h : p ∨ q) : q ∨ p", "by\n  rcases h with hp | hq\n  · exact Or.inr hp\n  · exact Or.inl hq"),
        ("theorem goal (n : Nat) : n % 2 = 0 ∨ n % 2 = 1", "by\n  have h : n % 2 < 2 := Nat.mod_lt n (by decide)\n  omega"),
        ("theorem goal (a b : Int) (h : a - b = 0) : a = b", "by\n  have h1 : a = b + 0 := by omega\n  have h2 : b + 0 = b := by simp\n  exact h1.trans h2"),
        ("theorem goal (xs ys : List Nat) : (xs ++ ys).length = ys.length + xs.length", "by\n  have h : (xs ++ ys).length = xs.length + ys.length := List.length_append\n  rw [h, Nat.add_comm]"),
        ("theorem goal (n : Nat) : 2 * n = n + n", "by\n  induction n with\n  | zero => rfl\n  | succ m ih =>\n    have h : 2 * (m + 1) = 2 * m + 2 := by omega\n    omega"),
        ("theorem goal (f : Nat → Nat) (h : ∀ x, f x ≤ x) : f (f 3) ≤ 3", "by\n  have h1 : f 3 ≤ 3 := h 3\n  have h2 : f (f 3) ≤ f 3 := h (f 3)\n  exact Nat.le_trans h2 h1"),
        ("theorem goal : ∃ n : Nat, n * n = 49 ∧ n < 10", "⟨7, by decide, by decide⟩"),
        ("theorem goal (a b : Nat) (h : a ≤ b) : ∃ c, b = a + c", "by\n  refine ⟨b - a, ?_⟩\n  have h1 : a + (b - a) = b := Nat.add_sub_cancel' h\n  exact h1.symm"),
        ("theorem goal (a b : Nat) (h : a = b) (k : 0 < b) : 0 < a + a", "calc\n  0 < b := k\n  _ ≤ b + b := Nat.le_add_left b b\n  _ = a + a := by rw [h]"),
    ] {
        all.push(snapshot("", sig, body));
    }
    all
}

/// 证明留有余量的样本：界较松，或辅助命题对结论没有影响。
fn slack_samples() -> Vec<TaskSnapshot> {
    [
        ("theorem goal (a : Nat) (h : a ≤ 3) : a < 10", "by\n  have h1 : a < 6 := by omega\n  have h2 : a + 1 ≤ 8 := by omega\n  omega"),
        ("theorem goal (a b : Nat) (h : a + 5 < b) : a < b", "by\n  have h1 : a + 2 < b := by omega\n  omega"),
        ("theorem goal (n : Nat) (h : 10 ≤ n) : n ≠ 0", "by\n  have h1 : n > 4 := by omega\n  have h2 : n ≥ 2 ∧ n ≥ 3 := by omega\n  omega"),
        ("theorem goal (p q : Prop) (h : p ∧ q) : p", "by\n  have a := h.1\n  have b := h.2\n  exact a"),
        ("theorem goal (x y : Int) (h : x = y) : x - y ≤ 4", "by\n  have h1 : x - y ≤ 1 := by omega\n  have h2 : x - y < 3 ∨ x - y < 2 := by omega\n  omega"),
        ("theorem goal (xs : List Nat) : (xs ++ []).length ≤ xs.length + 9", "by\n  have h : xs.length ≤ xs.length + 4 := by omega\n  simp"),
    ]
    .into_iter()
    .map(|(sig, body)| snapshot("", sig, body))
    .collect()
}

/// `PMEV_LEAN_BIN` 指向 Lean 4.36.0 的 `lean` 可执行文件，可从
/// <https://github.com/leanprover/lean4/releases/tag/v4.36.0> 获取。
#[test]
#[ignore = "需要本机 Lean，由 PMEV_LEAN_BIN 指定"]
fn lean_measures_mutation_failure_rate() {
    let bin = std::path::PathBuf::from(std::env::var("PMEV_LEAN_BIN").expect("PMEV_LEAN_BIN"));
    let version = std::process::Command::new(&bin)
        .arg("--version")
        .output()
        .unwrap();
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("canary-lean");
    std::fs::create_dir_all(&dir).unwrap();
    let mut lean = Lean {
        bin,
        dir,
        version: String::from_utf8_lossy(&version.stdout).trim().to_owned(),
        runs: 0,
        last_error: String::new(),
    };
    println!("{}", lean.version);
    let mut rng = SplitMix(42);
    let mut table: BTreeMap<(&str, MutationKind), [usize; 3]> = BTreeMap::new();
    let mut reasons: BTreeMap<String, usize> = BTreeMap::new();
    let tight = lean_samples().into_iter().map(|s| ("紧", s));
    let samples: Vec<_> = tight
        .chain(slack_samples().into_iter().map(|s| ("松", s)))
        .collect();
    for (group, origin) in &samples {
        let baseline = verify_baseline(origin, &mut lean)
            .unwrap_or_else(|e| panic!("{e}: {}", origin.task.source));
        for m in enumerate_mutations(&origin.task).unwrap() {
            let (kind, span, to) = (m.kind(), m.span(), m.replacement().to_owned());
            let candidate = CanaryCandidate::new(origin, m, &mut rng).unwrap();
            let column = match confirm(candidate, &baseline, &mut lean, 0) {
                Ok(_) => 0,
                Err(Unconfirmed::StillPasses) => 1,
                Err(_) => 2,
            };
            table.entry((*group, kind)).or_default()[column] += 1;
            if column == 0 {
                let head = lean.last_error.lines().next().unwrap_or("");
                *reasons.entry(head.chars().take(48).collect()).or_default() += 1;
            }
            if column != 0 {
                let src = &origin.task.source;
                let line = src[..span.start].rfind('\n').map_or(0, |n| n + 1);
                println!(
                    "  [{}] {:?} -> {to:?} in: {}",
                    ["", "仍通过", "无结论"][column],
                    &src[span.clone()],
                    src[line..].lines().next().unwrap_or("").trim()
                );
            }
        }
        // 下发接口给出的金丝雀，换一次独立运行仍然必败。
        match forge(origin, &mut lean, &mut rng, 0, 20) {
            Ok(canary) => assert!(matches!(
                lean.check(&canary.record().task),
                CheckVerdict::Rejected { .. }
            )),
            Err(e @ (ForgeError::NoMutationSite | ForgeError::NoneConfirmed { .. })) => {
                println!("  [无可用变体] {e}: {}", origin.task.signatures[0]);
            }
            Err(e) => panic!("{e}"),
        }
    }
    println!("样本 {} 个，Lean 运行 {} 次", samples.len(), lean.runs);
    println!("{:<18}{:>6}{:>8}{:>8}", "kind", "必败", "仍通过", "无结论");
    for ((group, kind), [fail, pass, unclear]) in &table {
        println!(
            "{group} {:<18}{fail:>8}{pass:>10}{unclear:>10}",
            kind.as_str()
        );
    }
    println!("拒绝原因：{reasons:#?}");
}
