use super::*;
use crate::mix64;

const KEY: [u8; 32] = [7; 32];

fn object() -> Vec<u8> {
    (0..20_000u64).map(|i| mix64(i) as u8).collect()
}

fn plan(len: u64, random: u64) -> Result<SlicePlan, CustodyError> {
    let blake3 = [9; 32];
    SlicePlan::new(KEY, &[GroupFile { blake3, len }], [0, random])
}

fn slice<'a>(object: &'a [u8], plan: &SlicePlan) -> &'a [u8] {
    &object[plan.offset() as usize..(plan.offset() + plan.len()) as usize]
}

fn issue(ledger: &mut CustodyLedger, worker: &str, now: u64) -> (Challenge, String) {
    let object = object();
    let plan = plan(object.len() as u64, mix64(now)).unwrap();
    let bytes = slice(&object, &plan);
    let c = ledger.issue(worker, plan, bytes, &[1; 32], now).unwrap();
    let hex = custody_digest(&c.nonce, bytes).to_hex().to_string();
    (c, hex)
}

fn reason(verdict: Verdict) -> Option<FailureReason> {
    match verdict {
        Verdict::Failed { reason, .. } => Some(reason),
        _ => None,
    }
}

#[test]
fn offsets_cover_the_object_and_stay_in_bounds() {
    for len in [1, 4_095, 4_096, 4_097, 10_000, u64::MAX] {
        for random in [0, 1, u64::MAX / 2, u64::MAX] {
            let plan = plan(len, random).unwrap();
            assert_eq!(plan.len(), len.min(SLICE_LEN));
            assert!(plan.offset() <= len - plan.len());
        }
    }
    let end = plan(10_000, u64::MAX).unwrap();
    assert_eq!(end.offset(), 10_000 - SLICE_LEN);
    assert_eq!(plan(0, 1), Err(CustodyError::EmptyObject));
}

#[test]
fn every_file_of_the_group_is_sampled() {
    let files: Vec<GroupFile> = [5_000_000, 100, 9_000]
        .iter()
        .zip(0..)
        .map(|(&len, id)| GroupFile {
            blake3: [id; 32],
            len,
        })
        .collect();
    let mut hits = [0; 3];
    for i in 0..3_000 {
        let plan = SlicePlan::new(KEY, &files, [mix64(i), mix64(i + 9_999)]).unwrap();
        let file = usize::from(plan.file_blake3()[0]);
        hits[file] += 1;
        assert!(plan.offset() + plan.len() <= files[file].len);
    }
    assert!(hits.iter().all(|h| (850..1_150).contains(h)), "{hits:?}");
    assert_eq!(
        SlicePlan::new(KEY, &[], [0, 0]),
        Err(CustodyError::EmptyObject)
    );
}

/// Whatever a node without any data does, it fails within four challenges.
#[test]
fn forged_claims_are_always_exposed() {
    for strategy in 0..3 {
        for start in 0..200u64 {
            let mut ledger = CustodyLedger::new(1_000);
            let exposed = (0..4).any(|round| {
                let now = start * 100_000 + round * 5_000;
                let (c, _) = issue(&mut ledger, "f", now);
                let guess = custody_digest(&c.nonce, &[0; 4_096]).to_hex();
                match strategy {
                    0 => !ledger.sweep_expired(now + 1_001).is_empty(),
                    1 => {
                        let answer = Answer::Digest(&guess);
                        reason(ledger.answer("f", &c.nonce, answer, now)).is_some()
                    }
                    _ => reason(ledger.answer("f", &c.nonce, Answer::NotHeld, now)).is_some(),
                }
            });
            assert!(exposed, "strategy {strategy}");
        }
    }
}

#[test]
fn correct_answer_passes_exactly_once() {
    let mut ledger = CustodyLedger::new(1_000);
    let (c, hex) = issue(&mut ledger, "a", 100);
    assert_eq!(
        ledger.answer("a", &c.nonce, Answer::Digest(&hex), 1_100),
        Verdict::Passed {
            module_key: KEY,
            elapsed_ms: 1_000
        }
    );
    assert_eq!(
        ledger.answer("a", &c.nonce, Answer::Digest(&hex), 1_100),
        Verdict::Ignored
    );
}

#[test]
fn wrong_or_malformed_answers_fail_and_consume_the_challenge() {
    for bad in ["", "zz", &"0".repeat(64), &"f".repeat(4_096), "é"] {
        let mut ledger = CustodyLedger::new(1_000);
        let (c, hex) = issue(&mut ledger, "a", 0);
        assert_eq!(
            reason(ledger.answer("a", &c.nonce, Answer::Digest(bad), 1)),
            Some(FailureReason::WrongDigest)
        );
        assert_eq!(
            ledger.answer("a", &c.nonce, Answer::Digest(&hex), 2),
            Verdict::Ignored
        );
    }
}

#[test]
fn late_answers_fail_even_when_correct() {
    let mut ledger = CustodyLedger::new(1_000);
    let (c, hex) = issue(&mut ledger, "a", 0);
    assert_eq!(
        reason(ledger.answer("a", &c.nonce, Answer::Digest(&hex), 1_001)),
        Some(FailureReason::Expired)
    );
}

#[test]
fn answers_are_bound_to_the_challenged_worker() {
    let mut ledger = CustodyLedger::new(1_000);
    // Same entropy, module, offset and time for both workers.
    let (a, hex_a) = issue(&mut ledger, "a", 0);
    let (b, _) = issue(&mut ledger, "b", 0);
    assert_ne!(a.nonce, b.nonce);
    assert_eq!(
        ledger.answer("b", &a.nonce, Answer::Digest(&hex_a), 1),
        Verdict::Ignored
    );
    assert_eq!(
        reason(ledger.answer("b", &b.nonce, Answer::Digest(&hex_a), 1)),
        Some(FailureReason::WrongDigest)
    );
    assert!(matches!(
        ledger.answer("a", &a.nonce, Answer::Digest(&hex_a), 1),
        Verdict::Passed { .. }
    ));
}

#[test]
fn replaying_an_old_answer_does_not_harm_the_next_challenge() {
    let mut ledger = CustodyLedger::new(1_000);
    let (old, old_hex) = issue(&mut ledger, "a", 0);
    ledger.answer("a", &old.nonce, Answer::Digest(&old_hex), 1);
    let (new, new_hex) = issue(&mut ledger, "a", 2);
    assert_eq!(
        ledger.answer("a", &old.nonce, Answer::Digest(&old_hex), 3),
        Verdict::Ignored
    );
    assert!(matches!(
        ledger.answer("a", &new.nonce, Answer::Digest(&new_hex), 3),
        Verdict::Passed { .. }
    ));
}

#[test]
fn a_challenge_cannot_be_rerolled_and_silence_fails() {
    let mut ledger = CustodyLedger::new(1_000);
    issue(&mut ledger, "a", 0);
    let object = object();
    let plan = plan(object.len() as u64, 5).unwrap();
    let again = |ledger: &mut CustodyLedger, now| {
        ledger.issue("a", plan, slice(&object, &plan), &[2; 32], now)
    };
    assert_eq!(
        again(&mut ledger, 5_000),
        Err(CustodyError::AlreadyOutstanding)
    );
    assert!(ledger.sweep_expired(1_000).is_empty());
    assert_eq!(ledger.sweep_expired(1_001), vec![("a".to_owned(), KEY)]);
    assert!(ledger.sweep_expired(9_999).is_empty());
    assert!(again(&mut ledger, 9_999).is_ok());
    assert_eq!(
        ledger.issue("b", plan, &[0; 3], &[2; 32], 0),
        Err(CustodyError::SliceLengthMismatch)
    );
}

#[test]
fn occasional_disclaims_are_tolerated_but_a_habit_is_not() {
    let mut honest = CustodyLedger::new(1_000);
    for i in 0..2_000u64 {
        let (c, hex) = issue(&mut honest, "h", i);
        let answer = if i % 100 == 99 {
            Answer::NotHeld
        } else {
            Answer::Digest(&hex)
        };
        assert_eq!(reason(honest.answer("h", &c.nonce, answer, i)), None);
    }
    // Long honest history buys only a bounded number of disclaims.
    let mut tolerated = 0;
    loop {
        let (c, _) = issue(&mut honest, "h", 3_000);
        match honest.answer("h", &c.nonce, Answer::NotHeld, 3_000) {
            Verdict::Disclaimed { .. } => tolerated += 1,
            v => break assert_eq!(reason(v), Some(FailureReason::ExcessiveDisclaims)),
        }
        assert!(tolerated < 20);
    }
    let mut fraud = CustodyLedger::new(1_000);
    let first_failure = (1..)
        .find(|&i| {
            let (c, _) = issue(&mut fraud, "f", i);
            reason(fraud.answer("f", &c.nonce, Answer::NotHeld, i)).is_some()
        })
        .unwrap();
    assert_eq!(first_failure, 4);
}
