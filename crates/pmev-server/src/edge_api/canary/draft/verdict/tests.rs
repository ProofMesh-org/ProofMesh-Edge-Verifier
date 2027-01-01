use super::*;
use pmev_scheduler::stealth_canary::RandomSource;

mod queue;

struct Constant(u64);

impl RandomSource for Constant {
    fn next_u64(&mut self) -> u64 {
        self.0
    }
}

const SCOPE: &str = "l1-test";
const NOW: u64 = 1_000_000_000;
const HOUR: u64 = 60 * 60 * 1_000;

fn grade(p: &mut DraftProgress, verdict: Verdict, now: u64) {
    assess(
        p,
        0,
        0,
        verdict,
        now,
        Retest::draw(now, &mut Constant(u64::MAX)),
    );
    p.updated_ms = now;
}

fn qualified() -> DraftProgress {
    let mut p = DraftProgress {
        scope: SCOPE.into(),
        ..Default::default()
    };
    for _ in 0..4 {
        grade(&mut p, Verdict::Caught, NOW);
        assert!(!p.ready);
        grade(&mut p, Verdict::Positive, NOW);
    }
    assert!(p.ready);
    assert_eq!((p.positive, p.passed), (4, 4));
    p
}

#[test]
fn old_admission_cannot_override_current_penalties_or_scope() {
    let mut p = qualified();
    assert!(draft_ready(&p, 0, 0, Some(SCOPE), NOW));
    assert!(!draft_ready(&p, 0, 0, None, NOW));
    assert!(!draft_ready(&p, 0, 0, Some("changed"), NOW));
    assert!(!draft_ready(&p, 0, 1, Some(SCOPE), NOW));
    assert!(!draft_ready(&p, 1, 0, Some(SCOPE), NOW));
    for passed in 5..=15 {
        let next = Retest::draw(NOW, &mut Constant(0));
        assess(&mut p, 1, 0, Verdict::Caught, NOW, next);
        assert_eq!(p.ready, passed == 15);
        assert_eq!(p.jobs_remaining, 10, "no redraw during remediation");
        assert!(draft_ready(&p, 0, 0, Some(SCOPE), NOW), "penalty corrected");
    }
    p.passed = u32::MAX;
    assert!(!draft_ready(&p, 5, 0, Some(SCOPE), NOW));
    p.positive = 3;
    assert!(!draft_ready(&p, 0, 0, Some(SCOPE), NOW));
}

#[test]
fn each_deadline_requires_both_controls_even_after_machine_faults() {
    let mut p = qualified();
    let mut previous = NOW;
    for round in 1..=2 {
        let due = p.retest_due_ms;
        assert!((22 * HOUR..=24 * HOUR).contains(&(due - previous)));
        assert!(draft_ready(&p, 0, 0, Some(SCOPE), due - 1));
        assert!(!draft_ready(&p, 0, 0, Some(SCOPE), due));
        grade(&mut p, Verdict::Caught, due);
        assert!(!p.ready && p.retest_positive_pending && !p.retest_negative_pending);
        grade(&mut p, Verdict::Unavailable, due + 1);
        assert!(p.retest_positive_pending && !p.retest_negative_pending);
        let retry = p.cooldown_until_ms;
        assert!(!draft_ready(&p, 0, 0, Some(SCOPE), retry));
        grade(&mut p, Verdict::Positive, retry);
        assert!(p.ready && !p.retest_positive_pending && !p.retest_negative_pending);
        assert_eq!((p.positive, p.passed), (4 + round, 4 + round));
        previous = retry;
    }
}

#[test]
fn early_retest_uses_one_draw_and_requires_the_other_polarity() {
    let mut p = qualified();
    assert_eq!(p.jobs_remaining, 10);
    Retest::draw(NOW, &mut Constant(0)).schedule(&mut p);
    assert_eq!((p.jobs_remaining, p.retest_due_ms), (1, NOW + 22 * HOUR));
    // The completion trigger brings the next deadline forward.
    p.jobs_remaining = 0;
    p.retest_due_ms = NOW;
    assert!(!draft_ready(&p, 0, 0, Some(SCOPE), NOW - 1));
    grade(&mut p, Verdict::Positive, NOW);
    grade(&mut p, Verdict::Positive, NOW);
    assert!(!p.ready && p.retest_negative_pending);
    grade(&mut p, Verdict::Caught, NOW);
    assert!(p.ready);
    assert_eq!(p.jobs_remaining, 10);
}

#[test]
fn stale_last_answer_triggers_an_immediate_renewal() {
    let mut p = qualified();
    let due = p.retest_due_ms;
    grade(&mut p, Verdict::Caught, due);
    let next = Retest::draw(due, &mut Constant(0));
    let later = due + 2 * 24 * HOUR;
    assess(&mut p, 0, 0, Verdict::Positive, later, next);
    assert!(!p.ready && retest_due(&p, later));
    grade(&mut p, Verdict::Caught, later);
    assert!(p.retest_positive_pending);
    grade(&mut p, Verdict::Positive, later);
    assert!(p.ready);
}

#[test]
fn incorrect_retest_answers_cannot_reuse_first_exam() {
    let mut p = qualified();
    let due = p.retest_due_ms;
    grade(&mut p, Verdict::Caught, due);
    grade(&mut p, Verdict::Missed, due);
    assert_eq!((p.positive, p.passed, p.missed), (0, 0, 1));
    assert_eq!((p.retest_due_ms, p.jobs_remaining), (0, 0));
    assert!(!draft_ready(&p, 0, 0, Some(SCOPE), p.cooldown_until_ms));

    let mut p = qualified();
    grade(&mut p, Verdict::FalsePass, due);
    assert!(p.blocked && !p.ready);
    assert_eq!(p.failed, 1);
    assert!(!draft_ready(&p, 0, 0, Some(SCOPE), due));
}
