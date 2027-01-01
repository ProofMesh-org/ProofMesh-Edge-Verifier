//! Synthetic probe results only. No job handles or host queries.

use super::*;
use UiRequest::{Base, Full, ImeOnly};

fn os_error(stage: &'static str, code: i32) -> SandboxError {
    SandboxError::io(stage)(io::Error::from_raw_os_error(code))
}

fn assert_os_error(error: SandboxError, stage: &'static str, code: i32) {
    assert!(matches!(
        error,
        SandboxError::Io { context, source }
            if context == stage && source.raw_os_error() == Some(code)
    ));
}

fn replay(steps: impl IntoIterator<Item = (UiRequest, Result<()>)>) -> Result<HomeUiSupport> {
    let mut steps = steps.into_iter();
    let result = classify(|request| {
        let (expected, response) = steps.next().expect("unexpected extra probe");
        assert_eq!(request, expected);
        response
    });
    assert!(steps.next().is_none(), "probe stopped too early");
    result
}

fn ime_unavailable() -> [(UiRequest, Result<()>); 4] {
    [
        (Full, Err(os_error("job_ui_set", 87))),
        (Base, Ok(())),
        (ImeOnly, Err(os_error("job_ui_set", 87))),
        (Full, Err(os_error("job_ui_set", 87))),
    ]
}

// Supply only the prefix through the injected failure. Any further probe is a bug.
fn failure_at(index: usize, error: SandboxError) -> SandboxError {
    let mut steps = ime_unavailable();
    steps[index].1 = Err(error);
    replay(steps.into_iter().take(index + 1)).unwrap_err()
}

#[test]
fn full_protection_wins_on_either_full_probe() {
    assert_eq!(replay([(Full, Ok(()))]).unwrap(), HomeUiSupport::Full);
    let mut transient = ime_unavailable();
    transient[3].1 = Ok(());
    assert_eq!(replay(transient).unwrap(), HomeUiSupport::Full);
}

#[test]
fn ime_requires_repeated_full_failure_and_opposite_subset_results() {
    assert_eq!(
        replay(ime_unavailable()).unwrap(),
        HomeUiSupport::ImeUnavailable
    );
    let base_rejected = failure_at(1, os_error("job_ui_set", 87));
    assert_os_error(base_rejected, "job_ui_set", 87);

    // If both subsets work, a single 87 gives no reason to blame IME.
    let both_work = replay([
        (Full, Err(os_error("job_ui_set", 87))),
        (Base, Ok(())),
        (ImeOnly, Ok(())),
    ]);
    assert_os_error(both_work.unwrap_err(), "job_ui_set", 87);
}

#[test]
fn unrelated_errors_stop_at_the_failing_probe_and_keep_their_cause() {
    for index in 0..ime_unavailable().len() {
        for (stage, code) in [
            ("job_create", 87),
            ("job_port_create", 87),
            ("job_limits_set", 87),
            ("job_port_associate", 87),
            ("job_cpu_set", 87),
            ("job_limits_query", 87),
            ("job_ui_query", 87),
            ("job_cpu_query", 87),
            ("job_ui_set_extra", 87),
            ("job_ui_set", 5),
            ("job_ui_set", 122),
            ("job_ui_set", 0x1_0000 + 87),
        ] {
            assert_os_error(failure_at(index, os_error(stage, code)), stage, code);
        }
        let no_code = SandboxError::io("job_ui_set")(io::Error::other("87"));
        assert!(matches!(
            failure_at(index, no_code),
            SandboxError::Io { context: "job_ui_set", source } if source.raw_os_error().is_none()
        ));
        for stage in ["job_limits_verify", "job_ui_verify", "job_cpu_verify"] {
            let mismatch = SandboxError::unsupported(stage, "readback mismatch");
            assert!(matches!(
                failure_at(index, mismatch),
                SandboxError::Unsupported { capability, detail }
                    if capability == stage && detail == "readback mismatch"
            ));
        }
    }
}

#[test]
fn only_full_accepts_extra_protection_and_no_request_accepts_missing_bits() {
    assert!(known_ui_binding());
    for (request, mask) in [(Full, 0x1ff), (Base, 0xff), (ImeOnly, 0x100)] {
        assert_eq!(request.mask().unwrap(), mask);
        assert!(request.accepts(mask));
        for bit in 0..u32::BITS {
            let flag = 1u32 << bit;
            assert_eq!(
                request.accepts(mask ^ flag),
                request == Full && mask & flag == 0,
                "{request:?}, flipped {flag:#x}"
            );
        }
    }
}
