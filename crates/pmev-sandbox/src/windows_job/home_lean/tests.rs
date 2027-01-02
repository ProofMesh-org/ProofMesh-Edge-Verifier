//! Synthetic requests only. No Windows calls, filesystem access or Lean processes.

use super::{confirm_mode, validate_fixed, validate_limits, HomeUiSupport, RunMode, UiRequest};
use crate::limits::{ExecSpec, Limits, MIB};
use crate::outcome::SandboxError;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[test]
fn a_changed_probe_stops_in_both_directions() {
    use HomeUiSupport::{Full, ImeUnavailable};
    assert!(confirm_mode(Full, ImeUnavailable).is_err());
    assert!(confirm_mode(ImeUnavailable, Full).is_err());
    for status in [Full, ImeUnavailable] {
        assert_eq!(
            confirm_mode(status, status).unwrap(),
            RunMode::Offline(status)
        );
    }
}

#[test]
fn full_jobs_never_depend_on_the_legacy_client_check() {
    for mode in [RunMode::Ordinary, RunMode::Offline(HomeUiSupport::Full)] {
        let request = mode.request(|| panic!("unexpected version check")).unwrap();
        assert_eq!(request, UiRequest::Full);
    }
}

#[test]
fn each_reduced_execution_requires_a_fresh_legacy_client_check() {
    let offline = RunMode::Offline(HomeUiSupport::ImeUnavailable);
    for mode in [RunMode::HomeOrder, offline] {
        let request = mode.request(|| Ok(())).unwrap();
        assert_eq!(request, UiRequest::Base);
        assert!(request.accepts(0xff));
        assert!(!request.accepts(0x1ff));
        let denied = mode.request(|| Err(SandboxError::unsupported("legacy_client", "denied")));
        assert!(matches!(
            denied,
            Err(SandboxError::Unsupported {
                capability: "legacy_client",
                ..
            })
        ));
    }
}

#[test]
fn only_worker_jobs_get_cache_access_and_can_ignore_a_closed_input_pipe() {
    for mode in [RunMode::Ordinary, RunMode::HomeOrder] {
        assert!(mode.needs_cache());
        assert!(mode.check_input(true).is_ok());
        assert!(mode.check_input(false).is_ok());
    }
    for profile in [HomeUiSupport::Full, HomeUiSupport::ImeUnavailable] {
        let mode = RunMode::Offline(profile);
        assert!(!mode.needs_cache());
        assert!(mode.check_input(true).is_ok());
        assert!(mode.check_input(false).is_err());
    }
}

fn environment(scratch: &Path) -> BTreeMap<OsString, OsString> {
    BTreeMap::from([
        ("SystemRoot".into(), r"C:\Windows".into()),
        ("TEMP".into(), scratch.into()),
        ("TMP".into(), scratch.into()),
    ])
}

// Pin both worker requests independently of the sandbox's allowlist.
fn requests() -> [ExecSpec; 2] {
    let root = PathBuf::from(r"C:\Lean Kits\4.36.0");
    let scratch = PathBuf::from(r"C:\Temp\pmev-check\probe");
    let probe = ExecSpec {
        program: root.join("bin").join("lean.exe"),
        args: vec!["--version".into()],
        env: environment(&scratch),
        read_only: vec![root],
        scratch,
        ..ExecSpec::default()
    };
    let scratch = PathBuf::from(r"C:\Temp\pmev-check\benchmark");
    let sum = ExecSpec {
        args: vec!["-j".into(), "1".into(), "--stdin".into()],
        stdin: concat!(
            "import Lean\n",
            "example : (List.range 2000).foldl (· + ·) 0 = 1999000 := by decide +kernel\n"
        )
        .into(),
        env: environment(&scratch),
        scratch,
        ..probe.clone()
    };
    [probe, sum]
}

#[track_caller]
fn rejects(original: &ExecSpec, change: impl FnOnce(&mut ExecSpec)) {
    let mut spec = original.clone();
    change(&mut spec);
    for mode in [HomeUiSupport::Full, HomeUiSupport::ImeUnavailable] {
        assert!(validate_fixed(&spec, &environment(&spec.scratch), mode).is_err());
    }
}

#[test]
fn accepts_the_version_probe_and_single_threaded_sum() {
    for spec in requests() {
        for mode in [HomeUiSupport::Full, HomeUiSupport::ImeUnavailable] {
            validate_fixed(&spec, &environment(&spec.scratch), mode).unwrap();
        }
    }
}

#[test]
fn startup_probe_accepts_only_the_fixed_init_sum_with_full_protection() {
    let [_, mut sum] = requests();
    sum.stdin =
        "import Init\nexample : (List.range 2000).foldl (· + ·) 0 = 1999000 := by decide +kernel\n"
            .into();
    let env = environment(&sum.scratch);
    validate_fixed(&sum, &env, HomeUiSupport::Full).unwrap();
    assert!(validate_fixed(&sum, &env, HomeUiSupport::ImeUnavailable).is_err());
    rejects(&sum, |s| s.args[1] = "2".into());
    rejects(&sum, |s| s.stdin.push(b'\n'));
    rejects(&sum, |s| s.stdin.extend_from_slice(b"#check Nat\n"));
}

#[test]
fn arguments_and_stdin_must_match_the_same_request_exactly() {
    let [probe, sum] = requests();
    rejects(&probe, |s| s.args.clear());
    rejects(&probe, |s| s.args[0] = "--help".into());
    rejects(&probe, |s| s.stdin.clone_from(&sum.stdin));
    rejects(&sum, |s| s.args[0] = "--threads".into());
    rejects(&sum, |s| s.args[1] = "2".into());
    rejects(&sum, |s| s.args.swap(0, 2));
    rejects(&sum, |s| s.args[2] = "Example.lean".into());
    rejects(&sum, |s| s.stdin.clear());
    rejects(&sum, |s| {
        s.stdin = b"example : True := by trivial\n".to_vec()
    });
    rejects(&sum, |s| s.stdin.push(b'\n'));
    for spec in [&probe, &sum] {
        rejects(spec, |s| s.args.push("Example.lean".into()));
        rejects(spec, |s| s.outputs.push("Example.olean".into()));
    }
}

#[test]
fn requires_the_exact_base_environment_for_this_scratch_directory() {
    for spec in requests() {
        rejects(&spec, |s| {
            s.env.insert("LEAN_PATH".into(), r"C:\Library".into());
        });
        rejects(&spec, |s| {
            s.env.remove(std::ffi::OsStr::new("TMP"));
        });
        rejects(&spec, |s| {
            s.env.insert("SystemRoot".into(), r"D:\Windows".into());
        });
        rejects(&spec, |s| s.scratch = r"C:\Temp\other".into());
    }
}

#[test]
fn requires_one_toolchain_root_and_its_own_lean_executable() {
    for spec in requests() {
        rejects(&spec, |s| s.program.set_file_name("lake.exe"));
        rejects(&spec, |s| s.program = s.read_only[0].join("lean.exe"));
        rejects(&spec, |s| s.program = r"D:\Lean\bin\lean.exe".into());
        rejects(&spec, |s| s.read_only.clear());
        rejects(&spec, |s| s.read_only.push(r"C:\Library".into()));
        rejects(&spec, |s| s.read_only[0] = r"C:\Lean Kits".into());
        rejects(&spec, |s| {
            s.read_only[0] = "Lean".into();
            s.program = s.read_only[0].join("bin").join("lean.exe");
        });
    }
}

#[test]
fn scratch_must_be_absolute_and_separate_even_with_matching_temp_variables() {
    for spec in requests() {
        for path in [
            r"relative\probe",
            r"C:\Lean Kits",
            r"C:\Lean Kits\4.36.0",
            r"C:\Lean Kits\4.36.0\probe",
            r"C:\lean kits\4.36.0\probe",
        ] {
            rejects(&spec, |s| {
                s.scratch = path.into();
                s.env = environment(&s.scratch);
            });
        }
    }
}

#[test]
fn each_request_requires_its_own_worker_limits() {
    let [probe, sum] = requests();
    for (spec, other, memory) in [(&probe, &sum, 1024 * MIB), (&sum, &probe, 4096 * MIB)] {
        let mut limits = Limits::new(memory, Duration::from_secs(60));
        limits.max_file_bytes = 64 * MIB;
        limits.watchdog.pressure = None;
        validate_limits(spec, &limits).unwrap();
        assert!(validate_limits(other, &limits).is_err());

        let reject = |change: fn(&mut Limits)| {
            let mut changed = limits.clone();
            change(&mut changed);
            assert!(validate_limits(spec, &changed).is_err(), "{changed:?}");
        };
        reject(|l| l.memory_bytes += MIB);
        reject(|l| l.swap_bytes = MIB);
        reject(|l| l.max_processes += 1);
        reject(|l| l.max_file_bytes += MIB);
        reject(|l| l.scratch_bytes += MIB);
        reject(|l| l.wall_time += Duration::from_secs(1));
        reject(|l| l.max_stream_bytes += 1);
        reject(|l| l.watchdog.interval += Duration::from_millis(1));
    }
}
