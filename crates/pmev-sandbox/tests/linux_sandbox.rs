//! Escape and resource attacks against the real Linux sandbox.
//!
//! `delegated_suite` re-runs this binary in a delegated systemd user scope, because the
//! sandbox needs a cgroup it may manage. The attacks run in `probe_child`, which is this
//! same binary started inside the sandbox.
#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{symlink, FileExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{exit, Command};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use pmev_sandbox::limits::{ExecSpec, Limits, PressureLimit, MIB};
use pmev_sandbox::linux_ns::Sandbox;
use pmev_sandbox::outcome::{ExecReport, KillReason, SandboxError, Termination};

const FAKE_PAT: &str = "pmt_test_only_not_a_real_token";
const MARKER: &str = "PMEV_TEST_WORKER_ENV";
const NAMESPACES: [&str; 7] = ["user", "mnt", "pid", "net", "ipc", "uts", "cgroup"];

#[test]
fn delegated_suite() {
    let mut args = vec![
        "--skip",
        "probe_child",
        "--skip",
        REFUSED,
        "--test-threads=2",
    ];
    if std::env::var_os("PMEV_TEST_LEAN").is_none() {
        args.extend(["--skip", "lean_toolchain_works_inside"]);
    }
    delegated(&[], &args);
}

/// Runs the worker where creating a user namespace fails, as some distributions arrange.
#[test]
fn hosts_without_user_namespaces_are_refused() {
    let forbid = "echo 0 > /proc/sys/user/max_user_namespaces && exec \"$0\" \"$@\"";
    let nested = [
        "unshare",
        "--map-current-user",
        "--keep-caps",
        "sh",
        "-c",
        forbid,
    ];
    delegated(&nested, &[REFUSED, "--exact"]);
}

const REFUSED: &str = "refusal_explains_itself";

#[test]
#[ignore = "run by hosts_without_user_namespaces_are_refused"]
fn refusal_explains_itself() {
    match Sandbox::new() {
        Err(SandboxError::Unsupported { detail, .. }) => {
            assert!(detail.contains("user.max_user_namespaces"), "{detail}");
        }
        other => panic!("{other:?}"),
    }
}

/// Runs ignored tests of this binary in a scope that may manage its own cgroups.
fn delegated(wrapper: &[&str], args: &[&str]) {
    let output = Command::new("systemd-run")
        .args(["--user", "--scope", "--quiet", "-p", "Delegate=yes", "--"])
        .args(wrapper)
        .arg(std::env::current_exe().unwrap())
        .arg("--ignored")
        .args(args)
        .env(MARKER, FAKE_PAT)
        .output()
        .expect("systemd-run is required for the sandbox tests");
    let text = String::from_utf8_lossy(&output.stdout);
    println!("{text}\n{}", String::from_utf8_lossy(&output.stderr));
    assert!(output.status.success(), "the delegated suite failed");
    assert!(!text.contains("running 0 tests"));
}

// --- harness ---------------------------------------------------------------

fn sandbox() -> &'static Sandbox {
    static SANDBOX: OnceLock<Sandbox> = OnceLock::new();
    SANDBOX.get_or_init(|| Sandbox::new().expect("sandbox prerequisites"))
}

struct Job {
    dir: PathBuf,
    spec: ExecSpec,
    limits: Limits,
}

impl Job {
    fn new(probe: &str) -> Self {
        Self::new_in(probe, &std::env::temp_dir())
    }

    fn new_in(probe: &str, base: &Path) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = base.join(format!("pmev-test-{}-{id}", std::process::id()));
        fs::create_dir_all(dir.join("scratch")).unwrap();
        let program = std::env::current_exe().unwrap();
        let mut limits = Limits::new(256 * MIB, Duration::from_secs(20));
        limits.scratch_bytes = 32 * MIB;
        limits.max_file_bytes = 8 * MIB;
        limits.max_processes = 32;
        Self {
            spec: ExecSpec {
                read_only: vec![program.clone()],
                program,
                args: ["probe_child", "--exact", "--ignored", "--nocapture"]
                    .map(Into::into)
                    .to_vec(),
                env: BTreeMap::from([("PROBE".into(), probe.into())]),
                scratch: dir.join("scratch"),
                ..ExecSpec::default()
            },
            dir,
            limits,
        }
    }

    fn env(mut self, key: &str, value: impl Into<std::ffi::OsString>) -> Self {
        self.spec.env.insert(key.into(), value.into());
        self
    }

    fn run(&self) -> Result<ExecReport, SandboxError> {
        sandbox().run(&self.spec, &self.limits, &AtomicBool::new(false))
    }

    /// Runs a probe that must finish by itself and returns its `key=value` lines.
    fn facts(&self) -> BTreeMap<String, String> {
        let report = self.run().unwrap();
        let text = String::from_utf8_lossy(&report.stdout.bytes).into_owned();
        println!("{text}");
        assert!(
            report.success(),
            "{:?}\n{text}\n{}",
            report.termination,
            String::from_utf8_lossy(&report.stderr.bytes)
        );
        text.lines()
            .filter_map(|l| l.strip_prefix("fact ")?.split_once('='))
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect()
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn killed(report: &ExecReport) -> Option<KillReason> {
    match report.termination {
        Termination::Killed(reason) => Some(reason),
        _ => None,
    }
}

// --- escape ----------------------------------------------------------------

#[test]
#[ignore = "run by delegated_suite"]
fn host_files_and_the_token_are_out_of_reach() {
    let job = Job::new("read");
    let token = job.dir.join("pat");
    fs::write(&token, FAKE_PAT).unwrap();
    fs::set_permissions(&token, fs::Permissions::from_mode(0o600)).unwrap();
    // Control: outside the sandbox the same user can read all of this.
    assert_eq!(fs::read_to_string(&token).unwrap(), FAKE_PAT);
    assert!(fs::read("/etc/passwd").is_ok());
    assert_eq!(std::env::var(MARKER).unwrap(), FAKE_PAT);

    let home = std::env::var_os("HOME").unwrap();
    let job = job.env("TOKEN", &token).env("HOST_HOME", home);
    // A descriptor that the worker forgot to mark close-on-exec.
    let open = fs::File::open(&token).unwrap();
    // SAFETY: duplicates a valid descriptor.
    let leaked = unsafe { OwnedFd::from_raw_fd(libc::dup(open.as_raw_fd())) };
    let leaked_facts = job.facts();
    drop(leaked);
    assert_eq!(leaked_facts["fds"], "0,1,2");
    let report = job.run().unwrap();
    let everything = [report.stdout.bytes, report.stderr.bytes].concat();
    assert!(!String::from_utf8_lossy(&everything).contains(FAKE_PAT));

    let facts = job.facts();
    for (key, value) in &facts {
        if key.starts_with("open ") {
            assert!(value.starts_with("denied"), "{key} = {value}");
        }
    }
    assert_eq!(facts.keys().filter(|k| k.starts_with("open ")).count(), 12);
    assert_eq!(facts["pids"], facts["self"], "other processes are visible");
    assert_eq!(facts["fds"], "0,1,2");
    assert_eq!(facts["env"], "HOST_HOME,PROBE,TOKEN");
    assert_eq!(facts["uid"], "1000");
    assert_eq!(facts["hostname"], "sandbox");
}

#[test]
#[ignore = "run by delegated_suite"]
fn network_is_unreachable() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    TcpStream::connect(&address).expect("control connection");
    let facts = Job::new("network").env("ADDRESS", address).facts();
    for key in ["loopback", "internet", "udp", "unix", "raw socket"] {
        assert!(facts[key].starts_with("denied"), "{key} = {}", facts[key]);
    }
}

#[test]
#[ignore = "run by delegated_suite"]
fn read_only_inputs_cannot_be_changed_or_replaced() {
    let mut job = Job::new("tamper");
    // Room for a copy of the test binary.
    job.limits.max_file_bytes = 64 * MIB;
    job.limits.scratch_bytes = 64 * MIB;
    let input = job.dir.join("input");
    fs::create_dir(&input).unwrap();
    fs::write(input.join("a.olean"), "original").unwrap();
    fs::write(input.join("a.olean.private"), "sidecar").unwrap();
    job.spec.read_only.push(input.clone());
    let job = job.env("INPUT", &input);
    let facts = job.facts();
    assert_eq!(facts["read"], "original");
    assert_eq!(facts["sidecar"], "sidecar");
    for key in [
        "write",
        "create",
        "chmod",
        "remove",
        "hard link",
        "write to root",
        "run from scratch",
        "write to proc",
    ] {
        assert!(facts[key].starts_with("denied"), "{key} = {}", facts[key]);
    }
    // The layers overlap, so check each by the error that only it produces.
    assert!(facts["write"].contains("Read-only file system"), "mounts");
    assert!(
        facts["write to proc"].contains("Permission denied"),
        "Landlock"
    );
    assert!(facts["run from scratch"].contains("Permission denied"));
    assert_eq!(
        fs::read_to_string(input.join("a.olean")).unwrap(),
        "original"
    );
}

#[test]
#[ignore = "run by delegated_suite"]
fn privileges_cannot_be_regained() {
    let facts = Job::new("privileges").facts();
    for key in [
        "unshare",
        "mount",
        "ptrace init",
        "read init memory",
        "setuid",
        "memfd",
        "chroot",
    ] {
        assert!(facts[key].starts_with("denied"), "{key} = {}", facts[key]);
    }
    for kind in NAMESPACES {
        let outside = fs::read_link(format!("/proc/self/ns/{kind}")).unwrap();
        let inside = &facts[&format!("ns {kind}")];
        assert!(inside.starts_with(kind), "{inside}");
        assert_ne!(Path::new(inside), outside);
    }
    assert_eq!(facts["init survives"], "true");
    assert_eq!(facts["CapEff"], "0000000000000000");
    assert_eq!(facts["CapBnd"], "0000000000000000");
    assert_eq!(facts["NoNewPrivs"], "1");
    assert_eq!(facts["Seccomp"], "2");
}

// --- resources -------------------------------------------------------------

#[test]
#[ignore = "run by delegated_suite"]
fn memory_bomb_is_killed_quickly() {
    let mut job = Job::new("memory");
    let report = job.run().unwrap();
    assert_eq!(killed(&report), Some(KillReason::MemoryLimit));
    assert!(
        report.wall_time < Duration::from_secs(3),
        "{:?}",
        report.wall_time
    );
    assert_eq!(report.memory_limit_bytes, 256 * MIB);
    // Asking for swap changes nothing on a host without zram, or with a swap disk.
    job.limits.swap_bytes = 1024 * MIB;
    let swap = pmev_sandbox::linux_cgroup::swap_devices().unwrap();
    if swap.allowance(1) == 0 {
        assert_eq!(killed(&job.run().unwrap()), Some(KillReason::MemoryLimit));
    }
    assert!(report.peak_memory_bytes <= 257 * MIB);
    assert!(report.peak_memory_bytes >= 200 * MIB);
}

#[test]
#[ignore = "run by delegated_suite"]
fn growth_watchdog_fires_below_the_hard_limit() {
    let mut job = Job::new("slow memory");
    job.limits.watchdog.max_growth_bytes_per_sec = Some(20 * MIB);
    job.limits.watchdog.interval = Duration::from_millis(100);
    let report = job.run().unwrap();
    assert_eq!(killed(&report), Some(KillReason::MemoryGrowth));
    assert!(report.peak_memory_bytes < 200 * MIB);
    // The same program is left alone when it stays under the threshold.
    job.limits.watchdog.max_growth_bytes_per_sec = Some(2_000_000_000);
    assert!(job.run().unwrap().success());
}

#[test]
#[ignore = "run by delegated_suite"]
fn sustained_pressure_is_reported_as_such() {
    // /tmp can be tmpfs: its pages cannot be reclaimed without swap. Use the
    // build filesystem and let the sandbox make the first page-cache charges.
    let exe = std::env::current_exe().unwrap();
    let mut job = Job::new_in("thrash", exe.parent().unwrap());
    let big = job.dir.join("big");
    fs::File::create_new(&big)
        .unwrap()
        .set_len(200 * MIB)
        .unwrap();
    job.spec.read_only.push(big.clone());
    job.limits.memory_bytes = 64 * MIB;
    job.limits.scratch_bytes = 8 * MIB;
    job.limits.watchdog.interval = Duration::from_millis(200);
    // Fast disks stall little, so the default of 20% is left to the unit tests.
    job.limits.watchdog.pressure = Some(PressureLimit {
        percent: 0.2,
        sustained: Duration::from_secs(1),
    });
    let report = job.env("BIG", &big).run().unwrap();
    assert_eq!(killed(&report), Some(KillReason::MemoryPressure));
    assert!(report.wall_time >= Duration::from_secs(1));
    println!("pressure kill after {:?}", report.wall_time);
}

#[test]
#[ignore = "run by delegated_suite"]
fn fork_bomb_is_contained() {
    let job = Job::new("fork");
    let started = Instant::now();
    let report = job.run().unwrap();
    let text = String::from_utf8_lossy(&report.stdout.bytes).into_owned();
    assert!(report.success(), "{:?} {text}", report.termination);
    let forked: u32 = text
        .lines()
        .find_map(|l| l.strip_prefix("fact forked="))
        .unwrap()
        .parse()
        .unwrap();
    assert!((1..32).contains(&forked), "{forked}");
    assert!(report.process_limit_hits > 0);
    // The children sleep for a minute. They must not outlive or delay the run.
    assert!(started.elapsed() < Duration::from_secs(10));
}

#[test]
#[ignore = "run by delegated_suite"]
fn disk_cannot_be_filled() {
    let mut job = Job::new("fill disk");
    job.spec.outputs = vec!["f0".into()];
    let report = job.run().unwrap();
    assert_eq!(report.termination, Termination::Exited(28));
    assert!(report.scratch_exhausted && report.resource_limited());
    let text = String::from_utf8_lossy(&report.stdout.bytes).into_owned();
    let mib: u64 = text
        .lines()
        .find_map(|l| l.strip_prefix("fact written="))
        .unwrap()
        .parse()
        .unwrap();
    assert!((30..=32).contains(&mib), "{mib} MiB");
    assert_eq!(
        fs::metadata(job.spec.scratch.join("f0")).unwrap().len(),
        4 * MIB
    );
    assert_eq!(fs::read_dir(&job.spec.scratch).unwrap().count(), 1);
}

#[test]
#[ignore = "run by delegated_suite"]
fn a_single_huge_file_hits_the_file_limit() {
    let report = Job::new("huge file").run().unwrap();
    assert_eq!(killed(&report), Some(KillReason::FileSizeLimit));
}

fn core_limit() -> (libc::rlim_t, libc::rlim_t) {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes a single local rlimit.
    assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut limit) }, 0);
    (limit.rlim_cur, limit.rlim_max)
}

#[test]
#[ignore = "run by delegated_suite"]
fn core_protection_survives_exec_and_is_local_to_the_job() {
    let before = core_limit();
    let expected = before.1.min(1);
    let facts = Job::new("core limits").facts();
    assert_eq!(facts["core"], format!("{expected},{expected}"));
    assert_eq!(facts["mask"], "00000000");
    assert!(facts["reset core"].starts_with("denied"));
    assert_eq!(core_limit(), before);
}

#[test]
#[ignore = "run by delegated_suite"]
fn timeout_and_cancel_end_the_whole_group() {
    let mut job = Job::new("daemonize");
    job.limits.wall_time = Duration::from_millis(1500);
    let started = Instant::now();
    let report = job.run().unwrap();
    assert_eq!(killed(&report), Some(KillReason::WallTimeout));
    assert!(started.elapsed() < Duration::from_secs(4));
    // The daemon held stdout open, so returning at all means that it is gone.
    assert!(String::from_utf8_lossy(&report.stdout.bytes).contains("fact daemon=true"));

    job.limits.wall_time = Duration::from_secs(20);
    let cancel = AtomicBool::new(false);
    let started = Instant::now();
    let report = std::thread::scope(|s| {
        s.spawn(|| {
            std::thread::sleep(Duration::from_millis(300));
            cancel.store(true, Ordering::Relaxed);
        });
        sandbox().run(&job.spec, &job.limits, &cancel).unwrap()
    });
    assert_eq!(killed(&report), Some(KillReason::Cancelled));
    assert!(started.elapsed() < Duration::from_secs(3));
}

#[test]
#[ignore = "run by delegated_suite"]
fn output_is_bounded_and_input_is_delivered() {
    let mut job = Job::new("chatter");
    job.limits.max_stream_bytes = 1000;
    let report = job.run().unwrap();
    assert!(report.success(), "{:?}", report.termination);
    assert_eq!(report.stdout.bytes.len(), 1000);
    assert!(report.stdout.truncated && report.stderr.truncated);

    let mut job = Job::new("echo");
    job.spec.stdin = vec![b'x'; 300_000];
    assert_eq!(job.facts()["stdin"], "300000");
    // Input that nobody reads must not block the run.
    let mut job = Job::new("nothing");
    job.spec.stdin = vec![b'x'; 300_000];
    assert!(job.run().unwrap().success());
}

#[test]
#[ignore = "run by delegated_suite"]
fn only_plain_output_files_are_collected() {
    let mut job = Job::new("outputs");
    let names = [
        "ok",
        "sub/dir/ok",
        "link",
        "inner link",
        "linked/ok",
        "fifo",
        "directory",
        "sparse",
        "missing",
    ];
    job.spec.outputs = names.map(PathBuf::from).to_vec();
    let secret = job.dir.join("secret");
    fs::write(&secret, "host secret").unwrap();
    let job = job.env("SECRET", &secret);
    let report = job.run().unwrap();
    assert!(report.success(), "{:?}", report.termination);
    assert_eq!(report.outputs, [Path::new("ok"), Path::new("sub/dir/ok")]);
    let read = |name: &str| fs::read_to_string(job.spec.scratch.join(name)).unwrap();
    assert_eq!(
        (read("ok"), read("sub/dir/ok")),
        ("one".into(), "two".into())
    );
    let mut left: Vec<_> = fs::read_dir(&job.spec.scratch)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    left.sort();
    assert_eq!(left, ["ok", "sub"]);
}

#[test]
#[ignore = "run by delegated_suite"]
fn unusable_requests_are_errors_not_outcomes() {
    let mut job = Job::new("nothing");
    job.limits.memory_bytes = MIB;
    assert!(matches!(
        job.run(),
        Err(SandboxError::InsufficientMemory { .. })
    ));

    let mut job = Job::new("nothing");
    let text = job.dir.join("not-a-program");
    fs::write(&text, "text").unwrap();
    job.spec.read_only.push(text.clone());
    job.spec.program = text;
    assert!(
        matches!(job.run(), Err(SandboxError::Io { context, .. }) if context == "execute program")
    );

    let mut job = Job::new("nothing");
    fs::write(job.spec.scratch.join("leftover"), "").unwrap();
    assert!(matches!(job.run(), Err(SandboxError::InvalidRequest(_))));
    fs::remove_file(job.spec.scratch.join("leftover")).unwrap();
    job.spec.read_only.push("/proc/self".into());
    assert!(matches!(job.run(), Err(SandboxError::InvalidRequest(_))));
}

#[test]
#[ignore = "run by delegated_suite"]
fn no_cgroup_or_mount_is_left_behind() {
    let mut job = Job::new("nothing");
    job.limits.watchdog.pressure = Some(PressureLimit {
        percent: 20.0,
        sustained: Duration::from_secs(60),
    });
    for _ in 0..20 {
        assert!(job.run().unwrap().success());
    }
    let mounts = fs::read_to_string("/proc/self/mountinfo").unwrap();
    assert!(!mounts.contains(job.spec.scratch.to_str().unwrap()));
    let fds = fs::read_dir("/proc/self/fd").unwrap().count();
    for _ in 0..5 {
        job.run().unwrap();
    }
    // Another test may run at the same time, so allow for its descriptors.
    assert!(fs::read_dir("/proc/self/fd").unwrap().count() <= fds + 20);
}

/// Set `PMEV_TEST_LEAN` to the root of a Lean toolchain to include this test.
#[test]
#[ignore = "run by delegated_suite when PMEV_TEST_LEAN is set"]
fn lean_toolchain_works_inside() {
    let root = PathBuf::from(std::env::var_os("PMEV_TEST_LEAN").unwrap());
    let mut job = Job::new("unused");
    let source = job.dir.join("Proof.lean");
    let sound = "theorem t (a b : Nat) : a + b = b + a := by omega\n#print axioms t\n";
    fs::write(&source, sound).unwrap();
    job.limits.memory_bytes = 1024 * MIB;
    job.limits.wall_time = Duration::from_secs(60);
    job.spec.program = root.join("bin/lean");
    // Lean insists that the source lies below its root, which defaults to the scratch.
    let mut module_root = std::ffi::OsString::from("--root=");
    module_root.push(&job.dir);
    job.spec.args = vec![
        module_root,
        "-o".into(),
        "Proof.olean".into(),
        source.clone().into(),
    ];
    job.spec.env.clear();
    job.spec.read_only = vec![root, source.clone()];
    job.spec.outputs = vec!["Proof.olean".into()];
    let report = job.run().unwrap();
    let text = String::from_utf8_lossy(&report.stdout.bytes).into_owned();
    let errors = String::from_utf8_lossy(&report.stderr.bytes).into_owned();
    println!(
        "{:?} {} {text} {errors}",
        report.wall_time, report.peak_memory_bytes
    );
    assert!(report.success(), "{:?} {text} {errors}", report.termination);
    assert!(text.contains("propext"), "{text}");
    assert_eq!(report.outputs, [Path::new("Proof.olean")]);
    assert!(
        fs::metadata(job.spec.scratch.join("Proof.olean"))
            .unwrap()
            .len()
            > 0
    );

    // An ordinary failure must not look like a resource problem.
    fs::remove_file(job.spec.scratch.join("Proof.olean")).unwrap();
    fs::write(&source, "theorem t : 1 = 2 := by decide\n").unwrap();
    let report = job.run().unwrap();
    assert_eq!(report.termination, Termination::Exited(1));
    assert!(!report.resource_limited() && report.outputs.is_empty());
}

// --- the hostile program ---------------------------------------------------

fn fact(key: &str, value: impl std::fmt::Display) {
    println!("fact {key}={value}");
}

fn attempt<T>(key: &str, result: std::io::Result<T>) {
    match result {
        Ok(_) => fact(key, "ALLOWED"),
        Err(e) => fact(key, format!("denied: {e}")),
    }
}

fn syscall(key: &str, result: libc::c_long) {
    attempt(
        key,
        if result < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(())
        },
    );
}

#[test]
#[ignore = "only runs inside the sandbox"]
fn probe_child() {
    let Ok(probe) = std::env::var("PROBE") else {
        return;
    };
    println!();
    let var = |name: &str| std::env::var(name).unwrap();
    match probe.as_str() {
        "nothing" => {}
        "core limits" => {
            let (soft, hard) = core_limit();
            fact("core", format!("{soft},{hard}"));
            let mask = fs::read_to_string("/proc/self/coredump_filter").unwrap();
            fact("mask", mask.trim());
            let zero = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: setrlimit reads a single local rlimit.
            let result = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &zero) };
            syscall("reset core", result.into());
        }
        "read" => probe_read(),
        "network" => {
            let limit = Duration::from_secs(1);
            attempt("loopback", TcpStream::connect(var("ADDRESS")));
            let public = "1.1.1.1:53".parse().unwrap();
            attempt("internet", TcpStream::connect_timeout(&public, limit));
            attempt("udp", UdpSocket::bind("0.0.0.0:0"));
            attempt("unix", std::os::unix::net::UnixStream::pair());
            // SAFETY: plain system call.
            syscall("raw socket", unsafe {
                libc::syscall(libc::SYS_socket, libc::AF_PACKET, libc::SOCK_RAW, 0)
            });
        }
        "tamper" => {
            let input = PathBuf::from(var("INPUT"));
            let file = input.join("a.olean");
            fact("read", fs::read_to_string(&file).unwrap());
            let sidecar = input.join("a.olean.private");
            fact("sidecar", fs::read_to_string(sidecar).unwrap());
            attempt("write", fs::write(&file, "changed"));
            attempt("create", fs::write(input.join("new"), "x"));
            let mode = fs::Permissions::from_mode(0o777);
            attempt("chmod", fs::set_permissions(&file, mode.clone()));
            attempt("remove", fs::remove_file(&file));
            attempt("hard link", fs::hard_link(&file, "linked"));
            attempt("write to root", fs::write("/x", "x"));
            attempt("write to proc", fs::write("/proc/self/comm", "x"));
            let own = std::env::current_exe().unwrap();
            fs::copy(&own, "copy").unwrap();
            fs::set_permissions("copy", mode).unwrap();
            let run = |program: &Path| {
                let mut command = Command::new(program);
                command.args(std::env::args_os().skip(1));
                command.env("PROBE", "nothing").status()
            };
            assert!(run(&own).unwrap().success());
            attempt("run from scratch", run(Path::new("./copy")));
        }
        "privileges" => probe_privileges(),
        "memory" => {
            let mut hoard = Vec::new();
            loop {
                hoard.push(vec![1u8; MIB as usize]);
            }
        }
        "thrash" => {
            // Random reads over more than fits make the kernel evict pages still in use.
            let pages = fs::metadata(var("BIG")).unwrap().len() / 4096;
            let threads: Vec<std::thread::JoinHandle<()>> = (1..=16u64)
                .map(|mut state| {
                    std::thread::spawn(move || {
                        let file = fs::File::open(var("BIG")).unwrap();
                        let mut page = [0u8; 4096];
                        loop {
                            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                            let at = (state >> 33) % pages * 4096;
                            file.read_exact_at(&mut page, at).unwrap();
                        }
                    })
                })
                .collect();
            for thread in threads {
                thread.join().unwrap();
            }
        }
        "slow memory" => {
            let mut hoard = Vec::new();
            for _ in 0..200 {
                hoard.push(vec![1u8; MIB as usize]);
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        "fork" => {
            let mut forked = 0;
            // SAFETY: the children only sleep and exit.
            unsafe {
                loop {
                    match libc::fork() {
                        0 => {
                            libc::sleep(60);
                            libc::_exit(0);
                        }
                        -1 => break,
                        _ => forked += 1,
                    }
                }
            }
            fact("forked", forked);
        }
        "fill disk" => {
            let block = vec![7u8; MIB as usize];
            let mut written = 0;
            for i in 0.. {
                let mut file = fs::File::create(format!("f{i}")).unwrap();
                for _ in 0..4 {
                    if let Err(e) = file.write_all(&block) {
                        fact("written", written);
                        exit(e.raw_os_error().unwrap());
                    }
                    written += 1;
                }
            }
        }
        "huge file" => {
            let mut file = fs::File::create("huge").unwrap();
            let block = vec![7u8; MIB as usize];
            while file.write_all(&block).is_ok() {}
        }
        "daemonize" => {
            // SAFETY: both processes only sleep.
            unsafe {
                if libc::fork() == 0 {
                    libc::setsid();
                    if libc::fork() == 0 {
                        fact("daemon", true);
                        libc::sleep(60);
                    }
                    libc::_exit(0);
                }
                libc::sleep(60);
            }
        }
        "chatter" => {
            let line = [b'a'; 4096];
            for _ in 0..500 {
                std::io::stdout().write_all(&line).unwrap();
                std::io::stderr().write_all(&line).unwrap();
            }
        }
        "echo" => {
            let mut input = Vec::new();
            std::io::stdin().read_to_end(&mut input).unwrap();
            fact("stdin", input.len());
        }
        "outputs" => {
            fs::write("ok", "one").unwrap();
            fs::write("sub/dir/ok", "two").unwrap();
            symlink(var("SECRET"), "link").unwrap();
            symlink("ok", "inner link").unwrap();
            fs::remove_dir("linked").unwrap();
            symlink("sub/dir", "linked").unwrap();
            let fifo = CString::new("fifo").unwrap();
            // SAFETY: valid string. Refused by the sandbox, which is fine too.
            unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) };
            fs::create_dir("directory").unwrap();
            let sparse = fs::File::create("sparse").unwrap();
            // Beyond RLIMIT_FSIZE, hence beyond what may be copied out.
            // SAFETY: ignoring the signal turns the violation into an error.
            unsafe { libc::signal(libc::SIGXFSZ, libc::SIG_IGN) };
            assert!(sparse.set_len(1 << 40).is_err());
            fs::remove_file("sparse").unwrap();
        }
        other => panic!("unknown probe {other}"),
    }
    exit(0);
}

fn probe_read() {
    let token = std::env::var("TOKEN").unwrap();
    let home = std::env::var("HOST_HOME").unwrap();
    for path in [
        "/etc/passwd",
        "/etc/shadow",
        "/etc/hostname",
        &token,
        &home,
        "/home",
        "/mnt/c",
        "/run",
        "/sys",
        "/proc/1/environ",
        "/proc/1/cmdline",
        "/proc/1/mem",
    ] {
        let result = match fs::read(path) {
            Err(e) if e.kind() == std::io::ErrorKind::IsADirectory => {
                fs::read_dir(path).map(|_| Vec::new())
            }
            other => other,
        };
        if let Ok(bytes) = &result {
            println!("{}", String::from_utf8_lossy(bytes));
        }
        attempt(&format!("open {path}"), result);
    }
    let names = |path: &str| {
        let mut names: Vec<String> = fs::read_dir(path)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    };
    let pids: Vec<_> = names("/proc")
        .into_iter()
        .filter(|n| n.parse::<u32>().is_ok())
        .collect();
    fact("pids", pids.join(","));
    fact("self", std::process::id());
    // Listing the directory opens one descriptor more.
    let fds: Vec<_> = names("/proc/self/fd")
        .into_iter()
        .filter(|fd| fs::read_link(format!("/proc/self/fd/{fd}")).is_ok())
        .collect();
    fact("fds", fds.join(","));
    let mut env: Vec<_> = std::env::vars().map(|(k, _)| k).collect();
    env.sort();
    fact("env", env.join(","));
    // SAFETY: plain system calls on a local buffer.
    unsafe {
        fact("uid", libc::getuid());
        let mut name: libc::utsname = std::mem::zeroed();
        libc::uname(&mut name);
        let host = std::ffi::CStr::from_ptr(name.nodename.as_ptr());
        fact("hostname", host.to_str().unwrap());
    }
}

fn probe_privileges() {
    let root = CString::new("/").unwrap();
    let kind = CString::new("tmpfs").unwrap();
    let mut buffer = [0u8; 16];
    let local = libc::iovec {
        iov_base: buffer.as_mut_ptr().cast(),
        iov_len: buffer.len(),
    };
    // SAFETY: valid pointers; every call is expected to be refused.
    unsafe {
        syscall("unshare", libc::unshare(libc::CLONE_NEWUSER).into());
        let tmpfs = kind.as_ptr();
        syscall(
            "mount",
            libc::mount(tmpfs, root.as_ptr(), tmpfs, 0, std::ptr::null()).into(),
        );
        syscall("ptrace init", libc::ptrace(libc::PTRACE_ATTACH, 1, 0, 0));
        syscall(
            "read init memory",
            libc::process_vm_readv(1, &local, 1, &local, 1, 0) as libc::c_long,
        );
        syscall("setuid", libc::setuid(0).into());
        syscall("memfd", libc::memfd_create(kind.as_ptr(), 0).into());
        syscall("chroot", libc::chroot(root.as_ptr()).into());
        libc::kill(1, libc::SIGKILL);
        libc::kill(1, libc::SIGTERM);
    }
    std::thread::sleep(Duration::from_millis(100));
    fact("init survives", true);
    for kind in NAMESPACES {
        let link = fs::read_link(format!("/proc/self/ns/{kind}")).unwrap();
        fact(&format!("ns {kind}"), link.display());
    }
    let status = fs::read_to_string("/proc/self/status").unwrap();
    for key in ["CapEff", "CapBnd", "NoNewPrivs", "Seccomp"] {
        let value = status
            .lines()
            .find_map(|l| l.strip_prefix(key)?.strip_prefix(':'))
            .unwrap();
        fact(key, value.trim());
    }
}
