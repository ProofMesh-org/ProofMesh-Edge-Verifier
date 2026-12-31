//! Exercise the actual signal handler, runner and process exit in a delegated Linux scope.
#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, UNIX_EPOCH};

use pmev_contract::edge_v2::*;
use pmev_contract::pm_v1::DRAFT_CAPABILITY;
use rustix::process::{kill_process, Pid, Signal};

#[path = "shutdown_late_claim/withdraw.rs"]
mod withdraw;

const TOOLCHAIN: &str = "leanprover/lean4:v4.36.0";
const TEST_TOKEN: &str = "local-test";
const EXIT_LIMIT: Duration = Duration::from_secs(2);

struct Worker(Child);

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

const SLOTS: u16 = 8;

fn accept(center: &TcpListener, worker: &mut Worker, deadline: Instant) -> Option<TcpStream> {
    loop {
        assert!(Instant::now() < deadline, "worker timed out");
        match center.accept() {
            Ok((stream, _)) => return Some(stream),
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                if let Some(status) = worker.0.try_wait().unwrap() {
                    assert!(status.success(), "worker exited with {status}");
                    assert_eq!(center.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
                    return None;
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(e) => panic!("{e}"),
        }
    }
}

fn spawn(root: &Path, center: &TcpListener, stderr: Stdio) -> Worker {
    // Only the version probe should ever run. Use the normal sandbox and toolchain checks.
    let tool = root.join("toolchain");
    fs::create_dir_all(tool.join("bin")).unwrap();
    let source = root.join("probe.c");
    fs::write(
        &source,
        r#"
#include <stdio.h>
#include <string.h>
int main(int argc, char **argv) {
    if (argc != 2 || strcmp(argv[1], "--version")) return 1;
    puts("Lean (version 4.36.0, test)");
    return 0;
}
"#,
    )
    .unwrap();
    assert!(Command::new("cc")
        .arg(source)
        .arg("-o")
        .arg(tool.join("bin/lean"))
        .status()
        .unwrap()
        .success());
    let config = root.join("config.json");
    fs::write(
        &config,
        serde_json::json!({
            "server_url": format!("http://{}", center.local_addr().unwrap()),
            "toolchains": { (TOOLCHAIN): tool },
            "slots": SLOTS, "cache_max_gb": 1, "disk_reserve_gb": 0,
            "yield": {"when_active": false, "pause_on_battery": false, "min_battery_percent": 0}
        })
        .to_string(),
    )
    .unwrap();
    // --scope execs the worker in place, so SIGTERM goes to the worker PID.
    Worker(
        Command::new("systemd-run")
            .args(["--user", "--scope", "--quiet", "-p", "Delegate=yes", "--"])
            .arg(env!("CARGO_BIN_EXE_pmev-worker"))
            .args(["start", "--config"])
            .arg(config)
            .env("HOME", root.join("home"))
            .env("PMEV_WORKER_TOKEN", TEST_TOKEN)
            .env_remove("PMEV_R2_UPLOAD_ENDPOINT")
            .stderr(stderr)
            .spawn()
            .unwrap(),
    )
}

struct Request {
    path: String,
    body: Vec<u8>,
    headers: HashMap<String, String>,
}

fn request(stream: &TcpStream) -> Request {
    stream
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let mut reader = BufReader::new(stream);
    let mut lines = reader.by_ref().lines();
    let line = lines.next().unwrap().unwrap();
    let mut parts = line.split_whitespace();
    assert_eq!(parts.next(), Some("POST"));
    let path = parts.next().unwrap().to_owned();
    let mut len = None;
    let mut authenticated = false;
    let mut headers = HashMap::new();
    for header in lines {
        let header = header.unwrap();
        if header.is_empty() {
            break;
        }
        let (name, value) = header.split_once(':').unwrap();
        let name = name.to_ascii_lowercase();
        let value = value.trim();
        match name.as_str() {
            "content-length" => len = Some(value.parse::<usize>().unwrap()),
            "authorization" => {
                assert!(!authenticated && value.strip_prefix("Bearer ") == Some(TEST_TOKEN));
                authenticated = true;
            }
            HEADER_CLAIM_ID
            | HEADER_MEMORY_CLASS
            | HEADER_PRIVATE_PACKS
            | HEADER_CAPACITY_REPORT => {
                assert!(headers.insert(name, value.to_owned()).is_none());
            }
            _ => {}
        }
    }
    assert!(authenticated);
    if path != PATH_CLAIM {
        assert!(!headers.contains_key(HEADER_CLAIM_ID));
    }
    let mut body = vec![0; len.unwrap()];
    reader.read_exact(&mut body).unwrap();
    Request {
        path,
        body,
        headers,
    }
}

fn respond(stream: TcpStream, body: &[u8]) {
    let status = if body.is_empty() { 204 } else { 200 };
    respond_with(stream, status, &[], body);
}

fn respond_with(mut stream: TcpStream, status: u16, headers: &[(&str, &str)], body: &[u8]) {
    write!(stream, "HTTP/1.1 {status} OK\r\n").unwrap();
    for (name, value) in headers {
        write!(stream, "{name}: {value}\r\n").unwrap();
    }
    write!(
        stream,
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .unwrap();
    stream.write_all(body).unwrap();
}

fn heartbeat(next_heartbeat_secs: u16) -> Vec<u8> {
    HeartbeatResponse {
        protocol_version: EDGE_PROTOCOL_VERSION,
        drain: false,
        next_heartbeat_secs,
        need_profile: false,
        need_baseline: false,
        custody_challenge: None,
        prewarm_packs: vec![],
        min_trust_root_version: None,
        trust_root_base_url: None,
    }
    .encode()
    .unwrap()
}

fn assignment() -> ClaimAssignment {
    ClaimAssignment {
        protocol_version: EDGE_PROTOCOL_VERSION,
        lease: EdgeLease {
            lease_id: "lease-0000000000000001".into(),
            request_id: format!("job-{:048x}", 1),
            epoch: 1,
            attempt: 1,
            expires_at_ms: UNIX_EPOCH.elapsed().unwrap().as_millis() as u64 + 60_000,
        },
        execution_spec: ExecutionSpec {
            capability: DRAFT_CAPABILITY.into(),
            environment_id: "env-1".into(),
            toolchain: TOOLCHAIN.into(),
            allow_sorry: false,
            memory_cap_mb: 1024,
            zram_cap_mb: 0,
            fsize_cap_mb: 16,
            timeout_secs: 60,
            max_heartbeats: 200_000,
            delivery_mode: DeliveryMode::DraftDiagnostics,
        },
        dependency_plan: DependencyPlan::default(),
        target_payload: TargetPayload {
            assembled_lean_source_zst_b64: "AAAA".into(),
            target_module: None,
            target_constants: Vec::new(),
            frozen_type_check_snippet: None,
        },
    }
}

#[derive(Debug, PartialEq)]
enum Scenario {
    Reachable,
    StalledClaim,
    StalledDecline,
}

fn shutdown(scenario: Scenario) {
    let root = tempfile::tempdir().unwrap();
    let center = TcpListener::bind("127.0.0.1:0").unwrap();
    center.set_nonblocking(true).unwrap();
    let mut worker = spawn(root.path(), &center, Stdio::inherit());
    let mut deadline = Instant::now() + Duration::from_secs(20);
    let mut assigned = None;
    let mut declined = false;
    let mut stalled = None;
    while let Some(stream) = accept(&center, &mut worker, deadline) {
        let Request {
            path,
            body,
            headers,
        } = request(&stream);
        assert!(!headers.contains_key(HEADER_CLAIM_ID), "legacy center");
        match path.as_str() {
            PATH_HEARTBEAT => {
                let hb = HeartbeatRequest::decode(&body).unwrap();
                // The runner's CPU and memory budgets can reduce the configured slots.
                assert!(
                    (1..=SLOTS).contains(&hb.sandbox_slots_free),
                    "worker must have capacity after the sandbox probe"
                );
                respond(stream, &heartbeat(60));
            }
            PATH_CLAIM => {
                assert!(assigned.is_none(), "duplicate claim");
                let claim = ClaimRequest::decode(&body).unwrap();
                let job = assignment();
                assigned = Some((claim.worker_id, job.lease.lease_ref()));
                deadline = Instant::now() + EXIT_LIMIT;
                kill_process(Pid::from_child(&worker.0), Signal::TERM).unwrap();
                if scenario == Scenario::StalledClaim {
                    stalled = Some(stream);
                } else {
                    thread::sleep(Duration::from_millis(250));
                    respond(stream, &job.encode().unwrap());
                }
            }
            PATH_DECLINE => {
                let decline = DeclineRequest::decode(&body).unwrap();
                assert_eq!(Some((decline.worker_id, decline.lease)), assigned);
                assert_eq!(decline.reason, DeclineReason::ShuttingDown);
                assert!(!declined, "duplicate decline");
                declined = true;
                if scenario == Scenario::StalledDecline {
                    stalled = Some(stream);
                } else {
                    respond(stream, &[]);
                }
            }
            _ => panic!("unexpected request {path} during shutdown"),
        }
    }
    drop(stalled);
    assert!(assigned.is_some());
    assert_eq!(declined, scenario != Scenario::StalledClaim);
    assert_no_jobs(root.path());
}

fn assert_no_jobs(root: &Path) {
    assert!(root
        .join("home/.cache/pmev-worker/jobs")
        .read_dir()
        .unwrap()
        .next()
        .is_none());
}

#[test]
fn sigterm_returns_the_late_lease_before_exit() {
    shutdown(Scenario::Reachable);
}

#[test]
fn sigterm_bounds_both_stalled_claim_and_stalled_decline() {
    shutdown(Scenario::StalledClaim);
    shutdown(Scenario::StalledDecline);
}
