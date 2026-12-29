//! From the submission by the Host to the answer it believes, with the real server
//! process, its real database and, in the ignored test, the real `pmev-worker` process
//! with sandbox and Lean and the real central review with its compiler and both kernels.
//! Answers go through the unmodified judge of the Host.

mod central_files;
mod common;
#[allow(dead_code)] // The judge is copied whole.
#[path = "../../../tests/pm_host_judge.rs"]
mod pm_host_judge;
#[path = "common/r2_origin.rs"]
mod r2_origin;

/// Stand-in for the upstream error type; the judge only builds `Internal`.
mod pm_domain {
    #[derive(Debug, PartialEq)]
    pub enum DomainError {
        Internal(String),
    }
}

/// Copied from `pm-service/src/verifier/mod.rs`, same commit as the judge.
fn is_lean_l1_capability(capability: &str) -> bool {
    matches!(capability, "lean4:l1" | "lean4:l1-glue")
}

use axum::body::Bytes;
use axum::extract::{Path as UrlPath, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use central_files::{
    install, install_mathlib_official_only, install_official_only, setting, sha256,
};
use common::*;
use ed25519_dalek::SigningKey;
use pm_host_judge::{verify_signed_status, TrustedJobStatus, VerifierRequestEnvelope};
use pmev_cas::packfile::{
    build_pack, plan_packs, sign_manifest, FileInput, FileKind, ModuleInput, ModuleLayout,
    PackSpec, BASE_WINDOW,
};
use pmev_cas::relocator::{
    check_module_parts, module_imports, relocate_group, SlotTable, REGION_ALIGN,
};
use pmev_contract::edge_v2::*;
use pmev_contract::kproof_meta::KPROOF_MAGIC;
use pmev_contract::pm_v1::FailureClass;
use r2_origin::{check_redacted, Origin};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const TOOLCHAIN: &str = "leanprover/lean4:v4.36.0";
const DRAFT: &str = "lean4:l1-draft";
const FORMAL: &str = "lean4:l1";
const WORKER_TOKEN: &str = "pmt_fullchain0123456789abcdef";
const OTHER_TOKEN: &str = "pmt_fullchain0123456789other";
const THIRD_TOKEN: &str = "pmt_fullchain0123456789third";
const DATABASE: &str = "pmev.sqlite3";

/// A submission of `body` as proof of `statement`.
fn job(id: &str, capability: &str, statement: &str, body: &str, imports: &[&str]) -> Value {
    let header: String = imports.iter().map(|m| format!("import {m}\n")).collect();
    let source = format!("{header}{statement} := {body}\n");
    let mut job = payload_for(id, capability, "env-v1", &source);
    job["signatures"] = json!([statement]);
    job["allowed_imports"] = json!(imports);
    job
}

/// What the Host makes of the current status of a job.
async fn judged(host: &Host, job: &Value) -> TrustedJobStatus {
    let (status, view) = host
        .status(job["request"]["request_id"].as_str().unwrap())
        .await;
    check_redacted(&view.to_string());
    assert_eq!(status, 200, "{view}");
    let request: VerifierRequestEnvelope = serde_json::from_value(job["request"].clone()).unwrap();
    verify_signed_status(&view, &request, &[RECEIPT], "*").unwrap()
}

fn says_passed(status: &TrustedJobStatus) -> bool {
    matches!(
        status,
        TrustedJobStatus::Completed { outcome, .. } | TrustedJobStatus::DraftCompleted { outcome, .. }
            if outcome == "passed"
    )
}

// ---------------------------------------------------------------- a lying node

struct Node {
    edge: String,
    token: &'static str,
    worker_id: String,
}

impl Node {
    fn new(server: &Process, token: &'static str) -> Self {
        Self {
            edge: format!("http://{}", server.address("edge")),
            token,
            worker_id: edge_worker_id(token),
        }
    }

    async fn send(&self, path: &str, kind: &str, body: Vec<u8>) -> (u16, Vec<u8>) {
        let mut request = reqwest::Client::builder()
            .no_proxy()
            .build()
            .unwrap()
            .post(format!("{}{path}", self.edge))
            .bearer_auth(self.token)
            .header("content-type", kind);
        if path == PATH_CLAIM {
            // Reach the statement lock even in the private-pack test lane.
            request = request.header(HEADER_PRIVATE_PACKS, PRIVATE_PACKS_R2_GET_V1);
        }
        let response = request.body(body).send().await.unwrap();
        let status = response.status().as_u16();
        (status, response.bytes().await.unwrap().to_vec())
    }

    async fn json<T: EdgeMessage>(&self, path: &str, message: &T) -> (u16, Vec<u8>) {
        let body = message.encode().unwrap();
        self.send(path, "application/json", body).await
    }

    async fn claim(&self, wait_secs: u8) -> (u16, Vec<u8>) {
        let heartbeat = first_heartbeat(&self.worker_id);
        assert_eq!(self.json(PATH_HEARTBEAT, &heartbeat).await.0, 200);
        let claim = claim_request(&self.worker_id, FORMAL, wait_secs);
        self.json(PATH_CLAIM, &claim).await
    }

    /// Claim and start the only job there is.
    async fn begin(&self) -> LeaseRef {
        let (status, body) = self.claim(20).await;
        assert_eq!(status, 200);
        let given = ClaimAssignment::decode(&body).unwrap().lease;
        let lease = LeaseRef {
            lease_id: given.lease_id,
            request_id: given.request_id,
            epoch: given.epoch,
            attempt: given.attempt,
        };
        let start = StartRequest {
            protocol_version: EDGE_PROTOCOL_VERSION,
            worker_id: self.worker_id.clone(),
            lease: lease.clone(),
        };
        assert_eq!(self.json(PATH_START, &start).await.0, 200);
        lease
    }

    async fn submit(&self, lease: LeaseRef, result: EdgeResult, certificate: Option<&[u8]>) {
        let (status, body) = self.try_submit(lease, result, certificate).await;
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    }

    async fn try_submit(
        &self,
        lease: LeaseRef,
        result: EdgeResult,
        certificate: Option<&[u8]>,
    ) -> (u16, Vec<u8>) {
        let report = SubmitResultRequest {
            protocol_version: EDGE_PROTOCOL_VERSION,
            worker_id: self.worker_id.clone(),
            lease,
            elapsed_ms: 1_000,
            result,
        };
        let meta = report.encode().unwrap();
        let mut form = Vec::new();
        let parts = [(PART_META, Some(&meta[..])), (PART_KPROOF, certificate)];
        for (name, bytes) in parts {
            let Some(bytes) = bytes else { continue };
            let head = format!("--b\r\ncontent-disposition: form-data; name=\"{name}\"\r\n\r\n");
            form.extend_from_slice(head.as_bytes());
            form.extend_from_slice(bytes);
            form.extend_from_slice(b"\r\n");
        }
        form.extend_from_slice(b"--b--\r\n");
        let kind = "multipart/form-data; boundary=b";
        let (status, body) = self.send(PATH_SUBMIT_RESULT, kind, form).await;
        check_redacted(&String::from_utf8_lossy(&body));
        (status, body)
    }

    /// Claim the job and hand in a certificate that proves nothing.
    async fn claim_success(&self) -> Vec<u8> {
        let mut certificate = KPROOF_MAGIC.to_vec();
        certificate.extend_from_slice(&[1, 1, 1]);
        certificate.resize(4_096, 7);
        self.deliver(&certificate).await;
        certificate
    }

    async fn deliver(&self, certificate: &[u8]) {
        let lease = self.begin().await;
        let result = EdgeResult::KproofUploaded(KproofReport {
            kproof_sha256: hex::encode(Sha256::digest(certificate)),
            kproof_size_bytes: certificate.len() as u64,
            encoding: BlobEncoding::Identity,
            encoded_size_bytes: certificate.len() as u64,
        });
        self.submit(lease, result, Some(certificate)).await;
    }

    async fn claim_fault(&self) {
        let lease = self.begin().await;
        let result = EdgeResult::InfraFault(InfraFaultReport {
            failure_class: FailureClass::Environment,
            detail: Some("disk is full".into()),
        });
        self.submit(lease, result, None).await;
    }

    async fn claim_failure(&self) {
        let lease = self.begin().await;
        let result = EdgeResult::Failed(FailedReport {
            diagnostics: "error: type mismatch".into(),
        });
        self.submit(lease, result, None).await;
    }
}

/// No central review is configured here, so a delivered certificate has to wait for one.
async fn assert_waits_for_review(host: &Host, job: &Value, time: Duration) {
    let end = Instant::now() + time;
    while Instant::now() < end {
        let status = judged(host, job).await;
        let waiting = matches!(&status, TrustedJobStatus::Pending { state } if state == "leased");
        assert!(waiting, "{status:?}");
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

fn wrong_job() -> Value {
    job("wrong", FORMAL, "theorem Demo.bad : 2 + 2 = 5", "rfl", &[])
}

/// Whatever a node claims, only the central review may turn it into a pass.
#[tokio::test(flavor = "multi_thread")]
async fn a_claimed_pass_for_a_false_statement_is_never_believed() {
    let dir = tempfile::tempdir().unwrap();
    let origin = identity_host().await;
    let server = Process::server(&edge_vars(dir.path(), &origin, &unused_pack()));
    let host = Host::new(server.address("L1"), SUBMIT);
    let wrong = wrong_job();
    assert_eq!(host.enqueue(&wrong).await.0, 200);
    Node::new(&server, WORKER_TOKEN).claim_success().await;
    // Longer than one round of the task that settles jobs without a kernel.
    assert_waits_for_review(&host, &wrong, Duration::from_secs(8)).await;
}

/// A node cannot end a job by reporting a fault. The next members carry it to a verdict.
#[tokio::test(flavor = "multi_thread")]
async fn other_members_finish_what_the_first_one_could_not() {
    let dir = tempfile::tempdir().unwrap();
    let origin = identity_host().await;
    let server = Process::server(&edge_vars(dir.path(), &origin, &unused_pack()));
    let host = Host::new(server.address("L1"), SUBMIT);
    let wrong = wrong_job();
    assert_eq!(host.enqueue(&wrong).await.0, 200);

    let first = Node::new(&server, WORKER_TOKEN);
    first.claim_fault().await;
    let status = judged(&host, &wrong).await;
    assert!(
        matches!(&status, TrustedJobStatus::Pending { state } if state == "queued"),
        "{status:?}"
    );
    // The job waits, but not for the member that just failed on it.
    assert_eq!(first.claim(2).await.0, 204);

    Node::new(&server, OTHER_TOKEN).claim_failure().await;
    let status = judged(&host, &wrong).await;
    assert!(
        matches!(status, TrustedJobStatus::Pending { .. }),
        "{status:?}"
    );
    Node::new(&server, THIRD_TOKEN).claim_failure().await;
    let end = Instant::now() + Duration::from_secs(10);
    let status = loop {
        let status = judged(&host, &wrong).await;
        if !matches!(status, TrustedJobStatus::Pending { .. }) {
            break status;
        }
        assert!(Instant::now() < end, "{}", server.log());
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert!(
        matches!(&status, TrustedJobStatus::Completed { outcome, .. } if outcome == "failed"),
        "{status:?}"
    );
}

// ------------------------------------------------------- crashes of the center

/// What an hour of downtime does to the leases of the stopped server. No lease of a
/// node lasts that long, and one that never ends stays that way.
fn outlast_all_leases(state: &Path) {
    let database = rusqlite::Connection::open(state.join("store").join(DATABASE)).unwrap();
    let changed = database
        .execute(
            "UPDATE job_leases SET expires_at_ms = expires_at_ms - 3600000
             WHERE released_at_ms IS NULL",
            [],
        )
        .unwrap();
    assert_eq!(changed, 1);
}

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

fn contains_file(dir: &Path, content: &[u8]) -> bool {
    std::fs::read_dir(dir).unwrap().any(|entry| {
        let path = entry.unwrap().path();
        if path.is_dir() {
            contains_file(&path, content)
        } else {
            std::fs::read(path).unwrap() == content
        }
    })
}

/// The first certificate below `dir`.
fn find_certificate(dir: &Path) -> Option<Vec<u8>> {
    std::fs::read_dir(dir).ok()?.flatten().find_map(|entry| {
        let path = entry.path();
        let kind = entry.file_type().ok()?;
        if kind.is_dir() {
            find_certificate(&path)
        } else if kind.is_file() {
            let mut open = fs::OpenOptions::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                open.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
            }
            let mut bytes = Vec::new();
            open.read(true)
                .open(path)
                .ok()?
                .read_to_end(&mut bytes)
                .ok()?;
            bytes.starts_with(KPROOF_MAGIC).then_some(bytes)
        } else {
            None
        }
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn a_delivered_certificate_survives_a_long_downtime() {
    let dir = tempfile::tempdir().unwrap();
    let origin = identity_host().await;
    let vars = edge_vars(dir.path(), &origin, &unused_pack());
    let wrong = wrong_job();

    let server = Process::server(&vars);
    let host = Host::new(server.address("L1"), SUBMIT);
    assert_eq!(host.enqueue(&wrong).await.0, 200);
    let certificate = Node::new(&server, WORKER_TOKEN).claim_success().await;
    let before = host.status("wrong").await;
    drop(server);
    outlast_all_leases(dir.path());

    let server = Process::server(&vars);
    let host = Host::new(server.address("L1"), SUBMIT);
    // The result is there, so nobody is asked to do the work again.
    let other = Node::new(&server, OTHER_TOKEN);
    let given = other.claim(3).await.0;
    assert_eq!(given, 204, "{}", server.log());
    assert_waits_for_review(&host, &wrong, Duration::from_secs(5)).await;
    // Same state and, above all, the same number of attempts.
    assert_eq!(host.status("wrong").await, before);
    let attachments = dir.path().join("edge").join("attachments");
    assert!(contains_file(&attachments, &certificate));
}

/// Kills the server once before the receipt reaches the disk and once between that and
/// the commit in the database.
#[tokio::test(flavor = "multi_thread")]
async fn a_verdict_is_signed_once_whenever_the_center_crashes() {
    let dir = tempfile::tempdir().unwrap();
    let origin = identity_host().await;
    let vars = edge_vars(dir.path(), &origin, &unused_pack());
    let wrong = wrong_job();
    let store = dir.path().join("store");
    let unsigned = dir.path().join("unsigned");
    let receipts = dir.path().join("lanes").join("L1").join("signed_receipts");
    let receipt = receipts.join(pmev_contract::pm_v1::plan_file_name("wrong"));

    // A directory in place of the receipt stops the server right before it is stored.
    std::fs::create_dir_all(&receipt).unwrap();
    let server = Process::server(&vars);
    let host = Host::new(server.address("L1"), SUBMIT);
    assert_eq!(host.enqueue(&wrong).await.0, 200);
    Node::new(&server, WORKER_TOKEN).claim_failure().await;
    Node::new(&server, OTHER_TOKEN).claim_failure().await;
    let end = Instant::now() + Duration::from_secs(10);
    while !server.log().contains("cannot settle a job") {
        assert!(Instant::now() < end, "{}", server.log());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let status = judged(&host, &wrong).await;
    assert!(
        matches!(status, TrustedJobStatus::Pending { .. }),
        "{status:?}"
    );
    drop(server);
    std::fs::remove_dir(&receipt).unwrap();
    outlast_all_leases(dir.path());
    copy_tree(&store, &unsigned);

    let mut signed = Vec::new();
    for round in ["not stored", "stored but not committed"] {
        let server = Process::server(&vars);
        let host = Host::new(server.address("L1"), SUBMIT);
        // Recovery is over before the edge listener opens.
        server.address("edge");
        let status = judged(&host, &wrong).await;
        assert!(
            matches!(&status, TrustedJobStatus::Completed { outcome, .. } if outcome == "failed"),
            "{round}: {status:?}\n{}",
            server.log()
        );
        signed.push(host.status("wrong").await);
        drop(server);
        assert!(receipt.is_file());
        // Back to the database from before the commit; the receipt stays.
        std::fs::remove_dir_all(&store).unwrap();
        copy_tree(&unsigned, &store);
    }
    assert_eq!(signed[0], signed[1]);
}

/// An upgrade must retain an earlier member's vote. A rollback must see the
/// winning receipt and any jobs admitted by the candidate, even after a kill.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "set PMEV_PREVIOUS_SERVER and optionally PMEV_TEST_SERVER to published binaries"]
async fn upgrade_and_rollback_preserve_votes_receipts_and_queued_work() {
    let old = setting("PMEV_PREVIOUS_SERVER");
    let next = common::real_server_binary();
    assert_ne!(sha256(&old), sha256(&next), "need two distinct releases");
    let dir = tempfile::tempdir().unwrap();
    let vars = edge_vars(dir.path(), &identity_host().await, &unused_pack());
    let boot = |program: &Path| {
        let mut cmd = Command::new(program);
        cmd.envs(&vars);
        let server = Process::spawn(cmd);
        server.address("edge");
        let host = Host::new(server.address("L1"), SUBMIT);
        (server, host)
    };
    let wrong = wrong_job();
    let (server, host) = boot(&old);
    assert_eq!(host.enqueue(&wrong).await.1["status"], "enqueued");
    Node::new(&server, WORKER_TOKEN).claim_failure().await;
    assert!(matches!(
        judged(&host, &wrong).await,
        TrustedJobStatus::Pending { .. }
    ));
    drop(server);

    let (server, host) = boot(&next);
    assert_eq!(host.enqueue(&wrong).await.1["status"], "replayed");
    Node::new(&server, OTHER_TOKEN).claim_failure().await;
    let end = Instant::now() + Duration::from_secs(10);
    loop {
        match judged(&host, &wrong).await {
            TrustedJobStatus::Pending { .. } => {
                assert!(Instant::now() < end, "{}", server.log());
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            TrustedJobStatus::Completed { outcome, .. } if outcome == "failed" => break,
            other => panic!("unexpected verdict {other:?}"),
        }
    }
    let receipt = host.status("wrong").await;
    assert_eq!(receipt.0, 200);
    assert!(mac_is_valid(RECEIPT, &receipt.1["signed"]));
    let queued = job(
        "later",
        FORMAL,
        "theorem Demo.later : True",
        "by trivial",
        &[],
    );
    assert_eq!(host.enqueue(&queued).await.1["status"], "enqueued");
    let switch = Instant::now();
    drop(server);

    for binary in [&old, &next] {
        let (_server, host) = boot(binary);
        let ready = switch.elapsed();
        assert_eq!(host.status("wrong").await, receipt);
        assert!(matches!(
            judged(&host, &wrong).await,
            TrustedJobStatus::Completed { .. }
        ));
        if binary == &old {
            println!(
                "[rollback] ready_ms={} verified_ms={}",
                ready.as_millis(),
                switch.elapsed().as_millis()
            );
        }
        assert_eq!(host.enqueue(&queued).await.1["status"], "replayed");
        assert!(matches!(
            judged(&host, &queued).await,
            TrustedJobStatus::Pending { .. }
        ));
    }
}

/// R05 uses a synthetic silent client, never a signal against a service. The
/// successor and center perform a real formal review on an isolated loopback.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PMEV_PREVIOUS_SERVER, real worker, Lean, exporter, replay and 120s real lease expiry"]
async fn real_expiry_late_post_and_rollback_on_a_fresh_snapshot() {
    let previous = setting("PMEV_PREVIOUS_SERVER");
    assert_ne!(sha256(&previous), sha256(&common::real_server_binary()));
    let RealChain {
        server,
        host,
        dir,
        _central,
        home,
        config,
        ..
    } = real_chain(false).await;
    let good = job(
        "handover",
        FORMAL,
        "theorem Demo.ok : Chain.two + Chain.two = 4",
        "rfl",
        &["Chain.Base"],
    );
    assert_eq!(host.enqueue(&good).await.0, 200);
    let first = Node::new(&server, OTHER_TOKEN);
    let lease = first.begin().await;
    let silent = Instant::now();
    tokio::time::sleep(Duration::from_secs(121)).await;
    let worker = start_worker(home.path(), &config);
    let verdict = until(
        240,
        "successor did not finish",
        [&server, &worker],
        async || {
            let status = judged(&host, &good).await;
            (!matches!(status, TrustedJobStatus::Pending { .. })).then_some(status)
        },
    )
    .await;
    assert!(says_passed(&verdict));
    let elapsed = silent.elapsed();
    drop(worker);
    let before = host.status("handover").await;
    assert_eq!(before.0, 200);
    let check = |view: &Value| {
        assert!(mac_is_valid(RECEIPT, &view["signed"]));
        let payload: Value =
            serde_json::from_str(view["signed"]["payload"].as_str().unwrap()).unwrap();
        assert_eq!(payload.as_object().unwrap().len(), 19);
        assert_eq!(payload["worker_id"], edge_worker_id(WORKER_TOKEN));
        assert_eq!(payload["attempt"], view["attempts"]);
        assert_eq!(payload["content_sha256"], good["request"]["content_sha256"]);
        assert_eq!(payload["outcome"], "passed");
    };
    check(&before.1);
    let (code, reply) = first
        .try_submit(
            lease,
            EdgeResult::Failed(FailedReport {
                diagnostics: "late".into(),
            }),
            None,
        )
        .await;
    assert_eq!(code, 409);
    assert_eq!(
        serde_json::from_slice::<Value>(&reply).unwrap()["error"],
        "stale_lease"
    );
    assert_eq!(host.status("handover").await, before);

    // Quiescent test state. Build a consistent, independent SQLite image
    // without copying a live WAL or replacing files in the source directory.
    let snapshot = tempfile::tempdir().unwrap();
    let target = snapshot.path().join("store");
    fs::create_dir(&target).unwrap();
    let source = dir.path().join("store");
    let backup = Instant::now();
    {
        let db = rusqlite::Connection::open_with_flags(
            source.join(DATABASE),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let (epoch, expired, winners):(i64,i64,i64)=db.query_row(
            "SELECT j.winner_epoch, SUM(l.lease_state='expired' AND l.reported_failure_class='timeout'), SUM(l.lease_id=j.winner_lease_id)
             FROM jobs j JOIN job_leases l USING(job_id) WHERE j.request_id='handover' GROUP BY j.job_id",[],
             |r| Ok((r.get(0)?, r.get(1)?,r.get(2)?))).unwrap();
        assert_eq!((epoch, expired, winners), (2, 1, 1));
        db.execute("VACUUM INTO ?1", [target.join(DATABASE).to_str().unwrap()])
            .unwrap();
    }
    let snapshot_time = backup.elapsed();
    {
        let db = rusqlite::Connection::open_with_flags(
            target.join(DATABASE),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let result: String = db
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .unwrap();
        assert_eq!(result, "ok");
    }
    // Only the test store's sidecars accompany the copy. The old server
    // runs in status-only use, with no edge port or external callbacks.
    for entry in fs::read_dir(&source).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target.join(entry.file_name()));
        }
    }
    let clock = Instant::now();
    drop(server);
    let mut cmd = Command::new(previous);
    cmd.env_clear().envs(common::vars(snapshot.path()));
    let old = Process::spawn(cmd);
    let restored = Host::new(old.address("L1"), SUBMIT);
    assert_eq!(restored.get("/healthz").await.0, 200);
    let ready = clock.elapsed();
    let after = restored.status("handover").await;
    assert_eq!(after, before);
    check(&after.1);
    assert!(says_passed(&judged(&restored, &good).await));
    println!(
        "[r05] lease_to_receipt_ms={} stale_status={code} sqlite_ms={} ready_ms={} verified_ms={}",
        elapsed.as_millis(),
        snapshot_time.as_millis(),
        ready.as_millis(),
        clock.elapsed().as_millis()
    );
}

// ------------------------------------------------------------- the real worker

/// Built beside the server unless `PMEV_TEST_WORKER` names another one.
fn worker_binary() -> PathBuf {
    std::env::var_os("PMEV_TEST_WORKER").map_or_else(
        || {
            Path::new(env!("CARGO_BIN_EXE_pmev-server"))
                .with_file_name(format!("pmev-worker{}", std::env::consts::EXE_SUFFIX))
        },
        PathBuf::from,
    )
}

fn compile(module: &str, source: &str) -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    let file = dir
        .path()
        .join(module.replace('.', "/"))
        .with_extension("lean");
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(&file, source).unwrap();
    let output = dir.path().join("out.olean");
    let lean = format!("lean{}", std::env::consts::EXE_SUFFIX);
    let status = Command::new(setting("PMEV_TEST_LEAN").join("bin").join(lean))
        .current_dir(dir.path())
        .arg("-R")
        .arg(dir.path())
        .arg("-o")
        .arg(&output)
        .arg(&file)
        .status()
        .unwrap();
    assert!(status.success());
    std::fs::read(output).unwrap()
}

type Files = Arc<HashMap<&'static str, Bytes>>;

async fn file(
    State(files): State<Files>,
    UrlPath(name): UrlPath<String>,
    headers: HeaderMap,
) -> Response {
    let Some(body) = files.get(name.as_str()) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(range) = headers.get(header::RANGE) else {
        return body.clone().into_response();
    };
    let range = range.to_str().unwrap().strip_prefix("bytes=").unwrap();
    let (from, to) = range.split_once('-').unwrap();
    let (from, to): (usize, usize) = (from.parse().unwrap(), to.parse().unwrap());
    let content_range = format!("bytes {from}-{to}/{}", body.len());
    (
        StatusCode::PARTIAL_CONTENT,
        [(header::CONTENT_RANGE, content_range)],
        body.slice(from..=to),
    )
        .into_response()
}

struct Published {
    pack: PackRef,
    /// `pack_trust_root` of the worker configuration, and the trust file of the server.
    root: Value,
    key: SigningKey,
    /// The only module in it.
    object: Vec<u8>,
}

/// A signed pack with one module compiled by the real Lean, behind HTTP.
async fn publish() -> Published {
    let object = compile("Chain.Base", "def Chain.two : Nat := 2\n");
    let (moved, _) = relocate_group(&[&object], BASE_WINDOW.start).unwrap();
    let key = SigningKey::from_bytes(&[1; 32]);
    let online = SigningKey::from_bytes(&[3; 32]);
    let spec = PackSpec {
        pack_id: "chain-base",
        toolchain: TOOLCHAIN,
        epoch: 1,
        zstd_level: 3,
    };
    let module = ModuleInput {
        name: "Chain.Base",
        layout: ModuleLayout::Plain,
        files: vec![FileInput {
            kind: FileKind::Olean,
            data: &moved[0],
        }],
    };
    let built = build_pack(&spec, &[module], None).unwrap();
    let manifest = sign_manifest(&built.manifest, std::slice::from_ref(&key)).unwrap();
    let public = |key: &SigningKey| key.verifying_key().to_bytes();
    let root = json!({
        "version": 1,
        "base_keys": [hex::encode(public(&key))],
        "base_threshold": 1,
        "extension_keys": [hex::encode(public(&online))],
        "extension_threshold": 1,
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let pack = PackRef {
        pack_id: spec.pack_id.into(),
        bao_root: built.outboard.root().to_hex().to_string(),
        size: built.lcas.len() as u64,
        r2_url: format!("{base}/pack"),
        manifest_url: format!("{base}/manifest"),
        manifest_size: manifest.len() as u32,
        outboard_url: format!("{base}/outboard"),
        dictionary_url: None,
        p2p_peers: Vec::new(),
    };
    let files: Files = Arc::new(HashMap::from([
        ("pack", built.lcas.into()),
        ("manifest", manifest.into()),
        ("outboard", built.outboard.encode().into()),
    ]));
    let app = axum::Router::new()
        .route("/{name}", axum::routing::get(file))
        .with_state(files);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Published {
        pack,
        root,
        key,
        object: moved.concat(),
    }
}

/// On Linux in a scope of its own, as the sandbox needs a delegated cgroup.
fn sandboxing(program: &Path) -> Command {
    if !cfg!(target_os = "linux") {
        return Command::new(program);
    }
    let mut command = Command::new("systemd-run");
    command
        .args(["--user", "--scope", "--quiet", "-p", "Delegate=yes", "--"])
        .arg(program);
    command
}

fn start_worker(home: &Path, config: &Path) -> Process {
    start_member(home, config, WORKER_TOKEN)
}

fn start_member(home: &Path, config: &Path, token: &str) -> Process {
    let mut command = sandboxing(&worker_binary());
    command
        .args(["start", "--config"])
        .arg(config)
        .env("HOME", home)
        .env("LOCALAPPDATA", home)
        .env("PMEV_WORKER_TOKEN", token);
    Process::spawn(command)
}

fn checked_log(process: &Process) -> String {
    let log = process.log();
    check_redacted(&log);
    log
}

/// Polls until `done` returns something. The logs tell why it did not.
async fn until<T>(
    seconds: u64,
    what: &str,
    processes: [&Process; 2],
    mut done: impl AsyncFnMut() -> Option<T>,
) -> T {
    let end = Instant::now() + Duration::from_secs(seconds);
    loop {
        if let Some(value) = done().await {
            return value;
        }
        assert!(
            Instant::now() < end,
            "{what}; server:\n{}\nworker:\n{}",
            checked_log(processes[0]),
            checked_log(processes[1])
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs pmev-worker, a sandbox, PMEV_TEST_LEAN (a private copy of Lean 4.36.0), \
            PMEV_KPROOF_EXPORT, PMEV_SIEVE and PMEV_REPLAY"]
async fn real_worker_real_lean_real_server() {
    run_full_chain(true).await;
}

/// D46 (Route A): full real server + real worker + real Lean 4.36.0 + real `kproof-export` +
/// real official `kproof-replay` WITHOUT `PMEV_SIEVE`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs pmev-worker, a sandbox, PMEV_TEST_LEAN (a private copy of Lean 4.36.0), \
            PMEV_KPROOF_EXPORT and PMEV_REPLAY (no PMEV_SIEVE)"]
async fn real_worker_real_lean_real_server_official_only() {
    run_full_chain(false).await;
}

struct RealChain {
    server: Process,
    host: Host,
    dir: tempfile::TempDir,
    _central: tempfile::TempDir,
    home: tempfile::TempDir,
    config: PathBuf,
    vars: Vars,
}

async fn real_chain(with_sieve: bool) -> RealChain {
    real_chain_mode(with_sieve, false).await
}

async fn real_chain_mode(with_sieve: bool, enable_dag: bool) -> RealChain {
    let published = publish().await;
    let dir = tempfile::tempdir().unwrap();
    let origin = identity_host().await;
    // The private Lean copy needs about 600 MB. DAG tests can place all their
    // files on a dedicated temporary volume, including a per-user tmpfs.
    let central = if enable_dag {
        tempfile::tempdir().unwrap()
    } else {
        let program = std::env::current_exe().unwrap();
        tempfile::tempdir_in(program.parent().unwrap()).unwrap()
    };
    let modules = [("Chain.Base", &published.object[..])];
    let review = if with_sieve {
        install(
            central.path(),
            "env-v1",
            TOOLCHAIN,
            &modules,
            &published.key,
        )
    } else {
        install_official_only(
            central.path(),
            "env-v1",
            TOOLCHAIN,
            &modules,
            &published.key,
        )
    };
    let trust = dir.path().join("trust.json");
    std::fs::write(&trust, published.root.to_string()).unwrap();
    let pack = serde_json::to_value(&published.pack).unwrap();
    let mut vars = edge_vars(dir.path(), &origin, &pack);
    for (name, file) in [
        ("PM_VERIFY_EDGE_PACK_TRUST_ROOT", &trust),
        ("PM_VERIFY_CENTRAL_REVIEW", &review),
    ] {
        vars.insert(name.into(), file.to_str().unwrap().into());
    }
    if enable_dag {
        enable_dag_lane(&mut vars);
    }
    let server = launch_real_center(&vars).await;
    let host = Host::new(server.address("L1"), SUBMIT);

    let home = tempfile::tempdir().unwrap();
    let config = home.path().join("worker.json");
    let exporter = setting("PMEV_KPROOF_EXPORT");
    let text = json!({
        "server_url": format!("http://{}", server.address("edge")),
        "toolchains": { TOOLCHAIN: setting("PMEV_TEST_LEAN") },
        "pack_trust_root": published.root,
        "disk_reserve_gb": 1,
        "yield": { "when_active": false, "pause_on_battery": false, "min_battery_percent": 0 },
        "kproof_export": {
            "program": exporter,
            "sha256": sha256(&exporter),
            "lean_version": "4.36.0",
        },
    });
    std::fs::write(&config, text.to_string()).unwrap();
    RealChain {
        server,
        host,
        dir,
        _central: central,
        home,
        config,
        vars,
    }
}

fn enable_dag_lane(vars: &mut Vars) {
    for (name, value) in [
        ("PM_VERIFY_DAG_ENABLED", "1"),
        ("PM_VERIFY_DAG_ENVIRONMENT", "env-v1"),
        ("PM_VERIFY_DAG_BIND", "127.0.0.1:0"),
        ("PM_VERIFY_DAG_WORKER_ID", "dag-center"),
        ("PM_VERIFY_DAG_SUBMIT_TOKEN", DAG_SUBMIT.as_str()),
        ("PM_VERIFY_DAG_RECEIPT_KEY", DAG_KEY.as_str()),
    ] {
        vars.insert(name.into(), value.into());
    }
}

async fn launch_real_center(vars: &Vars) -> Process {
    let mut command = sandboxing(&common::real_server_binary());
    command.envs(vars);
    let mut server = Process::spawn(command);
    if vars.contains_key("PM_VERIFY_DAG_ENABLED") {
        // The opt-in listener waits for the full compiler and kernel preflight.
        let end = Instant::now() + Duration::from_secs(420);
        while !server.log().contains("listener=\"edge\"") {
            assert!(
                server.child.try_wait().unwrap().is_none() && Instant::now() < end,
                "DAG center did not become ready: {}",
                checked_log(&server)
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    server
}

// Generate independent ephemeral credentials for this test process.
// A restarted test center and its client must see the same pair.
fn ephemeral_value() -> String {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).unwrap();
    hex::encode(bytes)
}

static DAG_SUBMIT: std::sync::LazyLock<String> = std::sync::LazyLock::new(ephemeral_value);
static DAG_KEY: std::sync::LazyLock<String> = std::sync::LazyLock::new(ephemeral_value);

fn dag_diamond(id: &str) -> Value {
    let mut modules = Vec::new();
    let mut sources = serde_json::Map::new();
    let defs = "def Big.two : Nat := 2\n";
    let hash = |source: &str| hex::encode(Sha256::digest(source.as_bytes()));
    sources.insert(hash(defs), defs.into());
    modules.push(json!({
        "role":"definitions", "module_name":"Big.Defs",
        "source_sha256":hash(defs), "imports":["Init", "Init.Prelude"]
    }));
    for (name, deps, proposition, proof) in [
        ("Big.A", vec!["Big.Defs"], "Big.two = 2", "rfl"),
        ("Big.B", vec!["Big.Defs"], "2 = Big.two", "rfl"),
        (
            "Big.Root",
            vec!["Big.A", "Big.B"],
            "Big.two = Big.two",
            "Eq.trans Big.A.main Big.B.main",
        ),
    ] {
        let signature = format!("theorem {name}.main : {proposition}");
        let source = format!("{signature} := {proof}\n");
        modules.push(json!({
            "role":"proof", "module_name":name, "source_sha256":hash(&source),
            "imports":["Init"], "deps":deps, "signatures":[signature]
        }));
        sources.insert(hash(&source), source.into());
    }
    let manifest = json!({"schema_version":1, "root":"Big.Root", "modules":modules}).to_string();
    let job = payload_for(id, "lean4:dag-l2", "env-v1", &manifest);
    json!({"request":job["request"], "manifest":manifest, "sources":sources,
        "submitter_member_id":job["submitter_member_id"]})
}

/// Observe the isolated test database with a fresh short-lived read-only connection.
fn dag_modules(state: &Path) -> Vec<String> {
    let db = rusqlite::Connection::open_with_flags(
        state.join("store").join(DATABASE),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let mut stmt = db.prepare(
        "SELECT request_id FROM jobs WHERE capability='lean4:dag-module' AND signed_payload IS NULL"
    ).unwrap();
    let rows = stmt.query_map([], |r| r.get(0)).unwrap();
    rows.collect::<Result<Vec<_>, _>>().unwrap()
}

async fn await_dag(
    host: &Host,
    job: &Value,
    server: &Process,
    worker: &Process,
    seconds: u64,
) -> Value {
    let id = job["request"]["request_id"].as_str().unwrap();
    let view = until(seconds, "no DAG receipt", [server, worker], async || {
        let (code, view) = host.status(id).await;
        assert_eq!(code, 200);
        (!view["signed"].is_null()).then_some(view)
    })
    .await;
    assert!(mac_is_valid(&DAG_KEY, &view["signed"]));
    let receipt: Value = serde_json::from_str(view["signed"]["payload"].as_str().unwrap()).unwrap();
    assert_eq!(
        receipt["outcome"],
        "passed",
        "{receipt}\nserver: {}\nworker: {}",
        checked_log(server),
        checked_log(worker)
    );
    assert_eq!(receipt.as_object().unwrap().len(), 19);
    assert_eq!(receipt["attempt"], view["attempts"]);
    assert_eq!(receipt["content_sha256"], job["request"]["content_sha256"]);
    assert_eq!(receipt["worker_id"], "dag-center");
    assert_eq!(receipt["request_id"], id);
    assert_eq!(receipt["capability"], "lean4:dag-l2");
    assert_eq!(receipt["trusted"], true);
    view["signed"].clone()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PMEV_TEST_WORKER, PMEV_TEST_LEAN, PMEV_KPROOF_EXPORT, PMEV_REPLAY and a sandbox"]
async fn real_dag_diamond_restart_official_only() {
    let RealChain {
        server,
        host,
        dir,
        _central,
        home,
        config,
        vars,
    } = real_chain_mode(false, true).await;
    // The signed Init base must include a real private sidecar. This tests
    // preflight of the inherited library, not user-supplied private artifacts.
    let sidecar = _central
        .path()
        .join("lean/lib/lean/Init/Prelude.olean.private");
    assert!(sidecar.is_file());
    let dag = Host::new(server.address("DAG_L2"), DAG_SUBMIT.as_str());
    let first = dag_diamond("diamond-one");
    assert_eq!(host.post_bytes("/v1/enqueue-dag", vec![]).await.0, 404);
    assert_eq!(dag.post("/v1/enqueue-dag", &first).await.0, 200);
    let worker = start_worker(home.path(), &config);
    let receipt = await_dag(&dag, &first, &server, &worker, 300).await;
    drop(worker);
    assert_eq!(dag_modules(dir.path()).len(), 3);
    let second = dag_diamond("diamond-two");
    assert_eq!(dag.post("/v1/enqueue-dag", &second).await.0, 200);
    until(
        120,
        "parallel branches not dispatched",
        [&server, &server],
        async || (dag_modules(dir.path()).len() == 5).then_some(()),
    )
    .await;
    // Legacy nodes cannot see the two waiting branches.
    assert_eq!(Node::new(&server, OTHER_TOKEN).claim(1).await.0, 204);
    drop(server);

    let restarted = launch_real_center(&vars).await;
    let dag = Host::new(restarted.address("DAG_L2"), DAG_SUBMIT.as_str());
    let ordinary = Host::new(restarted.address("L1"), SUBMIT);
    assert_eq!(dag.status("diamond-one").await.1["signed"], receipt);
    assert_eq!(
        dag.post("/v1/enqueue-dag", &second).await.1["status"],
        "replayed"
    );
    let mut settings: Value = serde_json::from_slice(&fs::read(&config).unwrap()).unwrap();
    settings["server_url"] = format!("http://{}", restarted.address("edge")).into();
    fs::write(&config, settings.to_string()).unwrap();
    let worker = start_worker(home.path(), &config);
    await_dag(&dag, &second, &restarted, &worker, 300).await;
    assert_eq!(dag.status("diamond-one").await.1["signed"], receipt);
    let modules = dag_modules(dir.path());
    assert_eq!(modules.len(), 6);
    for module in modules {
        assert_eq!(dag.status(&module).await.0, 404);
        assert_eq!(ordinary.status(&module).await.0, 404);
    }
    drop(worker);
    drop(restarted);

    // Change exactly one byte of the private copy without changing the signed
    // manifest or public .olean. No listener may open against the altered base.
    let mut bytes = fs::read(&sidecar).unwrap();
    bytes[0] ^= 1;
    fs::write(&sidecar, bytes).unwrap();
    let mut command = sandboxing(&common::real_server_binary());
    let mut altered = Process::spawn({
        command.envs(&vars);
        command
    });
    let end = Instant::now() + Duration::from_secs(120);
    while altered.child.try_wait().unwrap().is_none() {
        assert!(
            Instant::now() < end,
            "server accepted altered base: {}",
            checked_log(&altered)
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(!altered.child.wait().unwrap().success());
    let log = altered.rest();
    assert!(
        log.contains("DAG setup:") && !log.contains("listener="),
        "{log}"
    );
}

/// Optional black-box integration. Only the test Host speaks the L1 protocol.
/// pg_virtualenv supplies a fresh local cluster. No deployed database or accounts.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires official-only full_chain tools, PG 16, PMEV_TEST_PM_HOST and PMEV_TEST_ORCHESTRATOR"]
async fn pm_host_native_relay() {
    let checkout = setting("PMEV_TEST_ORCHESTRATOR").canonicalize().unwrap();
    let binary = setting("PMEV_TEST_PM_HOST").canonicalize().unwrap();
    let rig = real_chain(false).await;
    let _first = start_worker(rig.home.path(), &rig.config);
    let other_home = tempfile::tempdir().unwrap();
    let config = other_home.path().join("worker.json");
    fs::copy(&rig.config, &config).unwrap();
    let _other = start_member(other_home.path(), &config, OTHER_TOKEN);
    let status = Command::new("pg_virtualenv")
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap())
        .env("HOME", rig.home.path())
        .env("LANG", "C.UTF-8")
        .env(
            "PM_VERIFY_URL",
            format!("http://{}", rig.server.address("L1")),
        )
        .env("PM_VERIFY_QUARANTINE_TOKEN", CALLBACK)
        .env("PM_VERIFY_SUBMIT_TOKEN", SUBMIT)
        .env("PM_VERIFY_RECEIPT_KEY", RECEIPT)
        .env("PM_VERIFY_ENVIRONMENT", "env-v1")
        .env("PM_VERIFY_WORKER_ID", "*")
        .env("PM_VERIFY_CAPABILITY", "lean4:l1")
        .current_dir(checkout)
        .args([
            "-t",
            "-v",
            "16",
            "python3",
            "-B",
            "-u",
            "tests/integration/native_relay.py",
        ])
        .arg(binary)
        .arg(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../deploy/pilot/consecutive/Consecutive.lean"),
        )
        .status()
        .unwrap();
    assert!(status.success(), "native relay failed");
}

async fn run_full_chain(with_sieve: bool) {
    let RealChain {
        server,
        host,
        dir,
        _central,
        home,
        config,
        ..
    } = real_chain(with_sieve).await;
    let two = "theorem Demo.ok : Chain.two + Chain.two = 4";
    let five = "theorem Demo.bad : Chain.two + Chain.two = 5";
    let base = ["Chain.Base"];
    let good_draft = job("good-draft", DRAFT, two, "rfl", &base);
    let bad_draft = job("bad-draft", DRAFT, five, "rfl", &base);
    let hollow_draft = job("hollow-draft", DRAFT, five, "sorry", &base);
    let good = job("good", FORMAL, two, "rfl", &base);
    let bad = job("bad", FORMAL, five, "rfl", &base);
    for job in [&good_draft, &bad_draft, &hollow_draft, &good, &bad] {
        assert_eq!(host.enqueue(job).await.0, 200);
    }

    let worker = start_worker(home.path(), &config);
    let both = [&server, &worker];
    let draft_worker = edge_worker_id(WORKER_TOKEN);
    for (job, expected, executor) in [
        (&good_draft, "passed", draft_worker.as_str()),
        (&bad_draft, "failed", draft_worker.as_str()),
        // The 0.2.0 enqueue guard rejects sorry before a lease can be sent.
        (&hollow_draft, "failed", "center-guard"),
    ] {
        let status = until(240, "no verdict on a draft", both, async || {
            let status = judged(&host, job).await;
            (!matches!(status, TrustedJobStatus::Pending { .. })).then_some(status)
        })
        .await;
        let TrustedJobStatus::DraftCompleted {
            outcome, worker_id, ..
        } = &status
        else {
            panic!("{status:?}");
        };
        assert_eq!(outcome, expected, "{status:?}\n{}", worker.log());
        assert_eq!(worker_id.as_deref(), Some(executor), "{status:?}");
    }

    // The certificate of the worker, seen on its way through the center.
    let attachments = dir.path().join("edge").join("attachments");
    let certificate = until(180, "no certificate", both, async || {
        find_certificate(&attachments)
    })
    .await;
    let status = until(400, "no verdict on a good proof", both, async || {
        assert!(!says_passed(&judged(&host, &bad).await));
        let status = judged(&host, &good).await;
        (!matches!(status, TrustedJobStatus::Pending { .. })).then_some(status)
    })
    .await;
    assert!(
        matches!(&status, TrustedJobStatus::Completed { outcome, .. } if outcome == "passed"),
        "{status:?}\n{}",
        server.log()
    );

    // A second member presents that valid certificate as proof of the false statement.
    Node::new(&server, OTHER_TOKEN).deliver(&certificate).await;
    let admin = Host::new(server.address("admin"), ADMIN);
    until(120, "the center did not refuse it", both, async || {
        let (status, metrics) = admin.get("/metrics").await;
        assert_eq!(status, 200);
        metrics
            .contains("pmev_central_reviews_total{result=\"invalid\"} 1\n")
            .then_some(())
    })
    .await;
    let status = judged(&host, &bad).await;
    assert!(
        matches!(status, TrustedJobStatus::Pending { .. }),
        "{status:?}\n{}",
        server.log()
    );
    println!("server:\n{}\nworker:\n{}", server.log(), worker.log());
    assert!(!server.log().contains(WORKER_TOKEN) && !worker.log().contains(WORKER_TOKEN));
}

/// The same claim with and without a lemma. Two real compilations must confirm
/// the missing declaration when there is no designated center-owned worker.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs real sandboxed workers, PMEV_TEST_LEAN, PMEV_KPROOF_EXPORT and PMEV_REPLAY"]
async fn consecutive_missing_parent_requires_independent_confirmation() {
    drop(confirmed_consecutive_pair().await);
}

async fn confirmed_consecutive_pair() -> (RealChain, Value, Value) {
    let rig = real_chain(false).await;
    let host = &rig.host;
    let source = include_str!("../../../deploy/pilot/consecutive/Consecutive.lean");
    let submit = |id: &str, code: &str| {
        let mut job = payload_for(id, FORMAL, "env-v1", code);
        let signatures: Vec<_> = code
            .lines()
            .filter_map(|line| {
                line.strip_suffix(" := by")
                    .filter(|line| line.starts_with("theorem "))
            })
            .collect();
        job["signatures"] = json!(signatures);
        job
    };
    let good = submit("consecutive", source);
    let (_, tail) = source.split_once("theorem tripleStep ").unwrap();
    let (step, _) = tail.split_once("theorem pairEven ").unwrap();
    let (_, root) = source
        .split_once("theorem sixDividesThreeConsecutive ")
        .unwrap();
    let missing = submit(
        "missing-parent",
        &format!("theorem tripleStep {step}theorem sixDividesThreeConsecutive {root}"),
    );
    assert_eq!(missing["signatures"][1], good["signatures"][3]);
    assert_eq!(host.enqueue(&good).await.1["status"], "enqueued");
    let first = start_worker(rig.home.path(), &rig.config);
    let both = [&rig.server, &first];
    let status = until(180, "complete proof not settled", both, async || {
        let status = judged(host, &good).await;
        (!matches!(status, TrustedJobStatus::Pending { .. })).then_some(status)
    })
    .await;
    assert!(matches!(
        status,
        TrustedJobStatus::Completed { verified: true, .. }
    ));
    let original = host.status("consecutive").await;
    assert_eq!(host.enqueue(&missing).await.1["status"], "enqueued");
    let database = rusqlite::Connection::open_with_flags(
        rig.dir.path().join("store").join(DATABASE),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let votes = || {
        database
            .query_row(
                "SELECT COUNT(DISTINCT l.member_id) FROM job_leases l JOIN jobs j USING(job_id)
         WHERE j.request_id='missing-parent' AND l.lease_state='submitted'
           AND l.reported_outcome='failed' AND l.reported_failure_class='proof_rejected'",
                [],
                |row| row.get::<_, u32>(0),
            )
            .unwrap()
    };
    until(120, "no initial negative vote", both, async || {
        (votes() == 1).then_some(())
    })
    .await;
    assert!(matches!(
        judged(host, &missing).await,
        TrustedJobStatus::Pending { .. }
    ));
    assert!(host.status("missing-parent").await.1["signed"].is_null());
    drop(first);

    let other_home = tempfile::tempdir().unwrap();
    let config = other_home.path().join("worker.json");
    fs::copy(&rig.config, &config).unwrap();
    let other = start_member(other_home.path(), &config, OTHER_TOKEN);
    let status = until(
        120,
        "missing independent decision",
        [&rig.server, &other],
        async || {
            let status = judged(host, &missing).await;
            (!matches!(status, TrustedJobStatus::Pending { .. })).then_some(status)
        },
    )
    .await;
    assert!(matches!(status, TrustedJobStatus::Completed {
        outcome, failure_class: Some(class), trusted: true, verified: false, ..
    } if outcome == "failed" && class == "proof_rejected"));
    assert_eq!(votes(), 2);
    assert_eq!(host.enqueue(&good).await.1["status"], "replayed");
    assert_eq!(host.status("consecutive").await, original);
    drop(other);
    drop(database);
    (rig, good, missing)
}
/// Check two signed decisions on a fresh snapshot only. This cannot assess
/// the availability of historical keys or the state of another deployment.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PMEV_PREVIOUS_SERVER and the real two-member Lean test prerequisites"]
async fn rollback_preserves_independently_confirmed_pair() {
    let (rig, good, missing) = confirmed_consecutive_pair().await;
    let host = &rig.host;
    let original = host.status("consecutive").await;
    let negative = host.status("missing-parent").await;
    for (view, task, outcome) in [
        (&original, &good, "passed"),
        (&negative, &missing, "failed"),
    ] {
        assert_eq!(view.0, 200);
        let signed = &view.1["signed"];
        assert!(mac_is_valid(RECEIPT, signed));
        let payload: Value = serde_json::from_str(signed["payload"].as_str().unwrap()).unwrap();
        assert_eq!(payload.as_object().unwrap().len(), 19);
        assert_eq!(payload["outcome"], outcome);
        assert!(payload["request_id"] == task["request"]["request_id"]);
        assert!(payload["content_sha256"] == task["request"]["content_sha256"]);
        assert_eq!(payload["attempt"], view.1["attempts"]);
    }
    let snapshot = tempfile::tempdir().unwrap();
    let target = snapshot.path().join("store");
    fs::create_dir(&target).unwrap();
    let source = rig.dir.path().join("store");
    let start = Instant::now();
    {
        let db = rusqlite::Connection::open_with_flags(
            source.join(DATABASE),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        db.execute("VACUUM INTO ?1", [target.join(DATABASE).to_str().unwrap()])
            .unwrap();
    }
    {
        let db = rusqlite::Connection::open_with_flags(
            target.join(DATABASE),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        assert_eq!(
            db.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))
                .unwrap(),
            "ok"
        );
    }
    for entry in fs::read_dir(&source).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target.join(entry.file_name()));
        }
    }
    let backup = start.elapsed().as_millis();
    let previous = setting("PMEV_PREVIOUS_SERVER");
    assert_ne!(sha256(&previous), sha256(&common::real_server_binary()));
    let clock = Instant::now();
    drop(rig.server);
    let mut cmd = Command::new(previous);
    cmd.env_clear().envs(common::vars(snapshot.path()));
    let old = Process::spawn(cmd);
    let restored = Host::new(old.address("L1"), SUBMIT);
    assert_eq!(restored.get("/healthz").await.0, 200);
    let ready = clock.elapsed().as_millis();
    for (id, before) in [("consecutive", &original), ("missing-parent", &negative)] {
        let after = restored.status(id).await;
        assert_eq!(after.0, 200);
        assert!(after.1["signed"] == before.1["signed"]);
        assert!(mac_is_valid(RECEIPT, &after.1["signed"]));
    }
    assert!(says_passed(&judged(&restored, &good).await));
    assert!(
        matches!(judged(&restored,&missing).await, TrustedJobStatus::Completed {
        outcome, failure_class: Some(class), trusted: true, verified: false, ..
    } if outcome=="failed" && class=="proof_rejected")
    );
    println!("[rollback-pair] passed=1 rejected=1 votes=2 sqlite_ms={backup} ready_ms={ready} verified_ms={}",clock.elapsed().as_millis());
}

// -------------------------------------------------- full Mathlib cross-process E2E

const PRIME_LIBRARY: &str = "Mathlib.Data.Nat.Prime.Basic";
const CHAIN_LEN: usize = 10;

/// Every theorem uses the preceding one. The first uses a real Mathlib
/// theorem, so substituting an Init-only library must fail.
fn mathlib_chain() -> Value {
    let mut modules = Vec::new();
    let mut sources = serde_json::Map::new();
    let mut add = |mut module: Value, source: String| {
        let hash = hex::encode(Sha256::digest(source.as_bytes()));
        module["source_sha256"] = json!(hash);
        assert!(sources.insert(hash, source.into()).is_none());
        modules.push(module);
    };
    add(
        json!({"role":"definitions","module_name":"PrimeSeq.Defs","imports":[PRIME_LIBRARY]}),
        "def PrimeSeq.two : Nat := 2\n".into(),
    );
    let mut dep = "PrimeSeq.Defs".to_owned();
    let mut term = "Nat.prime_two".to_owned();
    for i in 1..=CHAIN_LEN {
        let name = format!("PrimeSeq.Link{i}");
        let sig = format!("theorem {name}.main : Nat.Prime PrimeSeq.two");
        add(
            json!({"role":"proof","module_name":name,"imports":[PRIME_LIBRARY],"deps":[dep],"signatures":[sig]}),
            format!("{sig} := {term}\n"),
        );
        term = format!("{name}.main");
        dep = name;
    }
    let manifest = json!({"schema_version":1, "root":dep, "modules":modules}).to_string();
    let job = payload_for("mathlib-chain", "lean4:dag-l2", "env-v1", &manifest);
    json!({"request":job["request"], "manifest":manifest, "sources":sources,
        "submitter_member_id":job["submitter_member_id"]})
}

#[test]
fn mathlib_chain_has_a_real_dependency_at_every_step() {
    let body = mathlib_chain();
    let plan = pmev_scheduler::dag_l2::Plan::parse(body["manifest"].as_str().unwrap()).unwrap();
    let sources: BTreeMap<String, String> =
        serde_json::from_value(body["sources"].clone()).unwrap();
    plan.check_sources(&sources).unwrap();
    let modules: Vec<_> = plan.modules().collect();
    assert_eq!(modules.len(), CHAIN_LEN + 1);
    for (i, module) in modules.iter().enumerate().skip(1) {
        let previous = &modules[i - 1].module_name;
        assert_eq!(&module.deps, std::slice::from_ref(previous));
        let term = if i == 1 {
            "Nat.prime_two".to_string()
        } else {
            format!("{previous}.main")
        };
        assert!(sources[&module.source_sha256].ends_with(&format!(":= {term}\n")));
    }
}

/// Linux, isolated loopback only. Include pack construction separately from
/// request latency. RSS sums count shared mappings once per process.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs real Lean 4.36, Mathlib, exporter, replay, worker, and delegated user scopes"]
async fn real_dag_mathlib_chain_official_only() {
    let dirs: Vec<_> = std::env::split_paths(&setting("PMEV_MATHLIB_PATH")).collect();
    let start = Instant::now();
    let published = publish_mathlib_closure(&dirs, &[PRIME_LIBRARY], false).await;
    let packing = start.elapsed();
    let state = tempfile::tempdir().unwrap();
    let center = tempfile::tempdir().unwrap();
    let review = install_mathlib_official_only(
        center.path(),
        "env-v1",
        TOOLCHAIN,
        &dirs,
        &[PRIME_LIBRARY.into()],
        &published.key,
    );
    let trust = state.path().join("trust.json");
    fs::write(&trust, published.root.to_string()).unwrap();
    let mut vars = edge_vars_packs(state.path(), &identity_host().await, &published.packs);
    vars.insert(
        "PM_VERIFY_EDGE_PACK_TRUST_ROOT".into(),
        trust.to_str().unwrap().into(),
    );
    vars.insert(
        "PM_VERIFY_CENTRAL_REVIEW".into(),
        review.to_str().unwrap().into(),
    );
    enable_dag_lane(&mut vars);
    let server = launch_real_center(&vars).await;
    let dag = Host::new(server.address("DAG_L2"), DAG_SUBMIT.as_str());
    let home = tempfile::tempdir().unwrap();
    let config = home.path().join("worker.json");
    let exporter = setting("PMEV_KPROOF_EXPORT");
    let cfg = json!({
        "server_url":format!("http://{}", server.address("edge")),
        "toolchains": { TOOLCHAIN: setting("PMEV_TEST_LEAN") },
        "pack_trust_root": published.root, "disk_reserve_gb": 1,
        "yield": {"when_active":false, "pause_on_battery":false, "min_battery_percent":0},
        "kproof_export":{"program":exporter, "sha256":sha256(&exporter),"lean_version":"4.36.0"}
    });
    fs::write(&config, cfg.to_string()).unwrap();
    let body = mathlib_chain();
    let monitor = ProcessTreeMonitor::start(server.child.id());
    let setup = start.elapsed();
    let request = Instant::now();
    assert_eq!(dag.post("/v1/enqueue-dag", &body).await.0, 200);
    let worker = start_worker(home.path(), &config);
    monitor.set_worker_pid(worker.child.id());
    let signed = await_dag(&dag, &body, &server, &worker, 1800).await;
    let elapsed = request.elapsed();
    let memory = monitor.finish();
    assert_eq!(dag_modules(state.path()).len(), CHAIN_LEN);
    assert_eq!(dag.status("mathlib-chain").await.1["signed"], signed);
    assert!(memory.peak_server_tree_kib > 0 && memory.peak_worker_tree_kib > 0);
    println!("[dag-mathlib] proofs={CHAIN_LEN} modules={} packs={} packing_ms={} setup_including_packing_ms={} request_ms={} server_rss_kib={} worker_rss_kib={} simultaneous_rss_kib={}",
        published.module_count, published.packs.len(), packing.as_millis(), setup.as_millis(), elapsed.as_millis(),
        memory.peak_server_tree_kib, memory.peak_worker_tree_kib, memory.peak_combined_tree_kib);
}

const MIB_U64: u64 = 1 << 20;

async fn disk_file(
    State(root): State<Arc<PathBuf>>,
    UrlPath(name): UrlPath<String>,
    headers: HeaderMap,
) -> Response {
    if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains("..") {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let path = root.join(&name);
    let Ok(mut opened) = File::open(&path) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Ok(meta) = opened.metadata() else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let total = meta.len();
    let Some(range) = headers.get(header::RANGE) else {
        let mut buf = Vec::with_capacity(total as usize);
        if opened.read_to_end(&mut buf).is_err() {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        return Bytes::from(buf).into_response();
    };
    let range = range.to_str().unwrap().strip_prefix("bytes=").unwrap();
    let (from, to) = range.split_once('-').unwrap();
    let (from, to): (u64, u64) = (from.parse().unwrap(), to.parse().unwrap());
    let len = to - from + 1;
    opened.seek(SeekFrom::Start(from)).unwrap();
    let mut buf = Vec::with_capacity(len as usize);
    opened.take(len).read_to_end(&mut buf).unwrap();
    let content_range = format!("bytes {from}-{to}/{total}");
    (
        StatusCode::PARTIAL_CONTENT,
        [(header::CONTENT_RANGE, content_range)],
        Bytes::from(buf),
    )
        .into_response()
}

struct PublishedMathlib {
    packs: Vec<PackRef>,
    private: Option<Origin>,
    root: Value,
    key: SigningKey,
    module_count: usize,
    raw_bytes: u64,
    packed_bytes: u64,
    _pack_dir: tempfile::TempDir,
}

fn find_module_dir<'a>(mathlib_dirs: &'a [PathBuf], rel_stem: &str) -> Option<&'a Path> {
    mathlib_dirs
        .iter()
        .map(PathBuf::as_path)
        .find(|dir| dir.join(format!("{rel_stem}.olean")).is_file())
}

/// Discovers the exact transitive Mathlib import closure of `root_imports` via
/// `pmev_cas::relocator::module_imports`, relocates every `.olean` and `.ir` group into
/// non-overlapping `BASE_WINDOW` slots, builds signed `.lcas`/`.ltoc`/`.obao` packs on disk,
/// and serves them over loopback HTTP with `Range` support.
async fn publish_mathlib_closure(
    mathlib_dirs: &[PathBuf],
    root_imports: &[&str],
    private: bool,
) -> PublishedMathlib {
    let mut visited = BTreeSet::new();
    let mut queue: VecDeque<String> = root_imports.iter().map(|s| (*s).to_owned()).collect();
    let mut discovered: Vec<(String, PathBuf, String)> = Vec::new();
    while let Some(name) = queue.pop_front() {
        if !visited.insert(name.clone()) {
            continue;
        }
        let rel_stem = name.replace('.', "/");
        let Some(root_dir) = find_module_dir(mathlib_dirs, &rel_stem) else {
            // Modules from Lean stdlib (`Init`, `Std`, `Lean`, `Lake`) live in the worker's
            // local Lean toolchain directory and do not belong in Mathlib base packs.
            continue;
        };
        let olean = fs::read(root_dir.join(format!("{rel_stem}.olean"))).unwrap();
        let imports =
            module_imports(&olean).unwrap_or_else(|err| panic!("module_imports({name}): {err}"));
        for imp in imports {
            if !visited.contains(&imp) {
                queue.push_back(imp);
            }
        }
        discovered.push((name, root_dir.to_owned(), rel_stem));
    }
    assert!(
        !discovered.is_empty(),
        "no Mathlib modules discovered from imports {root_imports:?}"
    );
    discovered.sort_by(|a, b| a.0.cmp(&b.0));

    // Plan non-overlapping relocation slots across all discovered modules using metadata only.
    const OLEAN_EXTS: [&str; 3] = [".olean", ".olean.server", ".olean.private"];
    const IR_EXTS: [&str; 2] = [".ir.sig", ".ir"];
    let mut spans: Vec<(String, u64)> = Vec::with_capacity(discovered.len() * 2);
    let mut raw_lens: Vec<u64> = Vec::with_capacity(discovered.len());
    for (name, dir, rel_stem) in &discovered {
        let mut mod_raw = 0u64;
        let mut olean_span = 0u64;
        for ext in OLEAN_EXTS {
            let p = dir.join(format!("{rel_stem}{ext}"));
            if let Ok(meta) = fs::metadata(&p) {
                mod_raw += meta.len();
                olean_span += meta.len().next_multiple_of(REGION_ALIGN);
            }
        }
        spans.push((format!("{name}.olean"), olean_span));

        let mut ir_span = 0u64;
        let mut ir_count = 0usize;
        for ext in IR_EXTS {
            let p = dir.join(format!("{rel_stem}{ext}"));
            if let Ok(meta) = fs::metadata(&p) {
                mod_raw += meta.len();
                ir_span += meta.len().next_multiple_of(REGION_ALIGN);
                ir_count += 1;
            }
        }
        assert!(
            ir_count == 0 || ir_count == 2,
            "{name}: expected both .ir.sig and .ir or neither"
        );
        if ir_count == 2 {
            spans.push((format!("{name}.ir"), ir_span));
        }
        raw_lens.push(mod_raw);
    }
    let table = SlotTable::plan(&SlotTable::default(), spans).unwrap();
    let total_raw: u64 = raw_lens.iter().sum();
    let ranges = plan_packs(&raw_lens, 256 * MIB_U64);

    let key = SigningKey::from_bytes(&[1; 32]);
    let online = SigningKey::from_bytes(&[3; 32]);
    let public = |k: &SigningKey| k.verifying_key().to_bytes();
    let root = json!({
        "version": 1,
        "base_keys": [hex::encode(public(&key))],
        "base_threshold": 1,
        "extension_keys": [hex::encode(public(&online))],
        "extension_threshold": 1,
    });

    let pack_dir = tempfile::tempdir().unwrap();
    let (base_url, private) = if private {
        let origin = Origin::serve(pack_dir.path()).await;
        (origin.packs_url(), Some(origin))
    } else {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let serve_root = Arc::new(pack_dir.path().to_owned());
        let app = axum::Router::new()
            .route("/{name}", axum::routing::get(disk_file))
            .with_state(serve_root);
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (base_url, None)
    };

    let threads = std::thread::available_parallelism()
        .map_or(1, usize::from)
        .min(8);
    let mut packs = Vec::with_capacity(ranges.len());
    let mut total_packed = 0u64;

    struct RelocatedModule {
        name: String,
        layout: ModuleLayout,
        files: Vec<(FileKind, Vec<u8>)>,
    }

    for (pack_idx, range) in ranges.into_iter().enumerate() {
        let slice = &discovered[range];
        let next = AtomicUsize::new(0);
        let relocated: Vec<RelocatedModule> = {
            let batches: Vec<Vec<(usize, RelocatedModule)>> = std::thread::scope(|scope| {
                let handles: Vec<_> = (0..threads)
                    .map(|_| {
                        scope.spawn(|| {
                            let mut local = Vec::new();
                            loop {
                                let i = next.fetch_add(1, Ordering::Relaxed);
                                if i >= slice.len() {
                                    return local;
                                }
                                let (ref name, ref dir, ref rel_stem) = slice[i];
                                let mut olean_raw = Vec::with_capacity(3);
                                for ext in OLEAN_EXTS {
                                    let p = dir.join(format!("{rel_stem}{ext}"));
                                    if p.is_file() {
                                        olean_raw.push(fs::read(p).unwrap());
                                    }
                                }
                                let olean_views: Vec<&[u8]> =
                                    olean_raw.iter().map(Vec::as_slice).collect();
                                let is_module = check_module_parts(&olean_views)
                                    .unwrap_or_else(|e| panic!("check_module_parts({name}): {e}"));
                                let olean_slot = table.get(&format!("{name}.olean")).unwrap();
                                let (moved_olean, _) =
                                    relocate_group(&olean_views, olean_slot.base)
                                        .unwrap_or_else(|e| panic!("relocate olean({name}): {e}"));

                                let mut files: Vec<(FileKind, Vec<u8>)> = Vec::with_capacity(5);
                                let mut olean_iter = moved_olean.into_iter();
                                files.push((FileKind::Olean, olean_iter.next().unwrap()));
                                if is_module {
                                    files.push((FileKind::OleanServer, olean_iter.next().unwrap()));
                                    files
                                        .push((FileKind::OleanPrivate, olean_iter.next().unwrap()));
                                }

                                let ir_sig_path = dir.join(format!("{rel_stem}.ir.sig"));
                                let ir_path = dir.join(format!("{rel_stem}.ir"));
                                if ir_sig_path.is_file() && ir_path.is_file() {
                                    let ir_sig = fs::read(ir_sig_path).unwrap();
                                    let ir = fs::read(ir_path).unwrap();
                                    let ir_slot = table.get(&format!("{name}.ir")).unwrap();
                                    let (moved_ir, _) =
                                        relocate_group(&[&ir_sig, &ir], ir_slot.base)
                                            .unwrap_or_else(|e| panic!("relocate ir({name}): {e}"));
                                    let mut ir_iter = moved_ir.into_iter();
                                    let moved_sig = ir_iter.next().unwrap();
                                    let moved_body = ir_iter.next().unwrap();
                                    // `FileKind::ALL` order puts `Ir` before `IrSig`.
                                    files.push((FileKind::Ir, moved_body));
                                    files.push((FileKind::IrSig, moved_sig));
                                }

                                local.push((
                                    i,
                                    RelocatedModule {
                                        name: name.clone(),
                                        layout: if is_module {
                                            ModuleLayout::WithSidecars
                                        } else {
                                            ModuleLayout::Plain
                                        },
                                        files,
                                    },
                                ));
                            }
                        })
                    })
                    .collect();
                handles.into_iter().map(|h| h.join().unwrap()).collect()
            });
            let mut indexed: Vec<(usize, RelocatedModule)> =
                batches.into_iter().flatten().collect();
            indexed.sort_by_key(|(i, _)| *i);
            indexed.into_iter().map(|(_, m)| m).collect()
        };

        let pack_id = format!("mathlib-p11-{pack_idx:04}");
        let inputs: Vec<ModuleInput<'_>> = relocated
            .iter()
            .map(|m| ModuleInput {
                name: &m.name,
                layout: m.layout,
                files: m
                    .files
                    .iter()
                    .map(|(kind, data)| FileInput { kind: *kind, data })
                    .collect(),
            })
            .collect();
        let spec = PackSpec {
            pack_id: &pack_id,
            toolchain: TOOLCHAIN,
            epoch: 1,
            zstd_level: 1,
        };
        let built = build_pack(&spec, &inputs, None)
            .unwrap_or_else(|err| panic!("build_pack({pack_id}): {err}"));
        let manifest = sign_manifest(&built.manifest, std::slice::from_ref(&key)).unwrap();
        let outboard = built.outboard.encode();
        let lcas_name = format!("{pack_id}.lcas");
        let manifest_name = format!("{pack_id}.ltoc");
        let outboard_name = format!("{pack_id}.obao");
        fs::write(pack_dir.path().join(&lcas_name), &built.lcas).unwrap();
        fs::write(pack_dir.path().join(&manifest_name), &manifest).unwrap();
        fs::write(pack_dir.path().join(&outboard_name), &outboard).unwrap();

        let lcas_len = built.lcas.len() as u64;
        total_packed += lcas_len;
        packs.push(PackRef {
            pack_id,
            bao_root: built.outboard.root().to_hex().to_string(),
            size: lcas_len,
            r2_url: format!("{base_url}/{lcas_name}"),
            manifest_url: format!("{base_url}/{manifest_name}"),
            manifest_size: manifest.len() as u32,
            outboard_url: format!("{base_url}/{outboard_name}"),
            dictionary_url: None,
            p2p_peers: Vec::new(),
        });
    }

    PublishedMathlib {
        packs,
        private,
        root,
        key,
        module_count: discovered.len(),
        raw_bytes: total_raw,
        packed_bytes: total_packed,
        _pack_dir: pack_dir,
    }
}

#[derive(Default, Clone)]
struct MemorySnapshot {
    peak_server_tree_kib: u64,
    peak_worker_tree_kib: u64,
    peak_combined_tree_kib: u64,
    server_by_name_hwm_kib: BTreeMap<String, u64>,
    worker_by_name_hwm_kib: BTreeMap<String, u64>,
}

/// Samples Linux `/proc/<pid>/status` every 200 ms to observe real process-tree RSS and
/// per-process `VmHWM` for server (including `kproof-replay` and `CenterCompiler` sandbox)
/// and worker (including `lean` and `kproof-export`).
struct ProcessTreeMonitor {
    worker_pid: Arc<AtomicU32>,
    stop: Arc<AtomicBool>,
    stats: Arc<Mutex<MemorySnapshot>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl ProcessTreeMonitor {
    fn start(server_pid: u32) -> Self {
        let worker_pid = Arc::new(AtomicU32::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let stats = Arc::new(Mutex::new(MemorySnapshot::default()));
        let worker_ref = Arc::clone(&worker_pid);
        let stop_ref = Arc::clone(&stop);
        let stats_ref = Arc::clone(&stats);
        let thread = std::thread::spawn(move || {
            while !stop_ref.load(Ordering::Relaxed) {
                sample_proc_trees(server_pid, worker_ref.load(Ordering::Relaxed), &stats_ref);
                std::thread::sleep(Duration::from_millis(200));
            }
            sample_proc_trees(server_pid, worker_ref.load(Ordering::Relaxed), &stats_ref);
        });
        Self {
            worker_pid,
            stop,
            stats,
            thread: Some(thread),
        }
    }

    fn set_worker_pid(&self, pid: u32) {
        self.worker_pid.store(pid, Ordering::Relaxed);
    }

    fn finish(mut self) -> MemorySnapshot {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
        self.stats.lock().unwrap().clone()
    }
}

impl Drop for ProcessTreeMonitor {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(target_os = "linux")]
fn sample_proc_trees(server_pid: u32, worker_pid: u32, stats: &Mutex<MemorySnapshot>) {
    struct ProcEntry {
        ppid: u32,
        name: String,
        rss_kib: u64,
        hwm_kib: u64,
    }
    let Ok(entries) = fs::read_dir("/proc") else {
        return;
    };
    let mut table: HashMap<u32, ProcEntry> = HashMap::new();
    let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
    for entry in entries.flatten() {
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let Ok(pid) = name.parse::<u32>() else {
            continue;
        };
        let Ok(text) = fs::read_to_string(entry.path().join("status")) else {
            continue;
        };
        let mut proc_name = String::new();
        let mut ppid = 0u32;
        let mut rss_kib = 0u64;
        let mut hwm_kib = 0u64;
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("Name:") {
                proc_name = rest.trim().to_owned();
            } else if let Some(rest) = line.strip_prefix("PPid:") {
                ppid = rest.trim().parse().unwrap_or(0);
            } else if let Some(rest) = line.strip_prefix("VmRSS:") {
                rss_kib = rest
                    .split_whitespace()
                    .next()
                    .and_then(|n| n.parse().ok())
                    .unwrap_or(0);
            } else if let Some(rest) = line.strip_prefix("VmHWM:") {
                hwm_kib = rest
                    .split_whitespace()
                    .next()
                    .and_then(|n| n.parse().ok())
                    .unwrap_or(0);
            }
        }
        children.entry(ppid).or_default().push(pid);
        table.insert(
            pid,
            ProcEntry {
                ppid,
                name: proc_name,
                rss_kib,
                hwm_kib,
            },
        );
    }

    let collect_tree = |root: u32, by_name: &mut BTreeMap<String, u64>| -> u64 {
        if root == 0 {
            return 0;
        }
        let mut total_rss = 0u64;
        let mut stack = vec![root];
        let mut seen = BTreeSet::new();
        while let Some(pid) = stack.pop() {
            if !seen.insert(pid) {
                continue;
            }
            if let Some(info) = table.get(&pid) {
                let _ = info.ppid;
                total_rss += info.rss_kib;
                let peak = info.hwm_kib.max(info.rss_kib);
                let slot = by_name.entry(info.name.clone()).or_insert(0);
                *slot = (*slot).max(peak);
            }
            if let Some(kids) = children.get(&pid) {
                stack.extend(kids.iter().copied());
            }
        }
        total_rss
    };

    let mut snap = stats.lock().unwrap();
    let server_rss = collect_tree(server_pid, &mut snap.server_by_name_hwm_kib);
    let worker_rss = collect_tree(worker_pid, &mut snap.worker_by_name_hwm_kib);
    snap.peak_server_tree_kib = snap.peak_server_tree_kib.max(server_rss);
    snap.peak_worker_tree_kib = snap.peak_worker_tree_kib.max(worker_rss);
    snap.peak_combined_tree_kib = snap
        .peak_combined_tree_kib
        .max(server_rss.saturating_add(worker_rss));
}

#[cfg(not(target_os = "linux"))]
fn sample_proc_trees(_server_pid: u32, _worker_pid: u32, _stats: &Mutex<MemorySnapshot>) {}

fn parse_header_imports(source: &str) -> Vec<&str> {
    let mut imports = Vec::new();
    for line in source.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("import ") {
            if let Some(module) = rest.split_whitespace().next() {
                imports.push(module);
            }
        } else if !trimmed.is_empty() && !trimmed.starts_with("--") {
            break;
        }
    }
    imports
}

fn edge_vars_packs(state: &Path, host_origin: &str, packs: &[PackRef]) -> Vars {
    let mut vars = edge_vars(state, host_origin, &unused_pack());
    let file = state.join("environments.json");
    let environments = json!({
        "env-v1": {
            "toolchain": TOOLCHAIN,
            "base_packs": packs,
        },
    });
    fs::write(&file, environments.to_string()).unwrap();
    vars.insert(
        "PM_VERIFY_EDGE_ENVIRONMENTS".into(),
        file.to_str().unwrap().into(),
    );
    vars
}

/// Real cross-process full-Mathlib end-to-end test in D46 official-only mode (no `PMEV_SIEVE`):
/// - `pmev-worker` downloads signed Mathlib packs over HTTP, compiles real `p11.lean`
///   (`companionMat_apply_ite`) inside the Linux sandbox, exports `.kproof` via `kproof-export`,
///   and uploads it to `pmev-server`.
/// - `pmev-server` verifies via `guard_v2` + sandbox `CenterCompiler` + `statement_lock` +
///   official Lean 4.36.0 `kproof-replay` (preloaded with `Mathlib`) and signs a `Passed`
///   receipt validated by unmodified upstream `pm_host_judge::verify_signed_status`.
/// - Negative check on the same live Mathlib server: replaying the valid `p11` `.kproof`
///   against a mutated false Mathlib statement is rejected (`invalid` metric increments,
///   never signed `Passed`).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs pmev-worker, a sandbox, PMEV_TEST_LEAN, PMEV_MATHLIB_PATH, PMEV_KPROOF_EXPORT and PMEV_REPLAY (about 12 GiB RAM)"]
async fn real_worker_real_lean_real_server_mathlib_official_only() {
    run_mathlib(false).await;
}

/// Same p11 pass and misbound replay, with private signed downloads and proof PUT.
/// Set PMEV_PRELOAD to the comma-separated p11 imports for a smaller preload.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs Linux user scopes, pmev-worker, PMEV_TEST_LEAN, PMEV_MATHLIB_PATH, PMEV_KPROOF_EXPORT and PMEV_REPLAY"]
async fn real_worker_real_lean_real_server_mathlib_r2_official_only() {
    run_mathlib(true).await;
}

async fn run_mathlib(private: bool) {
    let e2e_start = Instant::now();
    let mathlib_dirs: Vec<PathBuf> = std::env::split_paths(&setting("PMEV_MATHLIB_PATH")).collect();
    assert!(
        !mathlib_dirs.is_empty(),
        "PMEV_MATHLIB_PATH must contain at least one directory"
    );
    let preload: Vec<String> = std::env::var("PMEV_PRELOAD")
        .unwrap_or_else(|_| "Mathlib".into())
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    assert!(!preload.is_empty(), "PMEV_PRELOAD must not be empty");

    let cases_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../pmev-arbiter/src/final_review/tests/mathlib_cases");
    let p11_source = fs::read_to_string(cases_dir.join("p11.lean")).unwrap();
    let p11_signature = fs::read_to_string(cases_dir.join("p11.signature")).unwrap();
    let root_imports = parse_header_imports(&p11_source);
    assert!(
        !root_imports.is_empty(),
        "failed to parse imports from p11.lean"
    );

    // 1. Build signed Mathlib transitive-closure packs for the worker and serve them over HTTP.
    let pack_start = Instant::now();
    let published = publish_mathlib_closure(&mathlib_dirs, &root_imports, private).await;
    let pack_elapsed = pack_start.elapsed();
    println!(
        "[mathlib-e2e] worker closure: {} modules in {} signed packs ({:.1} MiB raw -> {:.1} MiB .lcas) in {:.1?}",
        published.module_count,
        published.packs.len(),
        published.raw_bytes as f64 / MIB_U64 as f64,
        published.packed_bytes as f64 / MIB_U64 as f64,
        pack_elapsed,
    );

    // 2. Build D46 official-only central.json referencing Lean + Mathlib directly (no copy).
    let dir = tempfile::tempdir().unwrap();
    let origin = identity_host().await;
    let central_dir = tempfile::tempdir().unwrap();
    let sign_start = Instant::now();
    let review = install_mathlib_official_only(
        central_dir.path(),
        "env-v1",
        TOOLCHAIN,
        &mathlib_dirs,
        &preload,
        &published.key,
    );
    let sign_elapsed = sign_start.elapsed();
    println!(
        "[mathlib-e2e] signed central manifests for {} Mathlib dirs + Lean stdlib (preload={preload:?}) in {:.1?}",
        mathlib_dirs.len(),
        sign_elapsed,
    );

    let trust = dir.path().join("trust.json");
    fs::write(&trust, published.root.to_string()).unwrap();
    let mut vars = edge_vars_packs(dir.path(), &origin, &published.packs);
    vars.insert(
        "PM_VERIFY_EDGE_PACK_TRUST_ROOT".into(),
        trust.to_str().unwrap().into(),
    );
    vars.insert(
        "PM_VERIFY_CENTRAL_REVIEW".into(),
        review.to_str().unwrap().into(),
    );

    // 3. Start REAL pmev-server (D46 official-only mode, inside delegated cgroup scope).
    let server_start = Instant::now();
    let server = if let Some(origin) = &published.private {
        let ids = published
            .packs
            .iter()
            .map(|p| p.pack_id.as_str())
            .collect::<Vec<_>>();
        origin.start_server(dir.path(), vars, &ids)
    } else {
        let mut server_cmd = sandboxing(&common::real_server_binary());
        server_cmd.envs(&vars);
        Process::spawn(server_cmd)
    };
    let monitor = ProcessTreeMonitor::start(server.child.id());

    let host = Host::new(server.address("L1"), SUBMIT);
    let edge_addr = server.address("edge");
    let admin = Host::new(server.address("admin"), ADMIN);

    // Wait for central review (LeanInstall::verify + BaseInventory::verify + kproof-replay
    // full Mathlib preload + 7 counterexample self-tests) to become ready.
    let ready_deadline = Instant::now() + Duration::from_secs(360);
    loop {
        let log = checked_log(&server);
        if log.contains("no central review;") {
            panic!("central review failed to initialize:\n{log}");
        }
        if log.contains("central review is ready") {
            break;
        }
        assert!(
            Instant::now() < ready_deadline,
            "central review did not become ready within 360s:\n{log}"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let central_ready_elapsed = server_start.elapsed();
    assert!(
        server
            .log()
            .contains("official-only mode without secondary kernel (D46)"),
        "expected D46 official-only startup notice in server log:\n{}",
        checked_log(&server)
    );
    println!(
        "[mathlib-e2e] pmev-server central review ready (preload={preload:?}) in {:.1?}",
        central_ready_elapsed,
    );

    // 4. Enqueue real Mathlib p11 formal job and start real pmev-worker.
    let mut good = payload_for("mathlib-p11-good", FORMAL, "env-v1", &p11_source);
    good["signatures"] = json!([p11_signature]);
    good["allowed_imports"] = json!([]);
    assert_eq!(host.enqueue(&good).await.0, 200);

    let home = tempfile::tempdir().unwrap();
    let config = home.path().join("worker.json");
    let exporter = setting("PMEV_KPROOF_EXPORT");
    let worker_cfg = json!({
        "server_url": format!("http://{edge_addr}"),
        "toolchains": { TOOLCHAIN: setting("PMEV_TEST_LEAN") },
        "pack_trust_root": published.root,
        "disk_reserve_gb": 1,
        "yield": { "when_active": false, "pause_on_battery": false, "min_battery_percent": 0 },
        "kproof_export": {
            "program": exporter,
            "sha256": sha256(&exporter),
            "lean_version": "4.36.0",
        },
    });
    fs::write(&config, worker_cfg.to_string()).unwrap();

    let worker_start = Instant::now();
    let worker = if let Some(origin) = &published.private {
        origin.start_worker(&worker_binary(), home.path(), &config, WORKER_TOKEN)
    } else {
        start_worker(home.path(), &config)
    };
    monitor.set_worker_pid(worker.child.id());
    let both = [&server, &worker];

    // Wait for the worker's real .kproof to arrive at the server.
    let attachments = dir.path().join("edge").join("attachments");
    let certificate = until(
        360,
        "worker did not deliver p11 certificate",
        both,
        async || find_certificate(&attachments),
    )
    .await;
    let worker_prove_elapsed = worker_start.elapsed();
    println!(
        "[mathlib-e2e] pmev-worker downloaded signed packs, compiled p11.lean, exported & uploaded .kproof ({} bytes) in {:.1?}",
        certificate.len(),
        worker_prove_elapsed,
    );

    // Wait for pmev-server to finish central review (guard_v2 + sandbox CenterCompiler +
    // statement_lock + official kproof-replay) and sign Passed.
    let review_start = Instant::now();
    let status = until(360, "no central verdict on mathlib p11", both, async || {
        let status = judged(&host, &good).await;
        (!matches!(status, TrustedJobStatus::Pending { .. })).then_some(status)
    })
    .await;
    let central_review_elapsed = review_start.elapsed();
    assert!(
        matches!(&status, TrustedJobStatus::Completed { outcome, verified: true, .. } if outcome == "passed"),
        "expected verified Passed on mathlib p11\nserver:\n{}\nworker:\n{}",
        checked_log(&server),
        checked_log(&worker),
    );
    println!(
        "[mathlib-e2e] pmev-server signed Passed (verified by pm_host_judge) in {:.1?}",
        central_review_elapsed,
    );

    if let Some(origin) = &published.private {
        // The replay below uses a separate protocol client and a second claim.
        // Account for only the real worker's positive job here.
        let counts = origin
            .expect_transfers(&admin, 1, published.packs.len())
            .await;
        println!("[mathlib-e2e] private p11 transfer {counts:?}");
    }
    let worker_log = checked_log(&worker);
    drop(worker);

    // 5. Negative case on the same live Mathlib server: mutate companionMat_apply_ite to a
    // well-typed false theorem and replay the valid p11 .kproof against it.
    let mutated_source = p11_source.replace(
        "if i.1 = j.1 + 1 then 1 else if",
        "if i.1 = j.1 + 1 then 2 else if",
    );
    let mutated_sig = p11_signature.replace(
        "if i.1 = j.1 + 1 then 1 else if",
        "if i.1 = j.1 + 1 then 2 else if",
    );
    assert_ne!(
        mutated_source, p11_source,
        "p11.lean mutation must take effect"
    );
    assert_ne!(
        mutated_sig, p11_signature,
        "p11.signature mutation must take effect"
    );
    let mut tampered = payload_for("mathlib-p11-tampered", FORMAL, "env-v1", &mutated_source);
    tampered["signatures"] = json!([mutated_sig]);
    tampered["allowed_imports"] = json!([]);
    assert_eq!(host.enqueue(&tampered).await.0, 200);

    let negative_start = Instant::now();
    Node::new(&server, OTHER_TOKEN).deliver(&certificate).await;
    let reject_deadline = Instant::now() + Duration::from_secs(180);
    loop {
        let (code, metrics) = admin.get("/metrics").await;
        assert_eq!(code, 200);
        check_redacted(&metrics);
        if metrics.contains("pmev_central_reviews_total{result=\"invalid\"} 1\n") {
            assert!(
                metrics.contains("pmev_central_reviews_total{result=\"passed\"} 1\n"),
                "passed metric must remain 1:\n{metrics}"
            );
            break;
        }
        assert!(
            Instant::now() < reject_deadline,
            "server did not reject tampered Mathlib proof:\n{}",
            checked_log(&server)
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let negative_elapsed = negative_start.elapsed();
    if let Some(origin) = &published.private {
        assert_eq!(origin.counts().rejected, 0);
    }
    let tampered_status = judged(&host, &tampered).await;
    assert!(
        matches!(tampered_status, TrustedJobStatus::Pending { .. }),
        "tampered Mathlib job must never be signed Passed:\n{}",
        checked_log(&server)
    );
    println!(
        "[mathlib-e2e] tampered Mathlib statement rejected (invalid=1, passed=1, never signed Passed) in {:.1?}",
        negative_elapsed,
    );

    let mem = monitor.finish();
    let total_elapsed = e2e_start.elapsed();
    println!(
        "[mathlib-e2e] SUMMARY:\n  \
         preload={preload:?}\n  \
         closure_pack={pack_elapsed:.1?} central_sign={sign_elapsed:.1?}\n  \
         server_ready={central_ready_elapsed:.1?} worker_prove={worker_prove_elapsed:.1?} \
         central_review={central_review_elapsed:.1?} negative_reject={negative_elapsed:.1?} \
         total={total_elapsed:.1?}\n  \
         peak_server_tree_rss={:.1} MiB peak_worker_tree_rss={:.1} MiB peak_combined_rss={:.1} MiB\n  \
         server_proc_hwm_mib={:?}\n  \
         worker_proc_hwm_mib={:?}",
        mem.peak_server_tree_kib as f64 / 1024.0,
        mem.peak_worker_tree_kib as f64 / 1024.0,
        mem.peak_combined_tree_kib as f64 / 1024.0,
        mem.server_by_name_hwm_kib
            .iter()
            .map(|(k, v)| (k.as_str(), *v / 1024))
            .collect::<BTreeMap<_, _>>(),
        mem.worker_by_name_hwm_kib
            .iter()
            .map(|(k, v)| (k.as_str(), *v / 1024))
            .collect::<BTreeMap<_, _>>(),
    );

    let server_log = checked_log(&server);
    assert!(
        !server_log.contains(WORKER_TOKEN)
            && !worker_log.contains(WORKER_TOKEN)
            && !server_log.contains(OTHER_TOKEN)
            && !worker_log.contains(OTHER_TOKEN),
        "secret token leaked into logs"
    );
}

// A genuinely private dependency in a signed external base. User submissions
// stay within Mode-M. The independent right branch only needs the definition.
#[cfg(target_os = "linux")]
fn private_base_diamond() -> Value {
    let mut modules = vec![];
    let mut sources = serde_json::Map::new();
    let mut add = |mut module: Value, source: String| {
        let hash = hex::encode(Sha256::digest(source.as_bytes()));
        module["source_sha256"] = json!(hash);
        assert!(sources.insert(hash, source.into()).is_none());
        modules.push(module);
    };
    add(
        json!({"module_name":"Trial.Defs","role":"definitions","imports":["Init"]}),
        "def Trial.two : Nat := 1 + 1\n".to_owned(),
    );
    for (name, deps, import, prop, proof) in [
        (
            "Trial.Left",
            vec!["Trial.Defs"],
            "Vault",
            "Vault.value = Trial.two",
            "rfl",
        ),
        (
            "Trial.Right",
            vec!["Trial.Defs"],
            "Init",
            "Trial.two + 1 = 3",
            "rfl",
        ),
        (
            "Trial.Root",
            vec!["Trial.Left", "Trial.Right"],
            "Vault",
            "Vault.value + 1 = 3",
            "Eq.trans (congrArg (fun n : Nat => n + 1) Trial.Left.main) Trial.Right.main",
        ),
    ] {
        let sig = format!("theorem {name}.main : {prop}");
        add(
            json!({"module_name":name,"role":"proof","imports":[import],"deps":deps,
            "signatures":[sig]}),
            format!("{sig} := {proof}\n"),
        );
    }
    let manifest = json!({"schema_version":1,"root":"Trial.Root","modules":modules}).to_string();
    let parent = payload_for("private-diamond", "lean4:dag-l2", "env-v1", &manifest);
    json!({"request":parent["request"],"manifest":manifest,"sources":sources,
            "submitter_member_id":parent["submitter_member_id"]})
}

#[cfg(target_os = "linux")]
fn build_vault(path: &Path, n: u32) {
    assert!(matches!(n, 2 | 3));
    fs::create_dir(path).unwrap();
    let source = format!(
        "module\nprivate def secretN : Nat := {n}\npublic def Vault.value : Nat := secretN\n"
    );
    fs::write(path.join("Vault.lean"), source).unwrap();
    let code = Command::new(setting("PMEV_TEST_LEAN").join("bin/lean"))
        .current_dir(path)
        .args(["-j1", "-o", "Vault.olean", "Vault.lean"])
        .status()
        .unwrap();
    assert!(code.success());
    for suffix in ["olean", "olean.server", "olean.private", "ir", "ir.sig"] {
        assert!(
            path.join(format!("Vault.{suffix}"))
                .metadata()
                .unwrap()
                .len()
                > 0
        );
    }
}

#[cfg(target_os = "linux")]
async fn assert_changed_library_refused(vars: &Vars, label: &str) {
    let mut cmd = sandboxing(&common::real_server_binary());
    cmd.envs(vars);
    let mut probe = Process::spawn(cmd);
    let deadline = Instant::now() + Duration::from_secs(240);
    while probe.child.try_wait().unwrap().is_none() {
        assert!(
            Instant::now() < deadline && !probe.log().contains("listener="),
            "altered signed input unexpectedly served"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(!probe.child.wait().unwrap().success());
    let log = probe.rest();
    assert!(!log.contains("listener="));
    assert!(log.contains("DAG setup:"), "unrelated failure on {label}");
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs Linux user scopes, real Lean, exporter, replay, server and worker"]
async fn real_dag_private_base_and_sidecars() {
    let lab = tempfile::tempdir().unwrap();
    let base = lab.path().join("library");
    let other = lab.path().join("changed");
    build_vault(&base, 2);
    build_vault(&other, 3);
    let file = "Vault.olean.private";
    for public in ["Vault.olean", "Vault.olean.server"] {
        assert_eq!(sha256(&base.join(public)), sha256(&other.join(public)));
    }
    assert_ne!(sha256(&base.join(file)), sha256(&other.join(file)));
    let sidecar_bytes = base.join(file).metadata().unwrap().len();
    let dirs = [base.clone()];
    let published = publish_mathlib_closure(&dirs, &["Vault"], false).await;
    assert_eq!(published.module_count, 1);
    assert_eq!(published.packs.len(), 1);
    let state = tempfile::tempdir().unwrap();
    let center = tempfile::tempdir().unwrap();
    let review = install_mathlib_official_only(
        center.path(),
        "env-v1",
        TOOLCHAIN,
        &dirs,
        &["Vault".to_owned()],
        &published.key,
    );
    let trust = state.path().join("trust.json");
    fs::write(&trust, published.root.to_string()).unwrap();
    let mut vars = edge_vars_packs(state.path(), &identity_host().await, &published.packs);
    vars.insert(
        "PM_VERIFY_EDGE_PACK_TRUST_ROOT".to_owned(),
        trust.to_str().unwrap().to_owned(),
    );
    vars.insert(
        "PM_VERIFY_CENTRAL_REVIEW".to_owned(),
        review.to_str().unwrap().to_owned(),
    );
    enable_dag_lane(&mut vars);
    let server = launch_real_center(&vars).await;
    let dag = Host::new(server.address("DAG_L2"), DAG_SUBMIT.as_str());
    let home = tempfile::tempdir().unwrap();
    let config = home.path().join("worker.json");
    let exporter = setting("PMEV_KPROOF_EXPORT");
    let cfg = json!({"server_url":format!("http://{}",server.address("edge")),
        "toolchains": {TOOLCHAIN:setting("PMEV_TEST_LEAN")},
        "pack_trust_root":published.root,"disk_reserve_gb":1,
        "yield":{"when_active":false,"pause_on_battery":false,"min_battery_percent":0},
        "kproof_export":{"program":exporter,"sha256":sha256(&exporter),"lean_version":"4.36.0"}});
    fs::write(&config, cfg.to_string()).unwrap();
    let body = private_base_diamond();
    let t = Instant::now();
    assert_eq!(dag.post("/v1/enqueue-dag", &body).await.0, 200);
    let worker = start_worker(home.path(), &config);
    let signed = await_dag(&dag, &body, &server, &worker, 600).await;
    let request = t.elapsed();
    let n = dag_modules(state.path()).len();
    assert_eq!(n, 3);
    assert_eq!(
        dag.post("/v1/enqueue-dag", &body).await.1["status"],
        "replayed"
    );
    assert!(dag.status("private-diamond").await.1["signed"] == signed);
    assert_eq!(dag_modules(state.path()).len(), 3);
    drop(worker);
    drop(server);
    // The original library is a disposable test copy. Never mix two compiled families.
    let missing = lab.path().join("hold.private");
    fs::rename(base.join(file), &missing).unwrap();
    assert_changed_library_refused(&vars, "missing").await;
    fs::rename(missing, base.join(file)).unwrap();
    fs::rename(&base, lab.path().join("correct")).unwrap();
    fs::rename(&other, &base).unwrap();
    assert_changed_library_refused(&vars, "changed").await;
    // Control: an unmodified base must reopen this same store with its original result.
    fs::rename(&base, &other).unwrap();
    fs::rename(lab.path().join("correct"), &base).unwrap();
    let recovered = launch_real_center(&vars).await;
    let dag = Host::new(recovered.address("DAG_L2"), DAG_SUBMIT.as_str());
    let (code, view) = dag.status("private-diamond").await;
    assert_eq!(code, 200);
    assert!(view["signed"] == signed);
    assert!(mac_is_valid(&DAG_KEY, &view["signed"]));
    println!("[private-diamond] packs=1 proofs={n} private_bytes={sidecar_bytes} request_ms={} replayed=1 missing_refused=1 changed_refused=1",request.as_millis());
}
