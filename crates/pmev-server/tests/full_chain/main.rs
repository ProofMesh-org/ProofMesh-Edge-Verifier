//! From the submission by the Host to the answer it believes, with the real server
//! process, its real database and, in the ignored test, the real `pmev-worker` process
//! with sandbox and Lean and the real central review with its compiler and both kernels.
//! Answers go through the unmodified judge of the Host.

#[path = "../central_files/mod.rs"]
mod central_files;
#[path = "../common/mod.rs"]
mod common;
mod formal_probation;
mod idle_formal;
mod mathlib_packs;
mod node;
#[allow(dead_code)] // The judge is copied whole.
#[path = "../../../../tests/pm_host_judge.rs"]
mod pm_host_judge;
mod process_tree;
#[path = "../common/r2_origin.rs"]
mod r2_origin;
mod worker;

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
use mathlib_packs::{edge_vars_packs, publish_mathlib_closure, MIB_U64};
use node::Node;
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
use process_tree::ProcessTreeMonitor;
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
use worker::*;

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

// Include cases at the crate root to preserve the original libtest names.
include!("central_review.rs");
include!("upgrade_rollback.rs");
include!("real_worker.rs");
include!("draft_probation.rs");
include!("consecutive.rs");
include!("dag.rs");
include!("mathlib.rs");
include!("private_base.rs");
