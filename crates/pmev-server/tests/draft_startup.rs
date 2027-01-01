//! A missing draft environment used to stop the server just after it announced
//! every listener. Exercise the real binary and independent Host traffic.
mod common;

use common::*;
use pmev_contract::edge_v2::{edge_worker_id, EdgeMessage, PATH_CLAIM, PATH_HEARTBEAT};
use pmev_contract::pm_v1::DRAFT_CAPABILITY;
use serde_json::{json, Value};
use std::path::Path;
use std::process::Command;
use std::time::Duration;

#[derive(Clone, Copy, Debug)]
enum Layout {
    Matched,
    GlueOnly,
    Mismatched,
    NoL1,
    MultipleEnvironments,
}

fn spawn(state: &Path, vars: Vars) -> Process {
    // In particular, never inherit central review, pack trust, or callback settings.
    let mut command = Command::new(env!("CARGO_BIN_EXE_pmev-server"));
    command
        .env_clear()
        .current_dir(state)
        .envs(vars)
        .env("NO_PROXY", "*")
        .env("PMEV_TOKIO_WORKER_THREADS", "2")
        .env("TEMP", state)
        .env("TMP", state);
    #[cfg(windows)]
    for name in ["SystemRoot", "WINDIR"] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    Process::spawn(command)
}

fn configuration(
    state: &Path,
    origin: &str,
    layout: Layout,
    flag: Option<&str>,
) -> (Vars, &'static str) {
    let mut pack = unused_pack();
    pack["r2_url"] = json!(format!("{origin}/base.pack"));
    pack["manifest_url"] = json!(format!("{origin}/base.json"));
    pack["outboard_url"] = json!(format!("{origin}/base.obao"));
    let mut vars = edge_vars(state, origin, &pack);
    if let Some(value) = flag {
        vars.insert("PM_VERIFY_EDGE_DRAFT_PROBATION".into(), value.into());
    }
    let lane = match layout {
        Layout::Matched => "L1",
        Layout::GlueOnly => {
            vars.insert("PM_VERIFY_CAPABILITY".into(), "lean4:l1-glue".into());
            "L1_GLUE"
        }
        Layout::Mismatched => {
            vars.insert("PM_VERIFY_ENVIRONMENT".into(), "env-other".into());
            "L1"
        }
        Layout::NoL1 => {
            vars.insert("PM_VERIFY_CAPABILITY".into(), "lean4:l2".into());
            vars.insert("PM_VERIFY_WORKER_ID".into(), "l2-worker".into());
            "L2"
        }
        Layout::MultipleEnvironments => {
            let file = &vars["PM_VERIFY_EDGE_ENVIRONMENTS"];
            let mut envs: Value = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
            envs["env-ax"] = envs["env-v1"].clone();
            envs["env-ax"]["toolchain"] = json!("leanprover/lean4:v4.35.0");
            envs["env-ax"]["base_packs"][0]["pack_id"] = json!("unused-ax");
            envs["env-ax"]["base_packs"][0]["bao_root"] = json!("cd".repeat(32));
            std::fs::write(file, envs.to_string()).unwrap();
            "L1"
        }
    };
    (vars, lane)
}

async fn check(layout: Layout, flag: Option<&str>) {
    eprintln!("starting {layout:?}, PM_VERIFY_EDGE_DRAFT_PROBATION={flag:?}");
    let dir = tempfile::tempdir().unwrap();
    let origin = identity_host_with_role("draft_verifier").await;
    let (vars, lane) = configuration(dir.path(), &origin, layout, flag);
    let mut process = spawn(dir.path(), vars);
    let primary = Host::new(process.address(lane), SUBMIT);
    let axioms = Host::new(process.address("AXIOMS"), AX_SUBMIT);
    let admin = Host::new(process.address("admin"), ADMIN);
    let token = "pmt_startup0123456789abcdef";
    let worker = edge_worker_id(token);
    let edge = Host::new(process.address("edge"), token);

    let before = axioms_payload("before");
    assert_eq!(axioms.enqueue(&before).await.1["status"], "enqueued");
    let matched = matches!(layout, Layout::Matched | Layout::MultipleEnvironments);
    // Glue also accepts draft submissions. Pausing the assessment there
    // must not silently admit an untested member to the business queue.
    let queued = flag == Some("1") && !matches!(layout, Layout::NoL1);
    if queued {
        let mut draft = payload("business-draft");
        draft["request"]["capability"] = json!(DRAFT_CAPABILITY);
        if matches!(layout, Layout::Mismatched) {
            draft["request"]["environment_id"] = json!("env-other");
        }
        draft["allow_sorry"] = json!(true);
        assert_eq!(primary.enqueue(&draft).await.1["status"], "enqueued");
    }
    let heartbeat = first_heartbeat(&worker).encode().unwrap();
    assert_eq!(edge.post_bytes(PATH_HEARTBEAT, heartbeat).await.0, 200);

    // No checker is configured. Keep the original three-second observation
    // window even if a server immediately answers the claim.
    let claim = claim_request(&worker, DRAFT_CAPABILITY, 3)
        .encode()
        .unwrap();
    let (reply, ()) = tokio::join!(
        edge.post_bytes(PATH_CLAIM, claim),
        tokio::time::sleep(Duration::from_secs(3)),
    );
    assert_eq!(reply.0, 204, "{layout:?}, flag={flag:?}");
    assert!(process.child.try_wait().unwrap().is_none());
    assert_eq!(primary.get("/healthz").await.0, 200);
    let (status, view) = axioms.status("before").await;
    assert_eq!(status, 200);
    assert_eq!(view["request"], before["request"]);
    assert_eq!(axioms.enqueue(&before).await.1["status"], "replayed");
    assert_eq!(
        axioms.enqueue(&axioms_payload("after")).await.1["status"],
        "enqueued"
    );
    if queued {
        assert_eq!(primary.status("business-draft").await.1["state"], "queued");
    }
    let (status, metrics) = admin.get("/metrics").await;
    assert_eq!(status, 200);
    assert!(metrics.contains("pmev_draft_probes_assigned_total 0\n"));
    if matched {
        assert!(metrics.contains("pmev_canary_checker_attached{lane=\"L1\"} 0\n"));
    }
    if matches!(layout, Layout::MultipleEnvironments) {
        assert!(metrics.contains("pmev_canary_checker_attached{lane=\"AXIOMS\"} 0\n"));
    }
    assert!(process.child.try_wait().unwrap().is_none());
    process.child.kill().unwrap();
    process.child.wait().unwrap();
    let log = process.rest();
    assert!(!log.contains(token));
    assert_eq!(
        log.contains("draft probation paused: no matching L1 environment"),
        flag == Some("1") && !matched,
        "{layout:?}, flag={flag:?}"
    );
}

#[tokio::test]
async fn matched_l1_without_a_checker() {
    check(Layout::Matched, None).await;
    check(Layout::Matched, Some("0")).await;
    check(Layout::Matched, Some("1")).await;
}

#[tokio::test]
async fn glue_only() {
    check(Layout::GlueOnly, Some("0")).await;
    check(Layout::GlueOnly, Some("1")).await;
}

#[tokio::test]
async fn unmatched_l1_environment() {
    check(Layout::Mismatched, Some("0")).await;
    check(Layout::Mismatched, Some("1")).await;
}

#[tokio::test]
async fn no_l1_family() {
    check(Layout::NoL1, Some("0")).await;
    check(Layout::NoL1, Some("1")).await;
}

#[tokio::test]
async fn multiple_environments_without_checkers() {
    check(Layout::MultipleEnvironments, Some("0")).await;
    check(Layout::MultipleEnvironments, Some("1")).await;
}
