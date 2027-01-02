//! 用假沙箱检查引擎的编排与归类；真机测试需要 Lean 工具链。

mod dependencies;
#[cfg(windows)]
mod home_orders;
mod http;
#[cfg(any(windows, target_os = "linux"))]
mod probe_startup;

use self::dependencies::{
    compile_dependency, importing, make_pack, olean, publish, signing_key, test_trust,
    with_source_dependency,
};
use self::http::{serve_dynamic, serve_files};
use super::pch::all_dependencies_are_module;
#[cfg(unix)]
use super::upload::upload;
use super::*;
use crate::kproof_exporter::ExportTool;
use crate::loop_runner::tests::{drive, job, quick, wait_until, Center, FakeHost, TOOLCHAIN};
use crate::loop_runner::{JobEngine, PrewarmOutcome};
use crate::pch_cache::{CanonicalHeader, HeaderKind};
use base64::Engine as _;
use pmev_cas::inflight_gate::InflightRawGate;
use pmev_cas::packfile::{sign_trust_root, UnpackerLimits};
use pmev_cas::r2_fetcher::FetchConfig;
use pmev_cas::relocator::relocate_group;
use pmev_contract::edge_v2::*;
use pmev_contract::kproof_meta::dag::KproofDag;
use pmev_contract::kproof_meta::{KPROOF_MAGIC, MAX_KPROOF_BYTES};
use pmev_contract::pm_v1::DRAFT_CAPABILITY;
use pmev_sandbox::limits::{ExecSpec, GIB};
use pmev_sandbox::outcome::{Captured, KillReason, Termination};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

// ---------------------------------------------------------------- 替身

type Respond = dyn Fn(&ExecSpec, &Limits) -> ExecReport + Send + Sync;

struct FakeSandbox {
    respond: Box<Respond>,
    runs: Arc<Mutex<Vec<ExecSpec>>>,
}

impl SandboxRunner for FakeSandbox {
    fn run(
        &self,
        spec: &ExecSpec,
        limits: &Limits,
        _: &AtomicBool,
    ) -> Result<ExecReport, SandboxError> {
        assert_eq!(fs::read_dir(&spec.scratch).unwrap().count(), 0);
        self.runs.lock().unwrap().push(spec.clone());
        Ok((self.respond)(spec, limits))
    }
}

fn report(termination: Termination, stdout: &str) -> ExecReport {
    ExecReport {
        termination,
        stdout: Captured {
            bytes: stdout.into(),
            truncated: false,
        },
        stderr: Captured::default(),
        outputs: Vec::new(),
        wall_time: Duration::from_secs(1),
        memory_limit_bytes: GIB,
        peak_memory_bytes: 100 * MIB,
        process_limit_hits: 0,
        scratch_exhausted: false,
    }
}

fn message(severity: &str, data: &str) -> String {
    serde_json::json!({
        "severity": severity, "data": data, "kind": "[anonymous]",
        "pos": {"line": 1, "column": 0}, "endPos": {"line": 1, "column": 1},
    })
    .to_string()
}

fn version_line() -> String {
    message("information", "ProofMeshSelfcheckLean:4.36.0\n")
}

fn proved() -> ExecReport {
    let axioms = message("information", "'t' depends on axioms: [propext]");
    report(
        Termination::Exited(0),
        &format!("{axioms}\n{}", version_line()),
    )
}

struct Bench {
    dir: tempfile::TempDir,
    runs: Arc<Mutex<Vec<ExecSpec>>>,
}

impl Bench {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let library = dir.path().join("toolchain/lib/lean");
        fs::create_dir_all(&library).unwrap();
        fs::write(library.join("Init.olean"), olean(1)).unwrap();
        let bin = dir.path().join("toolchain/bin");
        fs::create_dir_all(&bin).unwrap();
        fs::write(
            bin.join(if cfg!(windows) { "lean.exe" } else { "lean" }),
            "",
        )
        .unwrap();
        Self {
            dir,
            runs: Arc::default(),
        }
    }

    fn jobs(&self) -> PathBuf {
        self.dir.path().join("jobs")
    }

    fn runs(&self) -> Vec<ExecSpec> {
        self.runs.lock().unwrap().clone()
    }

    fn engine(
        &self,
        respond: impl Fn(&ExecSpec, &Limits) -> ExecReport + Send + Sync + 'static,
        exporter: Option<Box<dyn KproofExporter>>,
        trust: Option<TrustRoot>,
    ) -> LeanEngine {
        self.engine_with_trust_url(respond, exporter, trust, None)
    }

    fn trust_dir(&self) -> PathBuf {
        self.dir.path().join("state/trust-roots")
    }

    fn engine_with_trust_url(
        &self,
        respond: impl Fn(&ExecSpec, &Limits) -> ExecReport + Send + Sync + 'static,
        exporter: Option<Box<dyn KproofExporter>>,
        trust: Option<TrustRoot>,
        trust_root_base_url: Option<String>,
    ) -> LeanEngine {
        let toolchain = Toolchain::locate(TOOLCHAIN, &self.dir.path().join("toolchain")).unwrap();
        let sandbox = FakeSandbox {
            respond: Box::new(respond),
            runs: Arc::clone(&self.runs),
        };
        let ledger = trust.map(|root| TrustRootLedger::open(root, self.trust_dir()).unwrap());
        let config = EngineConfig {
            toolchains: BTreeMap::from([(TOOLCHAIN.to_owned(), toolchain)]),
            store: LocalStore::open(self.dir.path().join("cas"), GIB).unwrap(),
            jobs_root: self.jobs(),
            fetcher: local_fetcher(),
            trust: ledger,
            trust_root_base_url,
            threads: 2,
            home: None,
        };
        let mut engine = LeanEngine::new(config, Box::new(sandbox)).unwrap();
        engine.exporter = exporter;
        engine
    }
}

fn local_fetcher() -> HttpFetcher {
    HttpFetcher::new(FetchConfig {
        allow_loopback_http: true,
        ..FetchConfig::default()
    })
}

fn control() -> JobControl {
    JobControl::new(Instant::now() + Duration::from_secs(600))
}

fn pack_source(source: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(zstd::bulk::compress(source, 3).unwrap())
}

fn draft(source: &str) -> ClaimAssignment {
    let mut job = job(1);
    job.target_payload.assembled_lean_source_zst_b64 = pack_source(source.as_bytes());
    job
}

fn formal(source: &str) -> ClaimAssignment {
    let mut job = draft(source);
    job.execution_spec.capability = "lean4:l1".into();
    job.execution_spec.delivery_mode = DeliveryMode::KproofUploadUnder16Mb;
    job.target_payload.target_constants = vec!["t".into()];
    job
}

fn run(engine: &LeanEngine, job: &ClaimAssignment) -> EdgeResult {
    let control = control();
    let prepared = engine.prepare(job, &control).unwrap();
    *engine.execute(prepared, job, &control).result
}

#[track_caller]
fn fault(result: &EdgeResult) -> (FailureClass, String) {
    match result {
        EdgeResult::InfraFault(fault) => (
            fault.failure_class,
            fault.detail.clone().unwrap_or_default(),
        ),
        other => panic!("expected a fault, got {other:?}"),
    }
}

// 直接在 tests 作用域中注册用例，保留 lean_engine::tests::<用例名> 和现有筛选命令。
include!("draft.rs");
include!("packs.rs");
include!("formal.rs");
include!("dag.rs");
include!("real_lean.rs");
include!("trust_rotation.rs");
include!("pid_retry.rs");
include!("pch.rs");
include!("draft_module.rs");
