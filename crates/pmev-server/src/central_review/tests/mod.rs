//! The real guard, statement lock, store and signer, with real files from Lean. The kernels
//! are processes that speak the protocol but only say what a test tells them to.

mod fairness;
mod kernels;
mod recovery;
mod verdicts;

use super::*;
use crate::config::ServerConfig;
use crate::edge_api::settle::Settler;
use pmev_arbiter::final_review::StatementCompiler;
use pmev_arbiter::guard_v2::FrozenStatement;
use pmev_arbiter::kernel_pool::KProof;
use pmev_contract::edge_v2::NatType;
use pmev_contract::pm_v1::{InternalJobState, Receipt};
use pmev_contract::tier::MemoryTier;
use pmev_store::{
    ClaimFilter, JobSchedule, NewJob, StoreOptions, Submission, WorkerProfile, WorkerReport,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::fs;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;

/// The statements as the center compiles them, a proof of them, and a proof of less.
const STATEMENTS: &[u8] =
    include_bytes!("../../../../pmev-arbiter/src/statement_lock/samples/center.kproof.bin");
const PROOF: &[u8] =
    include_bytes!("../../../../pmev-arbiter/src/statement_lock/samples/good.kproof.bin");
const SOURCE: &str = "section
namespace ProofMesh.Node_a
theorem goal : 1 = 1 := by decide
end ProofMesh.Node_a
end
";

fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[derive(Default)]
struct Compiler {
    broken: AtomicBool,
}

impl StatementCompiler for Compiler {
    fn compile(&self, _: &str, _: &str, _: &FrozenStatement) -> Result<KProof, String> {
        if self.broken.load(Ordering::Relaxed) {
            return Err("no sandbox".into());
        }
        KProof::from_bytes(STATEMENTS.to_vec()).map_err(|error| error.to_string())
    }
}

struct Kernel {
    dir: tempfile::TempDir,
    program: PathBuf,
}

impl Kernel {
    fn new() -> Self {
        static BUILT: OnceLock<(tempfile::TempDir, PathBuf)> = OnceLock::new();
        let name = format!("kernel{}", std::env::consts::EXE_SUFFIX);
        let (_, built) = BUILT.get_or_init(|| {
            let dir = tempfile::tempdir().unwrap();
            let program = dir.path().join(&name);
            let source =
                Path::new(env!("CARGO_MANIFEST_DIR")).join("src/central_review/fake_kernel.rs");
            let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
            let status = Command::new(rustc)
                .args(["--edition=2021", "-o"])
                .args([&program, &source])
                .status()
                .unwrap();
            assert!(status.success());
            (dir, program)
        });
        let dir = tempfile::tempdir().unwrap();
        let program = dir.path().join(&name);
        fs::copy(built, &program).unwrap();
        Self { dir, program }
    }

    fn refuse(&self) {
        fs::write(self.dir.path().join("refuse"), "").unwrap();
    }

    /// Whether it lacks a constant that every proof uses.
    fn miss(&self, missing: bool) {
        let path = self.dir.path().join("missing");
        if missing {
            fs::write(path, "").unwrap();
        } else {
            fs::remove_file(path).unwrap();
        }
    }

    fn checks(&self) -> usize {
        fs::read_to_string(self.dir.path().join("checks"))
            .unwrap_or_default()
            .lines()
            .count()
    }

    fn sha256(&self) -> String {
        digest(&fs::read(&self.program).unwrap())
    }
}

fn lanes(state: &Path) -> Vec<LaneConfig> {
    let vars = [
        ("PM_VERIFY_STATE", state.to_str().unwrap()),
        ("PM_VERIFY_BIND", "127.0.0.1:0"),
        ("PM_VERIFY_ENVIRONMENT", "env-v1"),
        (
            "PM_VERIFY_SUBMIT_TOKEN",
            "unit-submit-token-0123456789abcdef-01",
        ),
        (
            "PM_VERIFY_RECEIPT_KEY",
            "unit-receipt-key-0123456789abcdef-001",
        ),
        ("PM_VERIFY_RECEIPT_KEY_ID", "k1"),
    ];
    let get = |name: &str| {
        let found = vars.iter().find(|(key, _)| *key == name);
        Ok(found.map(|(_, value)| (*value).to_owned()))
    };
    ServerConfig::load(&get).unwrap().lanes
}

struct Center {
    dir: tempfile::TempDir,
    store: Store,
    metrics: Arc<Metrics>,
    review: Arc<CentralReview>,
    compiler: Arc<Compiler>,
    sieve: Kernel,
    official: Kernel,
    /// Used up by a second start of the kernels.
    round: u32,
}

impl Center {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let options = StoreOptions {
            retry_backoff_ms: 1,
            member_backoff_ms: 1,
            max_central_attempts: 3,
            ..StoreOptions::default()
        };
        let store = Store::open(&dir.path().join("store"), options).unwrap();
        fs::create_dir_all(certificate_dir(dir.path())).unwrap();
        let metrics = Arc::new(Metrics::default());
        let review = Self::review(dir.path(), &store, &metrics);
        for name in ["a", "b", "c", "center"] {
            let profile = WorkerProfile {
                worker_id: format!("worker-{name}"),
                member_id: format!("member-{name}"),
                display_name: None,
                memory_tier: MemoryTier::T1_16G,
                total_ram_mb: 16_384,
                sandbox_cap_ram_mb: 8_192,
                zram_cap_mb: 0,
                cpu_logical_cores: 8,
                nat_type: NatType::Cone,
                uplink_kbps: 20_000,
                isp_region_tag: "test".into(),
                iroh_node_id: None,
            };
            store.register_worker(profile, now_ms()).unwrap();
        }
        Self {
            dir,
            store,
            metrics,
            review,
            compiler: Arc::default(),
            sieve: Kernel::new(),
            official: Kernel::new(),
            round: 0,
        }
    }

    fn review(state_dir: &Path, store: &Store, metrics: &Arc<Metrics>) -> Arc<CentralReview> {
        CentralReview::new(CentralReviewSetup {
            store: store.clone(),
            state_dir,
            lanes: &lanes(state_dir),
            metrics: metrics.clone(),
            wake: Arc::default(),
        })
        .unwrap()
    }

    /// As after a new start of the process: nothing but the store remembers.
    fn restart(&mut self) {
        self.review.close();
        self.review = Self::review(self.dir.path(), &self.store, &self.metrics);
    }

    fn enqueue(&self, id: &str) {
        self.enqueue_as("lean4:l1", id);
    }

    fn enqueue_as(&self, capability: &str, id: &str) {
        let payload = json!({
            "request": {
                "schema_version": 1, "request_id": id, "project_id": "p", "bench_id": "lean4",
                "manifest_version": "m1", "work_id": "w", "work_version": 1, "delivery_id": "d",
                "capability": capability, "environment_id": "env-v1",
                "content_sha256": digest(SOURCE.as_bytes()),
            },
            "source": SOURCE, "signatures": ["theorem goal : 1 = 1"], "allowed_imports": null,
            "submitter_member_id": "submitter", "target_module": "T",
        });
        let job = NewJob {
            lane_id: "L1".into(),
            payload: serde_json::from_value(payload).unwrap(),
            request_envelope: None,
            schedule: JobSchedule::default(),
        };
        self.store.enqueue(job, now_ms()).unwrap();
    }

    /// False if the member may not have the job.
    fn deliver(&self, name: &str, id: &str, certificate: &[u8]) -> bool {
        self.deliver_with_declared_size(name, id, certificate, certificate.len() as u64)
    }

    fn deliver_with_declared_size(
        &self,
        name: &str,
        id: &str,
        certificate: &[u8],
        size_bytes: u64,
    ) -> bool {
        let worker_id = format!("worker-{name}");
        let filter = ClaimFilter {
            lane_id: "L1".into(),
            worker_id: worker_id.clone(),
            capabilities: vec!["lean4:l1".into(), "lean4:dag-module".into()],
            ip_prefix_16: "203.0".into(),
            start_ttl_ms: 30_000,
            trusted: name == "center",
            memory_cap_mb: 8_192,
            request_id: Some(id.into()),
            environment_ids: vec!["env-v1".into()],
        };
        let Some(claimed) = self.store.claim(filter, now_ms()).unwrap() else {
            return false;
        };
        let lease = claimed.lease.lease_ref();
        self.store
            .start(&lease, &worker_id, 60_000, now_ms())
            .unwrap();
        let sha256 = digest(certificate);
        fs::write(certificate_dir(self.dir.path()).join(&sha256), certificate).unwrap();
        let submission = Submission {
            lease,
            worker_id,
            digest: digest(format!("{name} {id}").as_bytes()),
            report: WorkerReport::KproofUploaded { sha256, size_bytes },
        };
        self.store.submit(submission, now_ms()).unwrap();
        true
    }

    fn until(&self, what: &str, mut holds: impl FnMut(&Self) -> bool) {
        let start = Instant::now();
        loop {
            self.review.pass().unwrap();
            if holds(self) {
                return;
            }
            assert!(start.elapsed() < Duration::from_secs(60), "{what}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn state(&self, id: &str) -> InternalJobState {
        self.store.job("L1", id).unwrap().unwrap().state
    }

    fn settle(&self) {
        let lanes = lanes(self.dir.path());
        let settler = Settler::new(self.store.clone(), self.dir.path(), &lanes).unwrap();
        assert_eq!(settler.pass(), Ok(0));
    }

    /// What the Host gets, with a signature checked by the key of the lane.
    fn receipt(&self, id: &str) -> Receipt {
        let view = self.store.job_status("L1", id).unwrap().unwrap().view;
        let signed = view.signed.expect("a receipt");
        assert!(self.review.lanes["L1"].signer.verify(&signed));
        serde_json::from_str(&signed.payload).unwrap()
    }

    fn count(&self, line: &str) -> bool {
        let mut text = String::new();
        self.metrics.render(&mut text);
        text.lines().any(|l| l == line)
    }
}

const QUEUED: InternalJobState = InternalJobState::Queued;
const WAITING: InternalJobState = InternalJobState::VerifyingCentral;
const COMPLETED: InternalJobState = InternalJobState::Completed;
