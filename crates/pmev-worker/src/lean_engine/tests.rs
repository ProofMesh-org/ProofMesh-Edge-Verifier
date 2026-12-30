//! 用假沙箱检查引擎的编排与归类；末尾的真机测试需要 Lean 工具链。

use super::*;
use crate::kproof_exporter::ExportTool;
use crate::loop_runner::tests::{drive, job, quick, wait_until, Center, FakeHost, TOOLCHAIN};
use ed25519_dalek::SigningKey;
use pmev_cas::inflight_gate::InflightRawGate;
use pmev_cas::packfile::{
    build_pack, sign_manifest, sign_trust_root, FileInput, ModuleInput, ModuleLayout, PackSpec,
    UnpackerLimits,
};
use pmev_cas::r2_fetcher::FetchConfig;
use pmev_cas::relocator::relocate_group;
use pmev_contract::kproof_meta::dag::KproofDag;
use pmev_sandbox::limits::GIB;
use pmev_sandbox::outcome::{Captured, KillReason};
use std::collections::HashSet;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::AtomicBool;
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

// ---------------------------------------------------------------- 草稿

#[test]
fn a_draft_is_compiled_from_stdin_with_a_minimal_environment() {
    std::env::set_var("PMEV_ENGINE_TEST_SECRET", "pmt_do_not_leak");
    let bench = Bench::new();
    let engine = bench.engine(
        |_, limits| {
            assert_eq!(limits.memory_bytes, GIB);
            assert_eq!(limits.max_file_bytes, 16 * MIB);
            assert!(limits.wall_time <= Duration::from_secs(60));
            report(Termination::Exited(0), &version_line())
        },
        None,
        None,
    );
    let result = run(&engine, &draft("theorem t : True := trivial"));
    assert!(matches!(result, EdgeResult::DraftPassed(_)), "{result:?}");
    let runs = bench.runs();
    let [spec] = &runs[..] else {
        panic!("{} runs", runs.len())
    };
    assert_eq!(spec.stdin, b"theorem t : True := trivial");
    let args: Vec<_> = spec.args.iter().map(|arg| arg.to_str().unwrap()).collect();
    assert!(args.starts_with(&["-M", "1024", "-j", "2", "-DmaxHeartbeats=200000"]));
    assert_eq!(args.last(), Some(&"--stdin"));
    assert_eq!(spec.read_only.len(), 2);
    let shown = format!("{:?}", spec.env);
    assert!(spec.env.contains_key(std::ffi::OsStr::new("LEAN_PATH")));
    assert!(
        !shown.contains("SECRET") && !shown.contains("pmt_"),
        "{shown}"
    );
    // 工作区随任务一起消失。
    assert_eq!(fs::read_dir(bench.jobs()).unwrap().count(), 0);
}

#[test]
fn bad_assignments_are_declined_before_anything_runs() {
    let bench = Bench::new();
    let engine = bench.engine(|_, _| unreachable!(), None, None);
    let good = || draft("#eval 1");
    let refuse = |job: &ClaimAssignment| engine.prepare(job, &control()).err().unwrap();
    let mut other = good();
    other.execution_spec.toolchain = "leanprover/lean4:v4.35.0".into();
    assert_eq!(refuse(&other), DeclineReason::UnsupportedEnvironment);
    let mut quorum = formal("");
    quorum.execution_spec.delivery_mode = DeliveryMode::QuorumReceipt;
    assert_eq!(refuse(&quorum), DeclineReason::UnsupportedEnvironment);
    // 不是 base64、不是 zstd、不是 UTF-8，以及解压后超限的小文件。
    let bomb = pack_source(&vec![b' '; MAX_EDGE_SOURCE_BYTES + 1]);
    assert!(bomb.len() < 10_000);
    for source in ["***".to_owned(), "AAAA".into(), pack_source(&[0xff]), bomb] {
        let mut job = good();
        job.target_payload.assembled_lean_source_zst_b64 = source;
        assert_eq!(refuse(&job), DeclineReason::UnsupportedEnvironment);
    }
    assert_eq!(fs::read_dir(bench.jobs()).unwrap().count(), 0);
}

#[test]
fn sandbox_limits_are_reported_by_cause() {
    for (reason, class) in [
        (KillReason::WallTimeout, FailureClass::Timeout),
        (KillReason::FileSizeLimit, FailureClass::ResourceLimit),
    ] {
        let bench = Bench::new();
        let engine = bench.engine(
            move |_, _| report(Termination::Killed(reason), ""),
            None,
            None,
        );
        assert_eq!(fault(&run(&engine, &draft(""))).0, class);
    }
    let bench = Bench::new();
    let engine = bench.engine(
        |_, _| report(Termination::Killed(KillReason::MemoryLimit), ""),
        None,
        None,
    );
    let result = run(&engine, &draft(""));
    assert!(
        matches!(result, EdgeResult::OomExceededTier(_)),
        "{result:?}"
    );
}

#[test]
fn signaled_job_drops_its_workspace_before_the_next_lease() {
    let bench = Bench::new();
    let engine = bench.engine(
        |spec, _| {
            if spec.stdin == b"crash" {
                fs::write(spec.scratch.join("unfinished.olean"), "partial").unwrap();
                return report(Termination::Signaled(11), "");
            }
            proved()
        },
        None,
        None,
    );
    let (class, _) = fault(&run(&engine, &draft("crash")));
    assert_eq!(class, FailureClass::Environment);
    assert_eq!(fs::read_dir(bench.jobs()).unwrap().count(), 0);
    let next = run(&engine, &draft("theorem t : True := trivial"));
    assert!(matches!(next, EdgeResult::DraftPassed(_)));
}

#[test]
fn leftovers_of_a_crash_are_removed_at_startup() {
    let bench = Bench::new();
    let stale = bench.jobs().join("pmev-job-lease-1");
    fs::create_dir_all(stale.join("scratch")).unwrap();
    fs::write(stale.join("scratch/junk"), "x").unwrap();
    let foreign = bench.jobs().join("notes");
    fs::create_dir(&foreign).unwrap();
    let _engine = bench.engine(|_, _| unreachable!(), None, None);
    assert!(!stale.exists());
    assert!(foreign.exists());
}

// ---------------------------------------------------------------- 源码依赖

/// 头部合法、内容随 `seed` 变化的假 olean。
fn olean(seed: u8) -> Vec<u8> {
    let mut data = vec![seed; 200];
    data[..5].copy_from_slice(b"olean");
    let base = pmev_cas::packfile::BASE_WINDOW.start + u64::from(seed) * (1 << 24);
    data[80..88].copy_from_slice(&base.to_le_bytes());
    data
}

/// 编译依赖时写出 `olean(1)`，编译目标时要求库里已有它。
fn compile_dependency(spec: &ExecSpec, _: &Limits) -> ExecReport {
    if spec.args.iter().any(|arg| arg == "-o") {
        fs::write(spec.scratch.join("module.olean"), olean(1)).unwrap();
        let mut done = report(Termination::Exited(0), "");
        done.outputs = vec!["module.olean".into()];
        return done;
    }
    let found = std::env::split_paths(&spec.env[std::ffi::OsStr::new("LEAN_PATH")])
        .find_map(|dir| fs::read(dir.join("Dep/A.olean")).ok())
        .unwrap();
    assert_eq!(found, olean(1));
    report(Termination::Exited(0), &version_line())
}

fn with_source_dependency(expected: Hash) -> ClaimAssignment {
    let mut job = draft("import Dep.A");
    job.dependency_plan.compile_from_source_modules = vec![SourceModule {
        module: "Dep.A".into(),
        source_zst_b64: pack_source(b"def a := 1"),
        expected_public_olean_blake3: expected.to_hex().to_string(),
    }];
    job
}

#[test]
fn source_dependencies_are_built_once_and_then_reused() {
    let bench = Bench::new();
    let engine = bench.engine(compile_dependency, None, None);
    let job = with_source_dependency(blake3::hash(&olean(1)));
    for _ in 0..2 {
        let result = run(&engine, &job);
        assert!(matches!(result, EdgeResult::DraftPassed(_)), "{result:?}");
    }
    // 依赖一次，目标两次。
    assert_eq!(bench.runs().len(), 3);
}

#[test]
fn a_dependency_that_differs_from_the_plan_is_never_used() {
    let bench = Bench::new();
    let engine = bench.engine(compile_dependency, None, None);
    let result = run(&engine, &with_source_dependency(blake3::hash(&olean(2))));
    let (class, detail) = fault(&result);
    assert_eq!(class, FailureClass::Environment);
    assert!(detail.contains("differs"), "{detail}");
    assert_eq!(bench.runs().len(), 1);
    // 编译失败同样不算提交者的错。
    let bench = Bench::new();
    let broken = |_: &ExecSpec, _: &Limits| {
        report(
            Termination::Exited(1),
            &message("error", "unknown identifier"),
        )
    };
    let engine = bench.engine(broken, None, None);
    let result = run(&engine, &with_source_dependency(blake3::hash(&olean(1))));
    assert_eq!(fault(&result).0, FailureClass::Environment);
}

// ---------------------------------------------------------------- 依赖包

/// 按路径提供静态内容，支持 `Range`。
fn serve_files(files: BTreeMap<&'static str, Vec<u8>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let files = Arc::new(files);
    thread::spawn(move || {
        for stream in listener.incoming() {
            let files = Arc::clone(&files);
            thread::spawn(move || serve_one(stream.unwrap(), &files));
        }
    });
    base
}

fn serve_one(mut stream: TcpStream, files: &BTreeMap<&'static str, Vec<u8>>) {
    let mut lines = BufReader::new(stream.try_clone().unwrap()).lines();
    let Some(Ok(first)) = lines.next() else {
        return;
    };
    let mut range = None;
    for line in lines
        .map_while(Result::ok)
        .take_while(|line| !line.is_empty())
    {
        assert!(!line.to_ascii_lowercase().starts_with("authorization:"));
        if let Some(value) = line.to_ascii_lowercase().strip_prefix("range: bytes=") {
            let (from, to) = value.split_once('-').unwrap();
            range = Some((from.parse::<usize>().unwrap(), to.parse::<usize>().unwrap()));
        }
    }
    let path = first.split(' ').nth(1).unwrap_or_default();
    let (head, body) = match (files.get(path), range) {
        (None, _) if path == "/manifest?X-Amz-Signature=denied" => {
            ("403 Forbidden\r\n".to_owned(), &[][..])
        }
        (None, _) => ("404 Not Found\r\n".to_owned(), &[][..]),
        (Some(body), None) => ("200 OK\r\n".to_owned(), &body[..]),
        (Some(body), Some((from, to))) => (
            format!(
                "206 Partial Content\r\nContent-Range: bytes {from}-{to}/{}\r\n",
                body.len()
            ),
            &body[from..=to],
        ),
    };
    let head = format!(
        "HTTP/1.1 {head}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(&[head.as_bytes(), body].concat());
}

fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

/// 只信任 `signing_key(1)`。
fn test_trust() -> TrustRoot {
    let key = |seed| hex::encode(signing_key(seed).verifying_key().to_bytes());
    trust_root(&PackTrustRoot {
        version: 1,
        base_keys: vec![key(1)],
        base_threshold: 1,
        extension_keys: vec![key(3)],
        extension_threshold: 1,
        reserved_namespaces: Vec::new(),
    })
    .unwrap()
}

struct TestPack {
    reference: PackRef,
    lcas: Vec<u8>,
    manifest: Vec<u8>,
    outboard: Vec<u8>,
}

fn make_pack(modules: &[(&str, &[u8])], signer: u8) -> TestPack {
    let inputs: Vec<ModuleInput<'_>> = modules
        .iter()
        .map(|(name, data)| ModuleInput {
            name,
            layout: ModuleLayout::Plain,
            files: vec![FileInput {
                kind: FileKind::Olean,
                data,
            }],
        })
        .collect();
    let spec = PackSpec {
        pack_id: "pack-1",
        toolchain: TOOLCHAIN,
        epoch: 1,
        zstd_level: 3,
    };
    let built = build_pack(&spec, &inputs, None).unwrap();
    let manifest = sign_manifest(&built.manifest, &[signing_key(signer)]).unwrap();
    TestPack {
        reference: PackRef {
            pack_id: "pack-1".into(),
            bao_root: built.outboard.root().to_hex().to_string(),
            size: built.lcas.len() as u64,
            r2_url: String::new(),
            manifest_url: String::new(),
            manifest_size: manifest.len() as u32,
            outboard_url: String::new(),
            dictionary_url: None,
            p2p_peers: Vec::new(),
        },
        outboard: built.outboard.encode(),
        lcas: built.lcas,
        manifest,
    }
}

fn publish(pack: TestPack) -> PackRef {
    let base = serve_files(BTreeMap::from([
        ("/pack", pack.lcas),
        ("/manifest", pack.manifest),
        ("/outboard", pack.outboard),
    ]));
    PackRef {
        r2_url: format!("{base}/pack"),
        manifest_url: format!("{base}/manifest"),
        outboard_url: format!("{base}/outboard"),
        ..pack.reference
    }
}

fn importing(module: &str, pack: &PackRef) -> ClaimAssignment {
    let mut job = draft(&format!("import {module}"));
    job.dependency_plan.precompiled_modules = vec![PrecompiledModule {
        module: module.into(),
        pack: pack.clone(),
    }];
    job
}

#[test]
fn prewarm_retries_when_unpack_workspace_recovers() {
    let bench = Bench::new();
    let mut engine = bench.engine(|_, _| proved(), None, Some(test_trust()));
    let pack = publish(make_pack(&[("Dep.A", &olean(1))], 1));
    let limit = Arc::new(AtomicU64::new(0));
    let live = limit.clone();
    let gate =
        InflightRawGate::with_workspace_limit(256 * MIB, move || live.load(Ordering::Relaxed));
    engine.fetcher = HttpFetcher::with_unpack_gate(
        FetchConfig {
            allow_loopback_http: true,
            ..FetchConfig::default()
        },
        UnpackerLimits::default(),
        Arc::new(gate),
    );
    let cancel = Arc::default();
    assert_eq!(
        engine.prewarm_pack(&pack, &cancel),
        PrewarmOutcome::TransientError
    );
    limit.store(GIB, Ordering::Relaxed);
    assert_eq!(
        engine.prewarm_pack(&pack, &cancel),
        PrewarmOutcome::Downloaded
    );
}

#[test]
fn private_pack_is_claim_only_and_uses_fresh_urls_after_a_declined_grant() {
    let mut bytes = vec![0; 40_000];
    blake3::Hasher::new().finalize_xof().fill(&mut bytes);
    bytes[..88].copy_from_slice(&olean(1)[..88]);
    let pack = make_pack(&[("Dep.A", &bytes)], 1);
    let base = serve_files(BTreeMap::from([
        ("/pack?X-Amz-Signature=a%2Fb", pack.lcas),
        ("/manifest?X-Amz-Signature=b%2Fc", pack.manifest),
        ("/outboard?X-Amz-Signature=c%2Fd", pack.outboard),
    ]));
    let fresh = PackRef {
        r2_url: format!("{base}/pack?X-Amz-Signature=a%2Fb"),
        manifest_url: format!("{base}/manifest?X-Amz-Signature=b%2Fc"),
        outboard_url: format!("{base}/outboard?X-Amz-Signature=c%2Fd"),
        ..pack.reference
    };
    let bench = Bench::new();
    let engine = bench.engine(|_, _| proved(), None, Some(test_trust()));
    assert!(matches!(
        engine.prewarm_pack(&fresh, &Arc::default()),
        PrewarmOutcome::Skipped
    ));
    // The first lease declines before start. No stale URLs are retried on the second lease.
    let mut denied = fresh.clone();
    denied.manifest_url = format!("{base}/manifest?X-Amz-Signature=denied");
    let center = Center::new();
    center.with(|inner| {
        inner.jobs.push_back(importing("Dep.A", &denied));
        let mut retry = importing("Dep.A", &fresh);
        retry.lease = job(2).lease;
        inner.jobs.push_back(retry);
    });
    drive(&center, &engine, &FakeHost::default(), quick(), |_| {
        center.wait("freshly granted pack", |s| !s.submissions.is_empty());
    });
    center.with(|s| {
        assert_eq!(s.declines, [DeclineReason::DependencyUnavailable]);
        assert_eq!(s.starts, [job(2).lease.lease_ref()]);
        assert!(matches!(
            s.submissions[0].1.result,
            EdgeResult::DraftPassed(_)
        ));
    });
    assert_eq!(bench.runs().len(), 1);
}

#[test]
fn base_view_key_preserves_private_identity_without_storing_a_grant() {
    let mut pack = publish(make_pack(&[("Dep.A", &olean(1))], 1));
    let key = |p: &PackRef| LeanEngine::base_view_key(1, TOOLCHAIN, std::slice::from_ref(p));
    let public = key(&pack);
    pack.r2_url.push_str("?X-Amz-Signature=first");
    let private = key(&pack);
    assert_ne!(private, public);
    pack.r2_url = pack.r2_url.replace("first", "second");
    assert_eq!(key(&pack), private);
    pack.manifest_size -= 1;
    assert_ne!(key(&pack), private);
    pack.manifest_size += 1;
    pack.dictionary_url = Some("https://example.org/dictionary".into());
    assert_ne!(key(&pack), private);
}

#[cfg(unix)]
#[test]
fn certificate_output_does_not_follow_links_or_read_special_files() {
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("real");
    fs::write(&real, KPROOF_MAGIC).unwrap();
    let link = dir.path().join("link.kproof");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    assert!(upload(&link, false, true).is_err());
    assert!(open_regular_file(dir.path()).is_err());
}

#[test]
fn verified_packs_reach_the_library_directory() {
    let (a, b) = (olean(1), olean(2));
    let pack = publish(make_pack(&[("Dep.A", &a), ("Dep.B", &b)], 1));
    let bench = Bench::new();
    let engine = bench.engine(compile_dependency, None, Some(test_trust()));
    let single = importing("Dep.A", &pack);
    let mut whole = draft("import Dep.A");
    let root = module_key64(&pack.bao_root).unwrap();
    whole.dependency_plan.base_packs = vec![pack];
    let key = |hash: &str| module_key64(hash).unwrap();
    let one_file = key(blake3::hash(&a).to_hex().as_str());
    let mut cache = crate::loop_runner::CacheReporter::new(1);
    for (job, files, reported) in [(single, 1, one_file), (whole, 2, root)] {
        let prepared = engine.prepare(&job, &control()).unwrap();
        let materialized = prepared.files.len()
            + prepared
                .base_view
                .as_ref()
                .map_or(0, |view| view.file_hashes.len());
        assert_eq!(materialized, files);
        // 只有一部分文件时逐个上报，齐了才报整包。
        assert_eq!(
            cache.held(engine.store().unwrap()),
            HashSet::from([reported])
        );
        let result = *engine.execute(prepared, &job, &control()).result;
        assert!(matches!(result, EdgeResult::DraftPassed(_)), "{result:?}");
    }
}

#[test]
fn cached_base_rechecks_requested_modules_and_signed_manifest() {
    let pack = publish(make_pack(&[("Dep.A", &olean(1))], 1));
    let root = Hash::from_hex(&pack.bao_root).unwrap();
    let bench = Bench::new();
    let engine = bench.engine(compile_dependency, None, Some(test_trust()));
    let mut job = importing("Dep.A", &pack);
    job.dependency_plan.base_packs = vec![pack];
    let acquire = || engine.prepare(&job, &control()).unwrap().base_view.unwrap();
    let first = acquire();
    assert!(Arc::ptr_eq(&first, &acquire()));

    let mut absent = job.clone();
    absent.dependency_plan.precompiled_modules[0].module = "Dep.Missing".into();
    assert_eq!(
        engine.prepare(&absent, &control()).err(),
        Some(DeclineReason::DependencyUnavailable)
    );

    let store = engine.store().unwrap();
    let signed = store.cached_manifest(&root).unwrap();
    store.cache_manifest(&root, b"damaged").unwrap();
    let repaired = acquire();
    assert!(!Arc::ptr_eq(&first, &repaired));
    assert_eq!(store.cached_manifest(&root).unwrap(), signed);
    assert!(Arc::ptr_eq(&repaired, &acquire()));
}

#[cfg(target_os = "linux")]
#[test]
fn cached_base_rebuilds_on_unlisted_file_or_replaced_link() {
    let data = olean(1);
    let pack = publish(make_pack(&[("Dep.A", &data)], 1));
    let bench = Bench::new();
    let engine = bench.engine(compile_dependency, None, Some(test_trust()));
    let mut job = draft("import Dep.A");
    job.dependency_plan.base_packs = vec![pack];
    let acquire = || engine.prepare(&job, &control()).unwrap().base_view.unwrap();
    let first = acquire();
    let unlisted = "Dep/Other.olean";
    fs::write(first.workspace.lib_dir().join(unlisted), &data).unwrap();
    let clean = acquire();
    assert!(!Arc::ptr_eq(&first, &clean));
    assert!(!clean.workspace.lib_dir().join(unlisted).exists());

    // Same name, length and number of entries, but no longer the pinned object.
    let target = "Dep/A.olean";
    let path = clean.workspace.lib_dir().join(target);
    fs::remove_file(&path).unwrap();
    fs::write(&path, olean(2)).unwrap();
    let repaired = acquire();
    assert!(!Arc::ptr_eq(&clean, &repaired));
    assert_eq!(
        fs::read(repaired.workspace.lib_dir().join(target)).unwrap(),
        data
    );
    assert!(Arc::ptr_eq(&repaired, &acquire()));
}

#[test]
fn missing_or_altered_packs_are_environment_problems_not_verdicts() {
    let data = olean(1);
    let modules: [(&str, &[u8]); 1] = [("Dep.A", &data)];
    let mut altered = make_pack(&modules, 1);
    altered.lcas[60] ^= 1;
    // 哈希树只在包超过一个 16 KiB 块组时才有内容。
    let mut large = vec![0; 40_000];
    blake3::Hasher::new().finalize_xof().fill(&mut large);
    large[..88].copy_from_slice(&data[..88]);
    let mut truncated = make_pack(&[("Dep.A", &large)], 1);
    assert!(truncated.outboard.len() > 64);
    truncated.outboard.truncate(64);
    let forged = make_pack(&modules, 2);
    let mut missing = publish(make_pack(&modules, 1));
    missing.r2_url.push_str("-gone");
    let good = publish(make_pack(&modules, 1));
    let mut absent = importing("Dep.A", &good);
    absent.dependency_plan.precompiled_modules[0].module = "Dep.Z".into();
    let jobs = [
        importing("Dep.A", &publish(altered)),
        importing("Dep.A", &publish(truncated)),
        importing("Dep.A", &publish(forged)),
        importing("Dep.A", &missing),
        absent,
    ];
    for (case, job) in jobs.iter().enumerate() {
        let bench = Bench::new();
        let engine = bench.engine(|_, _| unreachable!(), None, Some(test_trust()));
        let refused = engine.prepare(job, &control()).err();
        assert_eq!(
            refused,
            Some(DeclineReason::DependencyUnavailable),
            "case {case}"
        );
        assert_eq!(fs::read_dir(bench.jobs()).unwrap().count(), 0);
    }
    // 没有信任根就不能判断真伪，因此不接这类任务。
    let bench = Bench::new();
    let engine = bench.engine(|_, _| unreachable!(), None, None);
    let refused = engine.prepare(&importing("Dep.A", &good), &control()).err();
    assert_eq!(refused, Some(DeclineReason::UnsupportedEnvironment));
}

// ---------------------------------------------------------------- 正式档

type Export = dyn Fn(&ExportRequest<'_>) -> ExportOutcome + Send + Sync;

struct FakeExporter(Box<Export>);

impl KproofExporter for FakeExporter {
    fn export(
        &self,
        request: &ExportRequest<'_>,
        _: &dyn SandboxRunner,
        _: &JobControl,
    ) -> Result<ExportOutcome, SandboxError> {
        assert!(request.lean_args.iter().any(|arg| arg == "--json"));
        assert!(request.source.starts_with(b"theorem t"));
        Ok((self.0)(request))
    }
}

fn export_with(
    export: impl Fn(&ExportRequest<'_>) -> ExportOutcome + Send + Sync + 'static,
) -> Submission {
    let bench = Bench::new();
    let exporter = Box::new(FakeExporter(Box::new(export)));
    let engine = bench.engine(|_, _| unreachable!(), Some(exporter), None);
    let job = formal("theorem t");
    let prepared = engine.prepare(&job, &control()).unwrap();
    engine.execute(prepared, &job, &control())
}

fn writes(certificate: &'static [u8], grow_to: Option<u64>) -> Submission {
    export_with(move |request| {
        let path = request.workspace.scratch_dir().join("out.kproof");
        fs::write(&path, certificate).unwrap();
        if let Some(len) = grow_to {
            fs::File::options()
                .write(true)
                .open(&path)
                .unwrap()
                .set_len(len)
                .unwrap();
        }
        ExportOutcome {
            compile: proved(),
            certificate: Some(Certificate::Written(path)),
        }
    })
}

#[test]
fn formal_work_needs_an_exporter() {
    let bench = Bench::new();
    let engine = bench.engine(|_, _| unreachable!(), None, None);
    assert_eq!(engine.capabilities(), [DRAFT_CAPABILITY.to_owned()].into());
    assert_eq!(engine.toolchains(), [TOOLCHAIN.to_owned()].into());
    // 即使中心误派也只报环境故障，绝不报通过。
    let (class, detail) = fault(&run(&engine, &formal("theorem t")));
    assert_eq!(class, FailureClass::Environment);
    assert!(detail.contains("cannot export"), "{detail}");
    drop(engine);
    let exporter = FakeExporter(Box::new(|_| unreachable!()));
    let engine = bench.engine(|_, _| unreachable!(), Some(Box::new(exporter)), None);
    assert_eq!(engine.capabilities().len(), 4);
    assert!(engine.capabilities().contains(DAG_MODULE));
}

#[test]
fn an_exporter_must_prove_itself_before_formal_work_is_claimed() {
    for (works, content) in [
        (false, None),
        (false, Some(b"junk!")),
        (true, Some(b"KPRF\x01")),
    ] {
        let bench = Bench::new();
        let mut engine = bench.engine(|_, _| unreachable!(), None, None);
        let exporter = FakeExporter(Box::new(move |request| {
            let path = request.workspace.scratch_dir().join("out.kproof");
            ExportOutcome {
                compile: proved(),
                certificate: Some(match content {
                    Some(content) => {
                        fs::write(&path, content).unwrap();
                        Certificate::Written(path)
                    }
                    None => Certificate::Failed(report(Termination::Exited(1), "")),
                }),
            }
        }));
        assert_eq!(engine.enable_export(Box::new(exporter)).is_ok(), works);
        assert_eq!(engine.capabilities().contains("lean4:l1"), works);
        assert_eq!(engine.capabilities().contains(DAG_MODULE), works);
        assert!(engine.capabilities().contains(DRAFT_CAPABILITY));
        // 试运行的工作区不留下。
        assert_eq!(fs::read_dir(bench.jobs()).unwrap().count(), 0);
    }
}

#[test]
fn certificates_are_uploaded_with_their_digest() {
    let submission = writes(
        b"KPRF\x01 body body body body body body body body body",
        None,
    );
    let EdgeResult::KproofUploaded(report) = &*submission.result else {
        panic!("{:?}", submission.result);
    };
    let (name, body) = &submission.attachments[0];
    assert_eq!(*name, PART_KPROOF);
    assert_eq!(report.encoded_size_bytes, body.len() as u64);
    assert_eq!(report.encoding, BlobEncoding::Zstd);
    let raw = zstd::bulk::decompress(body, 1024).unwrap();
    assert_eq!(raw.len() as u64, report.kproof_size_bytes);
    assert_eq!(report.kproof_sha256, hex::encode(Sha256::digest(&raw)));
}

#[test]
fn export_problems_never_count_as_wrong_proofs() {
    for (submission, expected) in [
        (writes(b"something else", None), "something else"),
        (
            export_with(|_| ExportOutcome {
                compile: proved(),
                certificate: Some(Certificate::Failed(report(Termination::Exited(3), ""))),
            }),
            "certificate export failed",
        ),
        (
            export_with(|_| ExportOutcome {
                compile: proved(),
                certificate: None,
            }),
            "no certificate",
        ),
    ] {
        let (class, detail) = fault(&submission.result);
        assert_eq!(class, FailureClass::Environment);
        assert!(detail.contains(expected), "{detail}");
        assert!(submission.attachments.is_empty());
    }
}

#[test]
fn only_the_protocol_limit_makes_a_certificate_too_large() {
    // 压缩后装得进一个请求。
    let submission = writes(b"KPRF\x01", Some(MAX_DIRECT_KPROOF_BYTES + 1));
    let EdgeResult::KproofUploaded(report) = &*submission.result else {
        panic!("{:?}", submission.result);
    };
    assert_eq!(report.kproof_size_bytes, MAX_DIRECT_KPROOF_BYTES + 1);
    assert!(!report.is_chunked());
    // 压不小的交给运行器分块。
    let submission = export_with(|request| {
        let path = request.workspace.scratch_dir().join("out.kproof");
        let mut bytes = vec![0; MAX_DIRECT_KPROOF_BYTES as usize + 1];
        getrandom::fill(&mut bytes).unwrap();
        bytes[..5].copy_from_slice(b"KPRF\x01");
        fs::write(&path, bytes).unwrap();
        ExportOutcome {
            compile: proved(),
            certificate: Some(Certificate::Written(path)),
        }
    });
    let EdgeResult::KproofUploaded(report) = &*submission.result else {
        panic!("{:?}", submission.result);
    };
    assert!(report.is_chunked() && submission.attachments.is_empty());
    assert_eq!(report.encoding, BlobEncoding::Identity);
    let mut file = submission.chunk_file.unwrap();
    assert_eq!(file.metadata().unwrap().len(), report.encoded_size_bytes);
    std::io::Seek::rewind(&mut file).unwrap();
    let mut digest = Sha256::new();
    let mut block = vec![0; 128 * 1024];
    loop {
        let n = file.read(&mut block).unwrap();
        if n == 0 {
            break;
        }
        digest.update(&block[..n]);
    }
    assert_eq!(hex::encode(digest.finalize()), report.kproof_sha256);
    // 超过协议上限的连读都不读。
    let submission = writes(b"KPRF\x01", Some(MAX_KPROOF_BYTES + 1));
    let (class, detail) = fault(&submission.result);
    assert_eq!(class, FailureClass::ResourceLimit);
    assert!(detail.contains("more than the center accepts"), "{detail}");
}

#[test]
fn a_certificate_cannot_hide_a_failed_compile() {
    let submission = export_with(|request| {
        let path = request.workspace.scratch_dir().join("out.kproof");
        fs::write(&path, b"KPRF\x01").unwrap();
        ExportOutcome {
            compile: report(Termination::Exited(1), &message("error", "type mismatch")),
            certificate: Some(Certificate::Written(path)),
        }
    });
    assert!(submission.attachments.is_empty());
    let text = format!("{:?}", submission.result);
    assert!(
        text.contains("type mismatch") && !text.contains("InfraFault"),
        "{text}"
    );
}

const DAG_SEAL: &str = "import Init\naxiom Big.prev : 2 + 2 = 4\n";

fn dag_assignment(expected: Hash) -> ClaimAssignment {
    let target = format!(
        "import Big.Prev\ntheorem t : 2 + 2 = 4 := Big.prev\n#print axioms t\n{VERSION_CHECK}\n"
    );
    let mut job = formal(&target);
    job.execution_spec.capability = DAG_MODULE.into();
    job.execution_spec.max_heartbeats = 400_000;
    job.target_payload.target_module = Some("Big.Root".into());
    job.dependency_plan
        .compile_from_source_modules
        .push(SourceModule {
            module: "Big.Prev".into(),
            source_zst_b64: pack_source(DAG_SEAL.as_bytes()),
            expected_public_olean_blake3: expected.to_hex().to_string(),
        });
    job
}

fn dag_engine(bench: &Bench, axiom: &'static str, sidecar: bool) -> LeanEngine {
    let tool = bench.dir.path().join("tool");
    fs::write(&tool, b"test").unwrap();
    let exporter =
        ExportTool::locate(&tool, &hex::encode(Sha256::digest(b"test")), "4.36.0").unwrap();
    bench.engine(
        move |spec, _| {
            assert!(spec.stdin.is_empty());
            let mut done = report(Termination::Exited(0), "");
            let out = spec.outputs[0].clone();
            if out == Path::new("certificate.kproof") {
                assert_eq!(spec.args[0], "Big.Root");
                fs::write(spec.scratch.join(&out), b"KPRF\x01named").unwrap();
            } else {
                let src = Path::new(spec.args.last().unwrap());
                assert!(spec.args.iter().any(|arg| arg == "-R"));
                assert!(spec.read_only.iter().any(|root| src.starts_with(root)));
                if out == Path::new("module.olean") {
                    assert!(src.ends_with("Big/Prev.lean"));
                    assert_eq!(fs::read_to_string(src).unwrap(), DAG_SEAL);
                    fs::write(spec.scratch.join(&out), olean(1)).unwrap();
                    if sidecar {
                        fs::write(spec.scratch.join("module.olean.private"), b"unbound").unwrap();
                        done.outputs.push("module.olean.private".into());
                    }
                } else {
                    assert!(src.ends_with("Big/Root.lean"));
                    let lib = std::env::split_paths(&spec.env[std::ffi::OsStr::new("LEAN_PATH")])
                        .next()
                        .unwrap();
                    assert_eq!(fs::read(lib.join("Big/Prev.olean")).unwrap(), olean(1));
                    fs::write(spec.scratch.join(&out), olean(2)).unwrap();
                    let axioms =
                        message("information", &format!("'t' depends on axioms: [{axiom}]"));
                    done = report(
                        Termination::Exited(0),
                        &format!("{axioms}\n{}", version_line()),
                    );
                }
            }
            done.outputs.push(out);
            done
        },
        Some(Box::new(exporter)),
        None,
    )
}

#[test]
fn dag_target_uses_only_current_verified_seals_and_exports_by_name() {
    let bench = Bench::new();
    let engine = dag_engine(&bench, "Big.prev", false);
    let mut job = dag_assignment(blake3::hash(&olean(1)));
    assert!(matches!(run(&engine, &job), EdgeResult::KproofUploaded(_)));
    job.lease.lease_id = "lease-0000000000000002".into();
    assert!(matches!(run(&engine, &job), EdgeResult::KproofUploaded(_)));
    assert_eq!(bench.runs().len(), 6); // No cross-lease local sidecar reuse.
    let bench = Bench::new();
    let engine = dag_engine(&bench, "Big.unapproved", false);
    assert!(matches!(run(&engine, &job), EdgeResult::Failed(_)));
    let ordinary = export_with(|_| {
        let axioms = message("information", "'t' depends on axioms: [Big.prev]");
        ExportOutcome {
            compile: report(
                Termination::Exited(0),
                &format!("{axioms}\n{}", version_line()),
            ),
            certificate: None,
        }
    });
    assert!(matches!(*ordinary.result, EdgeResult::Failed(_)));
}

#[test]
fn dag_dependencies_fail_closed_before_the_target() {
    for (expected, sidecar) in [(olean(2), false), (olean(1), true)] {
        let bench = Bench::new();
        let engine = dag_engine(&bench, "Big.prev", sidecar);
        let result = run(&engine, &dag_assignment(blake3::hash(&expected)));
        assert_eq!(fault(&result).0, FailureClass::Environment);
        assert_eq!(bench.runs().len(), 1);
    }
}

#[test]
fn dag_requires_the_exact_external_import_before_start() {
    let bench = Bench::new();
    let exporter = FakeExporter(Box::new(|_| unreachable!()));
    let engine = bench.engine(
        |_, _| unreachable!(),
        Some(Box::new(exporter)),
        Some(test_trust()),
    );
    let mut job = dag_assignment(blake3::hash(&olean(1)));
    job.dependency_plan.compile_from_source_modules[0].source_zst_b64 =
        pack_source(b"import Shared.Base\naxiom Big.prev : 2 + 2 = 4\n");
    assert_eq!(
        engine.prepare(&job, &control()).err(),
        Some(DeclineReason::DependencyUnavailable)
    );
    for name in ["Shared.Other", "Shared.Base"] {
        job.dependency_plan.base_packs = vec![publish(make_pack(&[(name, &olean(2))], 1))];
        let expected = (name != "Shared.Base").then_some(DeclineReason::DependencyUnavailable);
        assert_eq!(engine.prepare(&job, &control()).err(), expected);
    }
    job.dependency_plan.base_packs = vec![publish(make_pack(
        &[("Shared.Base", &olean(2)), ("Big.Root", &olean(3))],
        1,
    ))];
    assert_eq!(
        engine.prepare(&job, &control()).err(),
        Some(DeclineReason::UnsupportedEnvironment)
    );
    assert!(bench.runs().is_empty());
}

#[test]
fn dag_rejects_noncanonical_imports_and_seals_before_start() {
    let bench = Bench::new();
    let engine = dag_engine(&bench, "Big.prev", false);
    let mut job = dag_assignment(blake3::hash(&olean(1)));
    for source in [
        "import Init\nimport Init\naxiom Big.prev : True\n",
        "import Std\nimport Init\naxiom Big.prev : True\n",
        "import Init\n\nimport Shared.A\naxiom Big.prev : True\n",
        "import Init\naxiom propext : True\n",
        "import Init\naxiom Big..prev : True\n",
        "import Init\naxiom Big.prev True\n",
    ] {
        job.dependency_plan.compile_from_source_modules[0].source_zst_b64 =
            pack_source(source.as_bytes());
        assert_eq!(
            engine.prepare(&job, &control()).err(),
            Some(DeclineReason::UnsupportedEnvironment)
        );
    }
    assert!(bench.runs().is_empty());
}

#[test]
fn dag_rejects_unbound_or_changed_inputs() {
    let bench = Bench::new();
    let engine = dag_engine(&bench, "Big.prev", false);
    let job = dag_assignment(blake3::hash(&olean(1)));
    for name in [
        None,
        Some("../../bad"),
        Some("Big.prev"),
        Some("Init.User"),
        Some("Big.Con"),
    ] {
        let mut bad = job.clone();
        bad.target_payload.target_module = name.map(str::to_owned);
        assert!(engine.prepare(&bad, &control()).is_err());
    }
    let mut bad = job.clone();
    bad.dependency_plan.compile_from_source_modules.clear();
    assert!(engine.prepare(&bad, &control()).is_err());
    let mut bad = job.clone();
    bad.dependency_plan.compile_from_source_modules[0].source_zst_b64 =
        pack_source(b"import Big.Root\naxiom Big.prev : True\n");
    assert!(engine.prepare(&bad, &control()).is_err());
    for switch_lease in [true, false] {
        let mut bad = job.clone();
        let prepared = engine.prepare(&job, &control()).unwrap();
        if switch_lease {
            bad.lease.lease_id = "lease-0000000000000002".into();
        } else {
            bad.dependency_plan.compile_from_source_modules[0].expected_public_olean_blake3 =
                blake3::hash(&olean(2)).to_hex().to_string();
        }
        assert_eq!(
            fault(&engine.execute(prepared, &bad, &control()).result).0,
            FailureClass::Environment
        );
    }
    assert!(bench.runs().is_empty());
}

#[test]
#[ignore = "set PMEV_TEST_LEAN and PMEV_TEST_EXPORT for a sandboxed Lean 4.36.0 DAG module"]
fn real_dag_seal_recompiled_and_named_certificate_uploaded() {
    let path = |name: &str| PathBuf::from(std::env::var_os(name).expect(name));
    let toolchain = Toolchain::locate(TOOLCHAIN, &path("PMEV_TEST_LEAN")).unwrap();
    let program = path("PMEV_TEST_EXPORT");
    let digest = hex::encode(Sha256::digest(fs::read(&program).unwrap()));
    let tool = ExportTool::locate(&program, &digest, "4.36.0").unwrap();
    let dir = tempfile::tempdir().unwrap();
    let base = simplified(fs::canonicalize(dir.path()).unwrap());
    let store = LocalStore::open(base.join("cas"), GIB).unwrap();
    crate::host::allow_cas(&base.join("cas")).unwrap();
    crate::host::allow_toolchain(&toolchain.root).unwrap();
    crate::host::allow_toolchain(tool.dir()).unwrap();
    let sandbox = crate::host::Sandbox::new().unwrap();
    toolchain.probe(&sandbox, &base.join("probe")).unwrap();
    let sealed = reference_olean(&toolchain, &base.join("reference"), "Big.Prev", DAG_SEAL);
    let mut engine = LeanEngine::new(
        EngineConfig {
            toolchains: BTreeMap::from([(TOOLCHAIN.to_owned(), toolchain)]),
            store,
            jobs_root: base.join("jobs"),
            fetcher: local_fetcher(),
            trust: None,
            trust_root_base_url: None,
            threads: 2,
            home: None,
        },
        Box::new(sandbox),
    )
    .unwrap();
    engine.enable_export(Box::new(tool)).unwrap();
    let center = Center::new();
    center.with(|inner| inner.jobs.push_back(dag_assignment(blake3::hash(&sealed))));
    drive(&center, &engine, &FakeHost::default(), quick(), |_| {
        wait_until("DAG submission", Duration::from_secs(120), || {
            center.with(|inner| !inner.submissions.is_empty() || !inner.declines.is_empty())
        });
    });
    center.with(|inner| {
        assert!(inner.declines.is_empty());
        let [(body, meta)] = inner.submissions.as_slice() else {
            panic!("expected one submission")
        };
        let EdgeResult::KproofUploaded(report) = &meta.result else {
            panic!("{:?}", meta.result)
        };
        let bytes = received_certificate(body, report);
        assert_eq!(hex::encode(Sha256::digest(&bytes)), report.kproof_sha256);
        let dag = KproofDag::parse(&bytes).unwrap();
        assert_eq!(dag.display(dag.module()), "Big.Root");
        assert!(dag
            .constants()
            .iter()
            .any(|constant| dag.display(constant.name) == "t"));
    });
}

// ---------------------------------------------------------------- 真机

const VERSION_CHECK: &str = "#eval IO.println (\"ProofMeshSelfcheckLean:\" ++ Lean.versionString)";

/// 在工具链之外直接编译一次，得到期望的 olean。
fn reference_olean(toolchain: &Toolchain, dir: &Path, module: &str, source: &str) -> Vec<u8> {
    let relative = format!("{}.lean", module.replace('.', "/"));
    let path = dir.join(&relative);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, source).unwrap();
    let output = dir.join("reference.olean");
    let status = std::process::Command::new(&toolchain.lean)
        .current_dir(dir)
        .arg("-R")
        .arg(dir)
        .arg("-o")
        .arg(&output)
        .arg(&path)
        .status()
        .unwrap();
    assert!(status.success());
    fs::read(output).unwrap()
}

/// 从提交的 multipart 里取出凭证并解压。
fn received_certificate(body: &[u8], report: &KproofReport) -> Vec<u8> {
    let size = report.encoded_size_bytes as usize;
    let name = format!("name=\"{PART_KPROOF}\"");
    let at = body
        .windows(name.len())
        .position(|window| window == name.as_bytes())
        .unwrap();
    let start = at
        + body[at..]
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .unwrap()
        + 4;
    let encoded = &body[start..start + size];
    match report.encoding {
        BlobEncoding::Zstd => {
            zstd::bulk::decompress(encoded, report.kproof_size_bytes as usize).unwrap()
        }
        _ => encoded.to_vec(),
    }
}

/// 真实沙箱、真实 Lean、假中心。会给工具链目录加一条沙箱读权限（仅 Windows），
/// 所以请指向专用的副本。
#[test]
#[ignore = "set PMEV_TEST_LEAN and PMEV_TEST_EXPORT to private copies of Lean 4.36.0 and kproof-export"]
fn real_lean_jobs_run_through_the_whole_worker() {
    let path = |name: &str| PathBuf::from(std::env::var_os(name).expect(name));
    let toolchain = Toolchain::locate(TOOLCHAIN, &path("PMEV_TEST_LEAN")).unwrap();
    let program = path("PMEV_TEST_EXPORT");
    let digest = hex::encode(Sha256::digest(fs::read(&program).unwrap()));
    let tool = ExportTool::locate(&program, &digest, "4.36.0").unwrap();
    let dir = tempfile::tempdir().unwrap();
    let base = simplified(fs::canonicalize(dir.path()).unwrap());
    let store = LocalStore::open(base.join("cas"), GIB).unwrap();
    crate::host::allow_cas(&base.join("cas")).unwrap();
    crate::host::allow_toolchain(&toolchain.root).unwrap();
    crate::host::allow_toolchain(tool.dir()).unwrap();
    let sandbox = crate::host::Sandbox::new().unwrap();
    toolchain.probe(&sandbox, &base.join("probe")).unwrap();

    let sources = base.join("reference");
    let lib_a = "def Dep.a : Nat := 41\n";
    let lib_b = "theorem Dep.b : 1 + 1 = 2 := rfl\n";
    let olean_a = reference_olean(&toolchain, &sources, "Dep.A", lib_a);
    let olean_b = reference_olean(&toolchain, &sources, "Ext.B", lib_b);
    let window = pmev_cas::packfile::BASE_WINDOW.start;
    let (moved, _) = relocate_group(&[&olean_b], window).unwrap();
    let pack = publish(make_pack(&[("Ext.B", &moved[0])], 1));

    let config = EngineConfig {
        toolchains: BTreeMap::from([(TOOLCHAIN.to_owned(), toolchain)]),
        store,
        jobs_root: base.join("jobs"),
        fetcher: local_fetcher(),
        trust: Some(TrustRootLedger::open(test_trust(), base.join("trust-roots")).unwrap()),
        trust_root_base_url: None,
        threads: 2,
        home: None,
    };
    let mut engine = LeanEngine::new(config, Box::new(sandbox)).unwrap();
    engine.enable_export(Box::new(tool)).unwrap();

    let checked = |body: &str| format!("{body}\n#print axioms t\n{VERSION_CHECK}\n");
    let mut with_dependencies = draft(&checked(
        "import Dep.A\nimport Ext.B\ntheorem t : Dep.a + 1 = 42 ∧ 1 + 1 = 2 := ⟨rfl, Dep.b⟩",
    ));
    with_dependencies.dependency_plan.precompiled_modules = vec![PrecompiledModule {
        module: "Ext.B".into(),
        pack,
    }];
    with_dependencies
        .dependency_plan
        .compile_from_source_modules = vec![SourceModule {
        module: "Dep.A".into(),
        source_zst_b64: pack_source(lib_a.as_bytes()),
        expected_public_olean_blake3: blake3::hash(&olean_a).to_hex().to_string(),
    }];
    let endless = "partial def spin (n : Nat) : IO Unit := spin (n + 1)\n#eval spin 0";
    let mut timeout = draft(endless);
    timeout.execution_spec.timeout_secs = 5;
    let mut greedy =
        draft("partial def grow (a : Array Nat) : IO Unit := grow (a ++ a)\n#eval grow #[1, 2, 3]");
    greedy.execution_spec.memory_cap_mb = 1024;

    let as_formal = |job: &ClaimAssignment| {
        let mut job = job.clone();
        job.execution_spec.capability = "lean4:l1".into();
        job.execution_spec.delivery_mode = DeliveryMode::KproofUploadUnder16Mb;
        job
    };
    let formal_cases = [
        (
            "certificate",
            as_formal(&draft(&checked("theorem t : 2 + 2 = 4 := rfl"))),
        ),
        ("certificate", as_formal(&with_dependencies)),
        (
            "rejected",
            as_formal(&draft(&checked("theorem t : 2 + 2 = 5 := rfl"))),
        ),
        (
            "rejected",
            as_formal(&draft(&checked(
                "axiom cheat : False\ntheorem t : 1 = 2 := cheat.elim",
            ))),
        ),
        (
            "environment",
            as_formal(&draft("#eval (IO.Process.exit 0 : IO Unit)")),
        ),
        ("timeout", as_formal(&timeout)),
        ("oom", as_formal(&greedy)),
    ];
    let mut cases: Vec<(&str, ClaimAssignment)> = vec![
        ("passed", draft(&checked("theorem t : 2 + 2 = 4 := rfl"))),
        ("passed", with_dependencies),
        ("rejected", draft(&checked("theorem t : 2 + 2 = 5 := rfl"))),
        (
            "rejected",
            draft(&checked("theorem t : 2 + 2 = 5 := sorry")),
        ),
        (
            "rejected",
            draft(&checked(
                "axiom cheat : False\ntheorem t : 1 = 2 := cheat.elim",
            )),
        ),
        (
            "environment",
            draft(&checked("import Not.There\ntheorem t : True := trivial")),
        ),
        // 提前以 0 退出不能骗到通过。
        ("environment", draft("#eval (IO.Process.exit 0 : IO Unit)")),
        ("timeout", timeout),
        ("oom", greedy),
    ];
    cases.extend(formal_cases);
    let mut names = Vec::new();
    let center = Center::new();
    for (number, (name, mut job)) in cases.into_iter().enumerate() {
        job.lease.lease_id = format!("lease-{:016x}", number + 1);
        job.target_payload.target_constants = vec!["t".into()];
        names.push(name);
        center.with(|inner| inner.jobs.push_back(job));
    }
    let patience = Duration::from_secs(300);
    drive(&center, &engine, &FakeHost::default(), quick(), |_| {
        wait_until("every verdict", patience, || {
            center.with(|inner| inner.submissions.len() + inner.declines.len() == names.len())
        });
        // 最后取消一个正在运行的任务，沙箱应当很快停下。
        let mut job = draft(endless);
        job.lease.lease_id = "lease-00000000000000ff".into();
        center.with(|inner| inner.jobs.push_back(job));
        wait_until("start", patience, || {
            center.with(|inner| inner.starts.len() == names.len() + 1)
        });
        thread::sleep(Duration::from_secs(2));
        let cancelled = Instant::now();
        center.with(|inner| inner.cancel = true);
        wait_until("cleanup", patience, || {
            fs::read_dir(base.join("jobs")).unwrap().count() == 0
        });
        assert!(cancelled.elapsed() < Duration::from_secs(10));
    });
    center.with(|inner| {
        assert!(inner.declines.is_empty());
        let seen: Vec<&str> = inner
            .submissions
            .iter()
            .map(|(_, meta)| {
                println!("{} ms: {:?}", meta.elapsed_ms, meta.result);
                match &meta.result {
                    EdgeResult::DraftPassed(_) => "passed",
                    EdgeResult::KproofUploaded(_) => "certificate",
                    EdgeResult::OomExceededTier(_) => "oom",
                    EdgeResult::InfraFault(fault) => match fault.failure_class {
                        FailureClass::Timeout => "timeout",
                        FailureClass::ResourceLimit => "resource_limit",
                        _ => "environment",
                    },
                    _ => "rejected",
                }
            })
            .collect();
        assert_eq!(seen, names);
        // 中心收到的字节要能解析出目标定理，引用的依赖不在其中。
        for (body, meta) in &inner.submissions {
            let EdgeResult::KproofUploaded(report) = &meta.result else {
                continue;
            };
            let bytes = received_certificate(body, report);
            assert_eq!(hex::encode(Sha256::digest(&bytes)), report.kproof_sha256);
            let dag = KproofDag::parse(&bytes).unwrap();
            let constants: Vec<String> = dag
                .constants()
                .iter()
                .map(|constant| dag.display(constant.name))
                .collect();
            assert_eq!(constants, ["t"]);
        }
    });
}

// ---------------------------------------------------------------- 信任根轮转与反扣留（O1）

fn root_with_key(version: u64, seed: u8) -> TrustRoot {
    trust_root(&PackTrustRoot {
        version,
        base_keys: vec![hex::encode(signing_key(seed).verifying_key().to_bytes())],
        base_threshold: 1,
        extension_keys: Vec::new(),
        extension_threshold: 1,
        reserved_namespaces: Vec::new(),
    })
    .unwrap()
}

/// 可动态切换是否提供文件的本地 HTTP 服务，用于模拟轮转文档先被扣留（404）后恢复。
fn serve_dynamic(handler: impl Fn(&str) -> Option<Vec<u8>> + Send + Sync + 'static) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let handler = Arc::new(handler);
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let handler = Arc::clone(&handler);
            thread::spawn(move || {
                let mut stream = stream;
                let mut lines = BufReader::new(stream.try_clone().unwrap()).lines();
                let Some(Ok(first)) = lines.next() else {
                    return;
                };
                for line in lines.map_while(Result::ok) {
                    if line.is_empty() {
                        break;
                    }
                }
                let path = first.split(' ').nth(1).unwrap_or_default();
                let (status, body) = match handler(path) {
                    Some(bytes) => ("200 OK", bytes),
                    None => ("404 Not Found", Vec::new()),
                };
                let head = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(&[head.as_bytes(), &body].concat());
            });
        }
    });
    base
}

#[test]
fn worker_rotates_trust_root_multi_step_and_replays_from_disk_after_restart() {
    let v1 = root_with_key(1, 1);
    let v2 = root_with_key(2, 2);
    let v3 = root_with_key(3, 3);
    let doc2 = sign_trust_root(&v2, &[signing_key(1), signing_key(2)]).unwrap();
    let doc3 = sign_trust_root(&v3, &[signing_key(2), signing_key(3)]).unwrap();

    let roots_url = serve_files(BTreeMap::from([
        ("/roots/v2.pmroot", doc2),
        ("/roots/v3.pmroot", doc3),
    ]));

    let data_v3 = olean(1);
    let data_revoked = olean(2);
    let pack_v3 = publish(make_pack(&[("Dep.A", &data_v3)], 3));
    // 用已吊销的 v1 密钥签发一个不同内容的包，确保旋转到 v3 后无法再被接受。
    let pack_v1 = publish(make_pack(&[("Dep.A", &data_revoked)], 1));

    let bench = Bench::new();
    let engine = bench.engine(compile_dependency, None, Some(v1.clone()));
    assert_eq!(engine.trust_root_version(), Some(1));

    let center = Center::new();
    center.with(|inner| {
        inner.min_trust_root_version = Some(3);
        inner.trust_root_base_url = Some(format!("{roots_url}/roots"));
        inner.jobs.push_back(importing("Dep.A", &pack_v3));
    });

    drive(&center, &engine, &FakeHost::default(), quick(), |_| {
        center.wait("v3 pack job submission", |inner| {
            !inner.submissions.is_empty()
        });
        wait_until("heartbeat reporting v3", Duration::from_secs(10), || {
            center.with(|inner| {
                inner
                    .heartbeats
                    .iter()
                    .any(|h| h.trust_root_version == Some(3))
            })
        });
    });

    assert_eq!(engine.trust_root_version(), Some(3));
    center.with(|inner| {
        assert!(matches!(
            inner.submissions[0].1.result,
            EdgeResult::DraftPassed(_)
        ));
    });
    // 旧 v1 密钥签发的包已被吊销。
    assert_eq!(
        engine
            .prepare(&importing("Dep.A", &pack_v1), &control())
            .err(),
        Some(DeclineReason::DependencyUnavailable)
    );

    // 模拟进程重启：用同一创世根 v1 重新打开本地账本，无需网络即可恢复到 v3。
    drop(engine);
    let restarted = bench.engine(compile_dependency, None, Some(v1));
    assert_eq!(restarted.trust_root_version(), Some(3));
    let prepared = restarted
        .prepare(&importing("Dep.A", &pack_v3), &control())
        .expect("restarted worker accepts v3 pack from replayed ledger");
    let result = *restarted
        .execute(prepared, &importing("Dep.A", &pack_v3), &control())
        .result;
    assert!(matches!(result, EdgeResult::DraftPassed(_)), "{result:?}");
}

#[test]
fn withheld_trust_root_pauses_claims_fail_closed_and_recovers_when_available() {
    let v1 = root_with_key(1, 1);
    let v2 = root_with_key(2, 2);
    let doc2 = sign_trust_root(&v2, &[signing_key(1), signing_key(2)]).unwrap();

    let serve_v2 = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&serve_v2);
    let roots_url = serve_dynamic(move |path| {
        if path == "/roots/v2.pmroot" && flag.load(std::sync::atomic::Ordering::SeqCst) {
            Some(doc2.clone())
        } else {
            None
        }
    });

    let data = olean(1);
    let pack_v2 = publish(make_pack(&[("Dep.A", &data)], 2));

    let bench = Bench::new();
    let engine = bench.engine_with_trust_url(
        compile_dependency,
        None,
        Some(v1),
        Some(format!("{roots_url}/roots")),
    );

    let center = Center::new();
    center.with(|inner| {
        inner.min_trust_root_version = Some(2);
        // 不下发 trust_root_base_url，验证本地 config.trust_root_base_url 生效。
        inner.jobs.push_back(importing("Dep.A", &pack_v2));
    });

    drive(&center, &engine, &FakeHost::default(), quick(), |_| {
        wait_until(
            "heartbeats while v2.pmroot is withheld",
            Duration::from_secs(10),
            || center.with(|inner| inner.heartbeats.len() >= 2),
        );
        center.with(|inner| {
            assert!(
                inner.claims.is_empty(),
                "worker must stay fail-closed and claim nothing while rotation is withheld"
            );
            assert_eq!(inner.heartbeats[0].trust_root_version, Some(1));
            assert_eq!(inner.heartbeats[1].trust_root_version, Some(1));
            assert_eq!(inner.heartbeats[1].sandbox_slots_free, 0);
        });
        assert!(!bench.trust_dir().join("v2.pmroot").exists());

        // 恢复提供 v2.pmroot 后，worker 自动轮转、落盘并恢复领单完成任务。
        serve_v2.store(true, std::sync::atomic::Ordering::SeqCst);
        center.wait("job submission after v2.pmroot served", |inner| {
            !inner.submissions.is_empty()
        });
        wait_until("heartbeat reporting v2", Duration::from_secs(10), || {
            center.with(|inner| {
                inner
                    .heartbeats
                    .iter()
                    .any(|h| h.trust_root_version == Some(2))
            })
        });
    });

    assert_eq!(engine.trust_root_version(), Some(2));
    assert!(bench.trust_dir().join("v2.pmroot").is_file());
    center.with(|inner| {
        assert!(matches!(
            inner.submissions[0].1.result,
            EdgeResult::DraftPassed(_)
        ));
    });
}

#[test]
fn forged_trust_root_rotation_keeps_worker_fail_closed_without_writing_disk() {
    let v1 = root_with_key(1, 1);
    let forged_v2 = root_with_key(2, 9);
    // 只用攻击者密钥签发，缺少旧根 key(1) 签名。
    let forged_doc = sign_trust_root(&forged_v2, &[signing_key(9)]).unwrap();
    let roots_url = serve_files(BTreeMap::from([("/roots/v2.pmroot", forged_doc)]));

    let bench = Bench::new();
    let engine = bench.engine(compile_dependency, None, Some(v1));

    let center = Center::new();
    center.with(|inner| {
        inner.min_trust_root_version = Some(2);
        inner.trust_root_base_url = Some(format!("{roots_url}/roots"));
        inner.jobs.push_back(draft("theorem t : True := trivial"));
    });

    drive(&center, &engine, &FakeHost::default(), quick(), |_| {
        wait_until(
            "two heartbeats against forged root",
            Duration::from_secs(10),
            || center.with(|inner| inner.heartbeats.len() >= 2),
        );
        center.with(|inner| {
            assert!(
                inner.claims.is_empty(),
                "must refuse claims on forged rotation"
            );
            assert_eq!(inner.heartbeats[1].trust_root_version, Some(1));
            assert_eq!(inner.heartbeats[1].sandbox_slots_free, 0);
        });
    });

    assert_eq!(engine.trust_root_version(), Some(1));
    assert!(!bench.trust_dir().join("v2.pmroot").exists());
}

// ---------------------------------------------------------------- P0-1 pids 串行重试

type ExportRespond =
    dyn Fn(usize, &ExportRequest<'_>) -> Result<ExportOutcome, SandboxError> + Send + Sync;

struct RecordingExporter {
    calls: Arc<Mutex<Vec<Vec<OsString>>>>,
    respond: Box<ExportRespond>,
}

impl KproofExporter for RecordingExporter {
    fn export(
        &self,
        request: &ExportRequest<'_>,
        _: &dyn SandboxRunner,
        _: &JobControl,
    ) -> Result<ExportOutcome, SandboxError> {
        let mut calls = self.calls.lock().unwrap();
        let attempt = calls.len();
        calls.push(request.lean_args.to_vec());
        drop(calls);
        (self.respond)(attempt, request)
    }
}

fn has_flag(args: &[OsString], flag: &str) -> bool {
    args.iter().any(|arg| arg == flag)
}

fn flag_value<'a>(args: &'a [OsString], flag: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|pair| pair[0] == flag)
        .and_then(|pair| pair[1].to_str())
}

#[test]
fn draft_retries_serially_after_pids_limit_and_preserves_stdin() {
    let bench = Bench::new();
    let attempt = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let attempt_in = Arc::clone(&attempt);
    let engine = bench.engine(
        move |_, _| {
            if attempt_in.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                let mut r = report(Termination::Exited(1), "");
                r.process_limit_hits = 3;
                r
            } else {
                proved()
            }
        },
        None,
        None,
    );
    let mut job = draft("theorem t : True := trivial");
    job.execution_spec.timeout_secs = 60;
    assert!(matches!(run(&engine, &job), EdgeResult::DraftPassed(_)));
    let runs = bench.runs();
    assert_eq!(runs.len(), 2);
    assert_eq!(flag_value(&runs[0].args, "-j"), Some("2"));
    assert!(!has_flag(&runs[0].args, "-DElab.async=false"));
    assert_eq!(flag_value(&runs[1].args, "-j"), Some("1"));
    assert!(has_flag(&runs[1].args, "-DElab.async=false"));
    assert_eq!(runs[0].stdin, runs[1].stdin);
    assert_eq!(runs[1].stdin, b"theorem t : True := trivial");
}

#[test]
fn draft_retries_serially_on_eagain_stderr_even_without_cgroup_counter() {
    let bench = Bench::new();
    let attempt = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let attempt_in = Arc::clone(&attempt);
    let engine = bench.engine(
        move |_, _| {
            if attempt_in.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                let mut r = report(Termination::Signaled(6), "");
                r.stderr.bytes =
                    b"terminate called after throwing 'std::system_error': Resource temporarily unavailable\n"
                        .to_vec();
                r
            } else {
                proved()
            }
        },
        None,
        None,
    );
    let mut job = draft("theorem t : True := trivial");
    job.execution_spec.timeout_secs = 60;
    assert!(matches!(run(&engine, &job), EdgeResult::DraftPassed(_)));
    let runs = bench.runs();
    assert_eq!(runs.len(), 2);
    assert_eq!(flag_value(&runs[1].args, "-j"), Some("1"));
    assert!(has_flag(&runs[1].args, "-DElab.async=false"));
}

#[test]
fn formal_retries_serially_after_pids_limit_and_uploads_certificate() {
    let bench = Bench::new();
    let calls: Arc<Mutex<Vec<Vec<OsString>>>> = Arc::default();
    let exporter = RecordingExporter {
        calls: Arc::clone(&calls),
        respond: Box::new(|attempt, request| {
            assert_eq!(
                fs::read_dir(request.workspace.scratch_dir())
                    .unwrap()
                    .count(),
                0
            );
            if attempt == 0 {
                let mut r = report(Termination::Exited(1), "");
                r.process_limit_hits = 2;
                Ok(ExportOutcome {
                    compile: r,
                    certificate: None,
                })
            } else {
                let cert = request.workspace.scratch_dir().join("certificate.kproof");
                let mut bytes = KPROOF_MAGIC.to_vec();
                bytes.extend_from_slice(b"valid-cert-body");
                fs::write(&cert, bytes).unwrap();
                Ok(ExportOutcome {
                    compile: proved(),
                    certificate: Some(Certificate::Written(cert)),
                })
            }
        }),
    };
    let engine = bench.engine(|_, _| unreachable!(), Some(Box::new(exporter)), None);
    let mut job = formal("theorem t : True := trivial");
    job.execution_spec.timeout_secs = 60;
    assert!(matches!(run(&engine, &job), EdgeResult::KproofUploaded(_)));
    let calls = calls.lock().unwrap();
    assert_eq!(calls.len(), 2);
    assert_eq!(flag_value(&calls[0], "-j"), Some("2"));
    assert!(!has_flag(&calls[0], "-DElab.async=false"));
    assert_eq!(flag_value(&calls[1], "-j"), Some("1"));
    assert!(has_flag(&calls[1], "-DElab.async=false"));
}

#[test]
fn pids_retry_stops_after_one_retry_and_skips_non_pids_or_short_budget() {
    // Persistent pids limit: exactly 2 attempts, then ResourceLimit.
    let bench = Bench::new();
    let engine = bench.engine(
        |_, _| {
            let mut r = report(Termination::Exited(1), "");
            r.process_limit_hits = 1;
            r
        },
        None,
        None,
    );
    let mut job = draft("theorem t : True := trivial");
    job.execution_spec.timeout_secs = 60;
    let (class, _) = fault(&run(&engine, &job));
    assert_eq!(class, FailureClass::ResourceLimit);
    assert_eq!(bench.runs().len(), 2);

    // Proof rejection without pids hits: never retried.
    let bench2 = Bench::new();
    let engine2 = bench2.engine(
        |_, _| report(Termination::Exited(1), &message("error", "type mismatch")),
        None,
        None,
    );
    assert!(matches!(run(&engine2, &job), EdgeResult::Failed(_)));
    assert_eq!(bench2.runs().len(), 1);

    // Remaining time below MIN_PID_RETRY_TIME: never retried, stays ResourceLimit.
    let bench3 = Bench::new();
    let engine3 = bench3.engine(
        |_, _| {
            let mut r = report(Termination::Exited(1), "");
            r.process_limit_hits = 1;
            r
        },
        None,
        None,
    );
    let mut short_job = draft("theorem t : True := trivial");
    short_job.execution_spec.timeout_secs = 2;
    let (class, _) = fault(&run(&engine3, &short_job));
    assert_eq!(class, FailureClass::ResourceLimit);
    assert_eq!(bench3.runs().len(), 1);
}

#[test]
fn dependency_build_retries_serially_after_pids_limit() {
    let bench = Bench::new();
    let olean_bytes = b"compiled-olean-payload";
    let expected_hash = blake3::hash(olean_bytes).to_hex().to_string();
    let dep_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let dep_calls_in = Arc::clone(&dep_calls);
    let engine = bench.engine(
        move |spec, _| {
            if spec.outputs.iter().any(|p| p == Path::new("module.olean")) {
                if dep_calls_in.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                    let mut r = report(Termination::Exited(1), "");
                    r.process_limit_hits = 1;
                    return r;
                }
                fs::write(spec.scratch.join("module.olean"), olean_bytes).unwrap();
                let mut r = report(Termination::Exited(0), "");
                r.outputs = vec![PathBuf::from("module.olean")];
                return r;
            }
            proved()
        },
        None,
        None,
    );
    let mut job = draft("import Local.Dep\ntheorem t : True := trivial");
    job.execution_spec.timeout_secs = 60;
    job.dependency_plan
        .compile_from_source_modules
        .push(SourceModule {
            module: "Local.Dep".into(),
            source_zst_b64: pack_source(b"def x := 1"),
            expected_public_olean_blake3: expected_hash,
        });
    assert!(matches!(run(&engine, &job), EdgeResult::DraftPassed(_)));
    let runs = bench.runs();
    assert_eq!(runs.len(), 3);
    assert_eq!(flag_value(&runs[0].args, "-j"), Some("2"));
    assert_eq!(flag_value(&runs[1].args, "-j"), Some("1"));
    // Dependency builds verify expected_public_olean_blake3, so serial retry must keep
    // Elab.async=true to preserve bit-exact .olean output (EXP W11).
    assert!(!has_flag(&runs[1].args, "-DElab.async=false"));
    assert_eq!(flag_value(&runs[2].args, "-j"), Some("2"));
}

#[test]
fn single_thread_target_disables_async_and_skips_redundant_serial_retry() {
    let bench = Bench::new();
    let toolchain = Toolchain::locate(TOOLCHAIN, &bench.dir.path().join("toolchain")).unwrap();
    let sandbox = FakeSandbox {
        respond: Box::new(|_, _| proved()),
        runs: Arc::clone(&bench.runs),
    };
    let config = EngineConfig {
        toolchains: BTreeMap::from([(TOOLCHAIN.to_owned(), toolchain)]),
        store: LocalStore::open(bench.dir.path().join("cas"), GIB).unwrap(),
        jobs_root: bench.jobs(),
        fetcher: local_fetcher(),
        trust: None,
        trust_root_base_url: None,
        threads: 1,
        home: None,
    };
    let engine = LeanEngine::new(config, Box::new(sandbox)).unwrap();
    let job = draft("theorem t : True := trivial");
    assert!(matches!(run(&engine, &job), EdgeResult::DraftPassed(_)));
    let runs = bench.runs();
    assert_eq!(runs.len(), 1);
    assert_eq!(flag_value(&runs[0].args, "-j"), Some("1"));
    assert!(has_flag(&runs[0].args, "-DElab.async=false"));

    // When threads == 1 already, a pids hit must NOT waste a duplicate identical retry.
    let bench2 = Bench::new();
    let tc2 = Toolchain::locate(TOOLCHAIN, &bench2.dir.path().join("toolchain")).unwrap();
    let sandbox2 = FakeSandbox {
        respond: Box::new(|_, _| {
            let mut r = report(Termination::Exited(1), "");
            r.process_limit_hits = 1;
            r
        }),
        runs: Arc::clone(&bench2.runs),
    };
    let cfg2 = EngineConfig {
        toolchains: BTreeMap::from([(TOOLCHAIN.to_owned(), tc2)]),
        store: LocalStore::open(bench2.dir.path().join("cas"), GIB).unwrap(),
        jobs_root: bench2.jobs(),
        fetcher: local_fetcher(),
        trust: None,
        trust_root_base_url: None,
        threads: 1,
        home: None,
    };
    let engine2 = LeanEngine::new(cfg2, Box::new(sandbox2)).unwrap();
    let mut pids_job = draft("theorem t : True := trivial");
    pids_job.execution_spec.timeout_secs = 60;
    let (class, _) = fault(&run(&engine2, &pids_job));
    assert_eq!(class, FailureClass::ResourceLimit);
    assert_eq!(
        bench2.runs().len(),
        1,
        "threads=1 must not repeat the exact same serial command"
    );
}

#[test]
fn canonical_header_enforces_zero_tolerance_and_pch_key_binds_all_d_options() {
    // Pure single-line Classic imports pass.
    assert_eq!(
        extract_canonical_header(b"import Mathlib\ntheorem t : True := trivial\n"),
        Some(CanonicalHeader {
            kind: HeaderKind::Classic,
            text: "import Mathlib\n".to_owned(),
        })
    );
    assert_eq!(
        extract_canonical_header(
            b"import Init\r\nimport Std\r\n\r\ntheorem t : True := trivial\r\n"
        ),
        Some(CanonicalHeader {
            kind: HeaderKind::Classic,
            text: "import Init\nimport Std\n".to_owned(),
        })
    );

    // Pure Lean 4.36.0 `module` headers (including `public`, `meta`, `public meta`, same-line
    // Draft T1 `module import`, CRLF, and `public meta def` in body) pass as HeaderKind::Module.
    assert_eq!(
        extract_canonical_header(b"module\npublic import Mathlib\ntheorem t : True := trivial\n"),
        Some(CanonicalHeader {
            kind: HeaderKind::Module,
            text: "module\npublic import Mathlib\n".to_owned(),
        })
    );
    assert_eq!(
        extract_canonical_header(
            b"module\r\npublic import Std\r\nmeta import Lean\r\npublic meta import Init\r\n\r\npublic meta def x := 1\r\n"
        ),
        Some(CanonicalHeader {
            kind: HeaderKind::Module,
            text: "module\npublic import Std\nmeta import Lean\npublic meta import Init\n".to_owned(),
        })
    );
    assert_eq!(
        extract_canonical_header(b"module import Lean\ntheorem t : True := trivial\n"),
        Some(CanonicalHeader {
            kind: HeaderKind::Module,
            text: "module import Lean\n".to_owned(),
        })
    );

    // Leading trivia, comments, BOM, multi-line imports, tab-separated modifiers, double spaces,
    // invalid module modifiers, `import all`, and stray body imports MUST return None
    // (preventing 11x-13.8x PeakWS / 4.4x-9.4x latency mismatch explosions).
    for rejected in [
        b"-- leading comment\nimport Mathlib\ntheorem t : True := trivial\n".as_slice(),
        b"-- leading comment\nmodule\npublic import Mathlib\n".as_slice(),
        b"\nimport Mathlib\ntheorem t : True := trivial\n".as_slice(),
        b"  import Mathlib\ntheorem t : True := trivial\n".as_slice(),
        "\u{feff}import Mathlib\ntheorem t : True := trivial\n".as_bytes(),
        b"import Mathlib -- trailing comment\ntheorem t : True := trivial\n".as_slice(),
        b"import\nMathlib\ntheorem t : True := trivial\n".as_slice(),
        b"import Init\nimport\nMathlib\ntheorem t : True := trivial\n".as_slice(),
        b"import Init\npublic\timport Mathlib\ntheorem t : True := trivial\n".as_slice(),
        b"public\timport Mathlib\ntheorem t : True := trivial\n".as_slice(),
        b"module -- trailing comment\npublic import Mathlib\n".as_slice(),
        b"module\n\npublic import Mathlib\n".as_slice(),
        b"module\n-- comment\npublic import Mathlib\n".as_slice(),
        b"module\npublic  import Mathlib\n".as_slice(),
        b"module\nimport all Lean\ntheorem t : True := trivial\n".as_slice(),
        b"module\npublic import all Lean\ntheorem t : True := trivial\n".as_slice(),
        b"module\nprivate import Lean\ntheorem t : True := trivial\n".as_slice(),
        b"module\nmeta public import Lean\ntheorem t : True := trivial\n".as_slice(),
        b"module\ntheorem no_imports : True := trivial\n".as_slice(),
        b"module  import Lean\ntheorem t : True := trivial\n".as_slice(),
        b"prelude\nimport Init.Core\n".as_slice(),
        b"module\nprelude\npublic import Init.Core\n".as_slice(),
        b"/- block -/\nimport Mathlib\n".as_slice(),
        b"import Init\n\nimport Std\ntheorem t : True := trivial\n".as_slice(),
        b"module\npublic import Init\n\npublic import Std\n".as_slice(),
    ] {
        assert_eq!(
            extract_canonical_header(rejected),
            None,
            "must reject header: {:?}",
            String::from_utf8_lossy(rejected)
        );
    }

    // pch_cache_key must bind ALL -D options (order-independently) plus toolchain/pack/header.
    let k1 = pch_cache_key(
        "4.36.0",
        "bao_a",
        "import Mathlib\n",
        &["-DautoImplicit=false", "-DmaxHeartbeats=200000"],
    );
    let k1_reordered = pch_cache_key(
        "4.36.0",
        "bao_a",
        "import Mathlib\n",
        &["-DmaxHeartbeats=200000", "-DautoImplicit=false"],
    );
    assert_eq!(k1, k1_reordered, "-D option order must canonicalize");

    let k_hb = pch_cache_key(
        "4.36.0",
        "bao_a",
        "import Mathlib\n",
        &["-DautoImplicit=false", "-DmaxHeartbeats=400000"],
    );
    let k_async = pch_cache_key(
        "4.36.0",
        "bao_a",
        "import Mathlib\n",
        &[
            "-DautoImplicit=false",
            "-DmaxHeartbeats=200000",
            "-DElab.async=false",
        ],
    );
    let k_auto = pch_cache_key(
        "4.36.0",
        "bao_a",
        "import Mathlib\n",
        &["-DmaxHeartbeats=200000"],
    );
    let k_pack = pch_cache_key(
        "4.36.0",
        "bao_b",
        "import Mathlib\n",
        &["-DautoImplicit=false", "-DmaxHeartbeats=200000"],
    );
    assert_ne!(k1, k_hb, "maxHeartbeats must participate in PCH cache key");
    assert_ne!(k1, k_async, "Elab.async must participate in PCH cache key");
    assert_ne!(k1, k_auto, "autoImplicit must participate in PCH cache key");
    assert_ne!(
        k1, k_pack,
        "base pack bao_root must participate in PCH cache key"
    );

    assert!(is_light_submission(
        b"import Mathlib\ntheorem t : True := trivial\n"
    ));
    let heavy = (0..6)
        .map(|i| format!("theorem t{i} : True := trivial\n"))
        .collect::<String>();
    assert!(!is_light_submission(heavy.as_bytes()));
}

#[test]
fn pch_cache_warms_header_only_reuses_snapshot_and_poisons_on_crash() {
    use crate::pch_cache::{PchCache, PchCacheConfig, DEPS_OUTPUT_NAME, SNAP_OUTPUT_NAME};
    use std::sync::atomic::{AtomicUsize, Ordering};

    let bench = Bench::new();
    let pch_loads = Arc::new(AtomicUsize::new(0));
    let pch_loads_cb = Arc::clone(&pch_loads);

    let mut engine = bench.engine(
        move |spec, _| {
            if spec
                .args
                .iter()
                .any(|a| a.to_string_lossy().starts_with("--incr-header-save="))
            {
                // Invariant #4: header-only build must NEVER receive user proof body.
                assert_eq!(spec.stdin, b"import Lean\n");
                fs::write(spec.scratch.join(SNAP_OUTPUT_NAME), b"FAKE_OLEAN_V3_SNAP").unwrap();
                fs::write(
                    spec.scratch.join(DEPS_OUTPUT_NAME),
                    b"/toolchain/Lean.olean\n",
                )
                .unwrap();
                let mut r = report(Termination::Exited(0), "");
                r.outputs = vec![
                    PathBuf::from(SNAP_OUTPUT_NAME),
                    PathBuf::from(DEPS_OUTPUT_NAME),
                ];
                return r;
            }
            if spec
                .args
                .iter()
                .any(|a| a.to_string_lossy().starts_with("--incr-load="))
            {
                assert_eq!(
                    spec.env.get(&OsString::from("LEAN_IMPORT_WORKERS")),
                    Some(&OsString::from("4"))
                );
                let n = pch_loads_cb.fetch_add(1, Ordering::SeqCst);
                if n == 1 {
                    // Job 3: normal proof rejection must NOT poison healthy snapshot.
                    return report(
                        Termination::Exited(1),
                        &message("error", "type mismatch in user proof"),
                    );
                }
                if n == 2 {
                    // Job 4: simulated corrupt-snap SIGSEGV (0xC0000005 / Signal 11) must poison
                    // and trigger one automatic cold retry.
                    return report(Termination::Signaled(11), "");
                }
            }
            proved()
        },
        None,
        None,
    );
    let cache = PchCache::open(PchCacheConfig::new(bench.dir.path().join("pch"))).unwrap();
    engine.enable_pch_cache(cache);

    // Job 1 (1st hit < min_hits=2): cold run only.
    let job1 = draft("import Lean\ntheorem t : True := trivial\n");
    assert!(matches!(run(&engine, &job1), EdgeResult::DraftPassed(_)));
    assert_eq!(bench.runs().len(), 1);
    assert!(!bench.runs()[0]
        .args
        .iter()
        .any(|a| a.to_string_lossy().starts_with("--incr-")));

    // Job 2 (2nd hit): warms header-only snapshot, then immediately executes with --incr-load.
    let job2 = draft("import Lean\ntheorem t : 1 + 1 = 2 := rfl\n");
    assert!(matches!(run(&engine, &job2), EdgeResult::DraftPassed(_)));
    let runs = bench.runs();
    assert_eq!(runs.len(), 3);
    assert!(runs[1]
        .args
        .iter()
        .any(|a| a.to_string_lossy().starts_with("--incr-header-save=")));
    assert!(runs[2]
        .args
        .iter()
        .any(|a| a.to_string_lossy().starts_with("--incr-load=")));

    // Job 3 (user proof error): uses --incr-load, returns Failed, does NOT poison cache.
    let job3 = draft("import Lean\ntheorem t : 1 = 2 := rfl\n");
    assert!(matches!(run(&engine, &job3), EdgeResult::Failed(_)));
    assert_eq!(bench.runs().len(), 4);

    // Job 4 (SIGSEGV on --incr-load): poisons snapshot and automatically retries cold -> passes!
    let job4 = draft("import Lean\ntheorem t : 2 + 2 = 4 := rfl\n");
    assert!(matches!(run(&engine, &job4), EdgeResult::DraftPassed(_)));
    let runs = bench.runs();
    assert_eq!(runs.len(), 6);
    assert!(runs[4]
        .args
        .iter()
        .any(|a| a.to_string_lossy().starts_with("--incr-load=")));
    assert!(
        !runs[5]
            .args
            .iter()
            .any(|a| a.to_string_lossy().starts_with("--incr-")),
        "cold retry after SIGSEGV must not pass --incr-load"
    );

    // Job 5 (leading comment): zero-tolerance gate skips PCH completely.
    let commented = draft("-- leading comment\nimport Lean\ntheorem t : True := trivial\n");
    assert!(matches!(
        run(&engine, &commented),
        EdgeResult::DraftPassed(_)
    ));
    let runs = bench.runs();
    assert_eq!(runs.len(), 7);
    assert!(!runs[6]
        .args
        .iter()
        .any(|a| a.to_string_lossy().starts_with("--incr-")));
}

#[test]
fn module_pch_and_draft_only_t1_gate_never_touches_formal_jobs() {
    use crate::pch_cache::{PchCache, PchCacheConfig, DEPS_OUTPUT_NAME, SNAP_OUTPUT_NAME};

    struct CapturingExporter(Arc<Mutex<Vec<Vec<u8>>>>);
    impl KproofExporter for CapturingExporter {
        fn export(
            &self,
            request: &ExportRequest<'_>,
            _: &dyn SandboxRunner,
            _: &JobControl,
        ) -> Result<ExportOutcome, SandboxError> {
            self.0.lock().unwrap().push(request.source.to_vec());
            let path = request.workspace.scratch_dir().join("cert.kproof");
            let mut body = KPROOF_MAGIC.to_vec();
            body.extend_from_slice(b"ok");
            fs::write(&path, body).unwrap();
            Ok(ExportOutcome {
                compile: proved(),
                certificate: Some(Certificate::Written(path)),
            })
        }
    }

    let bench = Bench::new();
    let exported_sources = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let exporter = Box::new(CapturingExporter(Arc::clone(&exported_sources)));

    let mut engine = bench.engine(
        move |spec, _| {
            if spec
                .args
                .iter()
                .any(|a| a.to_string_lossy().starts_with("--incr-header-save="))
            {
                fs::write(spec.scratch.join(SNAP_OUTPUT_NAME), b"MOD_SNAP").unwrap();
                fs::write(spec.scratch.join(DEPS_OUTPUT_NAME), b"/tc/Lean.olean\n").unwrap();
                let mut r = report(Termination::Exited(0), "");
                r.outputs = vec![
                    PathBuf::from(SNAP_OUTPUT_NAME),
                    PathBuf::from(DEPS_OUTPUT_NAME),
                ];
                return r;
            }
            // Simulate a non-module upstream failure on `import Std.LegacyTest` to verify
            // automatic Classic fallback with zero false rejections.
            if spec.stdin.starts_with(b"module import Std.LegacyTest\n") {
                return report(
                    Termination::Exited(1),
                    &message(
                        "error",
                        "cannot import non-`module` Std.LegacyTest from `module`",
                    ),
                );
            }
            proved()
        },
        Some(exporter),
        None,
    );

    let mut cfg = PchCacheConfig::new(bench.dir.path().join("pch"));
    cfg.min_hits_to_build = 1;
    engine.enable_pch_cache(PchCache::open(cfg).unwrap());
    engine.enable_draft_auto_module(true);

    // 1. Draft (`lean4:l1-draft`) on Lean stdlib receives same-line `"module "` T1 prefix
    //    (zero line shift!) and immediately builds + hits a `Module` PCH snapshot.
    let d1 = draft("import Lean\ntheorem t : True := trivial\n");
    assert!(matches!(run(&engine, &d1), EdgeResult::DraftPassed(_)));
    let runs = bench.runs();
    assert_eq!(runs.len(), 2);
    assert_eq!(runs[0].stdin, b"module import Lean\n");
    assert_eq!(
        runs[1].stdin,
        b"module import Lean\ntheorem t : True := trivial\n"
    );
    assert!(runs[1]
        .args
        .iter()
        .any(|a| a.to_string_lossy().starts_with("--incr-load=")));

    // 2. Formal (`lean4:l1`) with identical source MUST NEVER receive `"module "` T1!
    let f1 = formal("import Lean\ntheorem t : True := trivial\n");
    assert!(matches!(run(&engine, &f1), EdgeResult::KproofUploaded(_)));
    let captured = exported_sources.lock().unwrap();
    assert_eq!(
        captured.last().unwrap().as_slice(),
        b"import Lean\ntheorem t : True := trivial\n",
        "lean4:l1 formal jobs MUST NEVER receive Draft T1 module injection"
    );

    // 3. Native `module\npublic import Lean\n` builds and reuses its own isolated Module PCH.
    let m1 =
        draft("module\npublic import Lean\npublic section\ntheorem t : True := trivial\nend\n");
    assert!(matches!(run(&engine, &m1), EdgeResult::DraftPassed(_)));
    let runs = bench.runs();
    assert_eq!(runs[2].stdin, b"import Lean\n");
    assert_eq!(runs[3].stdin, b"module\npublic import Lean\n");
    assert!(runs[4]
        .args
        .iter()
        .any(|a| a.to_string_lossy().starts_with("--incr-load=")));

    // 4. Draft importing non-module CLI driver (`Leanc`) or non-stdlib (`Mathlib` with empty
    //    `prepared.files`, guarding against vacuous truth with BaseViewCache) skips T1 completely.
    for untouched in [
        "import Leanc\ntheorem t : True := trivial\n",
        "import Mathlib\ntheorem t : True := trivial\n",
    ] {
        let j = draft(untouched);
        assert!(matches!(run(&engine, &j), EdgeResult::DraftPassed(_)));
        assert_eq!(bench.runs().last().unwrap().stdin, untouched.as_bytes());
    }

    // 5. Draft hitting unexpected `cannot import non-module` auto-falls back to Classic source.
    let fallback_draft = draft("import Std.LegacyTest\ntheorem t : True := trivial\n");
    assert!(matches!(
        run(&engine, &fallback_draft),
        EdgeResult::DraftPassed(_)
    ));
    assert_eq!(
        bench.runs().last().unwrap().stdin,
        b"import Std.LegacyTest\ntheorem t : True := trivial\n"
    );

    // 6. `all_dependencies_are_module` rejects empty slice (zero vacuous truth!) and enforces D7
    //    `.olean` <-> `.olean.private` pairing.
    let store = LocalStore::open(bench.dir.path().join("cas-mod-check"), GIB).unwrap();
    let f_ol_plain = store
        .put_bytes(blake3::hash(b"ol-plain"), b"ol-plain")
        .unwrap();
    let f_ol_mod = store.put_bytes(blake3::hash(b"ol-mod"), b"ol-mod").unwrap();
    let f_pr_mod = store.put_bytes(blake3::hash(b"pr-mod"), b"pr-mod").unwrap();
    assert!(!all_dependencies_are_module(&[]));
    assert!(!all_dependencies_are_module(&[ResolvedFile {
        kind: FileKind::Olean,
        target: "Mathlib/Basic.olean".into(),
        file: f_ol_plain,
    }]));
    assert!(all_dependencies_are_module(&[
        ResolvedFile {
            kind: FileKind::Olean,
            target: "Mathlib/Basic.olean".into(),
            file: f_ol_mod,
        },
        ResolvedFile {
            kind: FileKind::OleanPrivate,
            target: "Mathlib/Basic.olean.private".into(),
            file: f_pr_mod,
        },
    ]));
}

#[test]
fn draft_t1_binary_ismodule_probe_four_quadrants_and_unexposed_fallback() {
    let make_olean_v2 = |is_module: bool| -> Vec<u8> {
        let mut buf = vec![0u8; 160];
        buf[0..5].copy_from_slice(b"olean");
        buf[5] = 2;
        let base_addr: u64 = pmev_cas::packfile::BASE_WINDOW.start + (1 << 24);
        let root_off: u64 = 96;
        buf[80..88].copy_from_slice(&base_addr.to_le_bytes());
        buf[88..96].copy_from_slice(&(base_addr + root_off).to_le_bytes());
        buf[100..102].copy_from_slice(&56u16.to_le_bytes());
        buf[102] = 5;
        buf[144] = u8::from(is_module);
        buf
    };

    let bench = Bench::new();
    let tc_lib = bench.dir.path().join("toolchain/lib/lean");
    fs::create_dir_all(&tc_lib).unwrap();
    // Q1: Classic external `.olean` (isModule = 0x00).
    fs::write(tc_lib.join("ClassicExt.olean"), make_olean_v2(false)).unwrap();
    // Q2: 1-part stripped `module` external `.olean` (isModule = 0x01, NO `.olean.private`!).
    fs::write(tc_lib.join("ModMathlib.olean"), make_olean_v2(true)).unwrap();
    // Q3: Truncated/malformed `.olean` (must fail closed without panic).
    fs::write(tc_lib.join("CorruptExt.olean"), &make_olean_v2(true)[..40]).unwrap();
    // Q4: 1-part `module` `.olean` whose upstream `def` lacks `@[expose]`.
    fs::write(tc_lib.join("UnexposedMod.olean"), make_olean_v2(true)).unwrap();

    let mut engine = bench.engine(
        move |spec, _| {
            if spec.stdin.starts_with(b"module import UnexposedMod\n") {
                return report(
                    Termination::Exited(1),
                    &message(
                        "error",
                        "Invalid `⟨...⟩` notation: The expected type `ChunkOK 2` is not an inductive type",
                    ),
                );
            }
            proved()
        },
        None,
        None,
    );
    engine.enable_draft_auto_module(true);

    // Quadrant 1: Classic `.olean` -> 105B probe returns false -> T1 skipped.
    let q1 = draft("import ClassicExt\ntheorem t : True := trivial\n");
    assert!(matches!(run(&engine, &q1), EdgeResult::DraftPassed(_)));
    assert_eq!(
        bench.runs().last().unwrap().stdin,
        b"import ClassicExt\ntheorem t : True := trivial\n"
    );

    // Quadrant 2: 1-part stripped `module` `.olean` (NO `.olean.private`!) -> 105B probe returns
    // true -> T1 automatically enabled with 7-byte `"module "`!
    let q2 = draft("import ModMathlib\ntheorem t : True := trivial\n");
    assert!(matches!(run(&engine, &q2), EdgeResult::DraftPassed(_)));
    assert_eq!(
        bench.runs().last().unwrap().stdin,
        b"module import ModMathlib\ntheorem t : True := trivial\n"
    );

    // Quadrant 3: Corrupt/truncated `.olean` -> fail-closed -> T1 skipped cleanly.
    let q3 = draft("import CorruptExt\ntheorem t : True := trivial\n");
    assert!(matches!(run(&engine, &q3), EdgeResult::DraftPassed(_)));
    assert_eq!(
        bench.runs().last().unwrap().stdin,
        b"import CorruptExt\ntheorem t : True := trivial\n"
    );

    // Quadrant 4: Missing `@[expose]` upstream error under T1 -> automatic Classic fallback passes!
    let q4 = draft("import UnexposedMod\ntheorem t : True := trivial\n");
    assert!(matches!(run(&engine, &q4), EdgeResult::DraftPassed(_)));
    let runs = bench.runs();
    assert_eq!(
        runs[runs.len() - 2].stdin,
        b"module import UnexposedMod\ntheorem t : True := trivial\n"
    );
    assert_eq!(
        runs[runs.len() - 1].stdin,
        b"import UnexposedMod\ntheorem t : True := trivial\n"
    );
}

#[test]
fn trinity_base_view_cache_pch_and_105b_ismodule_probe_end_to_end() {
    use crate::pch_cache::{PchCache, PchCacheConfig, DEPS_OUTPUT_NAME, SNAP_OUTPUT_NAME};

    let make_olean_v2 = |seed: u64, is_module: bool| -> Vec<u8> {
        let mut buf = vec![0u8; 160];
        buf[0..5].copy_from_slice(b"olean");
        buf[5] = 2;
        let base_addr: u64 = pmev_cas::packfile::BASE_WINDOW.start + seed * (1 << 24);
        let root_off: u64 = 96;
        buf[80..88].copy_from_slice(&base_addr.to_le_bytes());
        buf[88..96].copy_from_slice(&(base_addr + root_off).to_le_bytes());
        buf[100..102].copy_from_slice(&56u16.to_le_bytes());
        buf[102] = 5;
        buf[144] = u8::from(is_module);
        buf
    };

    let mod_olean = make_olean_v2(1, true);
    let classic_olean = make_olean_v2(2, false);
    let pack = publish(make_pack(
        &[
            ("Goldbach.Base", &mod_olean),
            ("Legacy.Base", &classic_olean),
        ],
        1,
    ));

    let bench = Bench::new();
    let mut engine = bench.engine(
        move |spec, _| {
            if spec
                .args
                .iter()
                .any(|a| a.to_string_lossy().starts_with("--incr-header-save="))
            {
                fs::write(spec.scratch.join(SNAP_OUTPUT_NAME), b"BASE_VIEW_SNAP").unwrap();
                fs::write(
                    spec.scratch.join(DEPS_OUTPUT_NAME),
                    b"/base/Goldbach/Base.olean\n",
                )
                .unwrap();
                let mut r = report(Termination::Exited(0), "");
                r.outputs = vec![
                    PathBuf::from(SNAP_OUTPUT_NAME),
                    PathBuf::from(DEPS_OUTPUT_NAME),
                ];
                return r;
            }
            proved()
        },
        None,
        Some(test_trust()),
    );
    let mut cfg = PchCacheConfig::new(bench.dir.path().join("pch"));
    cfg.min_hits_to_build = 1;
    engine.enable_pch_cache(PchCache::open(cfg).unwrap());
    engine.enable_draft_auto_module(true);

    let with_base = |src: &str| {
        let mut j = draft(src);
        j.dependency_plan.base_packs = vec![pack.clone()];
        j
    };

    // 1. Draft importing 1-part stripped `module` `.olean` from `#9 CachedBaseView`:
    //    105B probe resolves `base_lib/Goldbach/Base.olean` -> 0x01 -> injects 7B `"module "` ->
    //    `StableLibScope::with_base_view` warms & loads a Module PCH bound to `CachedBaseView`!
    let j1 = with_base("import Goldbach.Base\ntheorem t1 : True := trivial\n");
    assert!(matches!(run(&engine, &j1), EdgeResult::DraftPassed(_)));
    let runs = bench.runs();
    assert_eq!(runs.len(), 2);
    assert_eq!(runs[0].stdin, b"module import Goldbach.Base\n");
    assert!(runs[0]
        .args
        .iter()
        .any(|a| a.to_string_lossy().starts_with("--incr-header-save=")));
    assert_eq!(
        runs[1].stdin,
        b"module import Goldbach.Base\ntheorem t1 : True := trivial\n"
    );
    assert!(runs[1]
        .args
        .iter()
        .any(|a| a.to_string_lossy().starts_with("--incr-load=")));
    assert!(
        runs[1]
            .read_only
            .iter()
            .any(|p| p.to_string_lossy().contains("base-")),
        "CachedBaseView lib_dir must be mounted read-only alongside PCH snapshot"
    );

    // 2. Second Draft against the same `CachedBaseView` directly hits the warm Module PCH (1 run!).
    let j2 = with_base("import Goldbach.Base\ntheorem t2 : 1 + 1 = 2 := rfl\n");
    assert!(matches!(run(&engine, &j2), EdgeResult::DraftPassed(_)));
    let runs = bench.runs();
    assert_eq!(
        runs.len(),
        3,
        "second job must hit warm Module PCH in 1 run"
    );
    assert!(runs[2]
        .args
        .iter()
        .any(|a| a.to_string_lossy().starts_with("--incr-load=")));

    // 3. Draft importing Classic `.olean` from the same `CachedBaseView`:
    //    105B probe reads `0x00` -> skips T1 -> warms & hits an isolated Classic PCH!
    let j3 = with_base("import Legacy.Base\ntheorem t3 : True := trivial\n");
    assert!(matches!(run(&engine, &j3), EdgeResult::DraftPassed(_)));
    let runs = bench.runs();
    assert_eq!(runs.len(), 5);
    assert_eq!(runs[3].stdin, b"import Legacy.Base\n");
    assert_eq!(
        runs[4].stdin,
        b"import Legacy.Base\ntheorem t3 : True := trivial\n"
    );
    assert!(runs[4]
        .args
        .iter()
        .any(|a| a.to_string_lossy().starts_with("--incr-load=")));

    // 4. Draft importing BOTH `Goldbach.Base` (`0x01`) and `Legacy.Base` (`0x00`):
    //    105B probe returns HasClassicOrInvalid -> fail-closed skips T1!
    let j4 = with_base("import Goldbach.Base\nimport Legacy.Base\ntheorem t4 : True := trivial\n");
    assert!(matches!(run(&engine, &j4), EdgeResult::DraftPassed(_)));
    assert_eq!(
        bench.runs().last().unwrap().stdin,
        b"import Goldbach.Base\nimport Legacy.Base\ntheorem t4 : True := trivial\n"
    );
}
