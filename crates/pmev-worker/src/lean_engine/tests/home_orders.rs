//! 八项会话的本地模拟。编译器与导出程序由 FakeSandbox 代答。
//! 临时文件只交接测试字节，不能作为有效证明或中心认可。

use super::*;
use crate::home_orders::choose;
use pmev_sandbox::windows_job::HomeUiSupport;

const SOURCE: &str = "theorem t : 1 + 1 = 2 := by rfl\n";
// Same source as the center's node_payload fixture. Only the tool is simulated.
const REVIEW_SOURCE: &str = "section\nnamespace ProofMesh.Node_a\ntheorem goal : 1 = 1 := by decide -- submitted\nend ProofMesh.Node_a\nend\n";
const REVIEW_PROOF: &[u8] =
    include_bytes!("../../../../pmev-arbiter/src/statement_lock/samples/good.kproof.bin");

struct SimulatedHome {
    fake: Box<dyn SandboxRunner>,
    ready: Arc<AtomicBool>,
}

impl SandboxRunner for SimulatedHome {
    fn ready_for_claim(&self) -> bool {
        self.ready.load(Ordering::SeqCst)
    }

    fn run(
        &self,
        spec: &ExecSpec,
        limits: &Limits,
        cancel: &AtomicBool,
    ) -> Result<ExecReport, SandboxError> {
        if !self.ready_for_claim() {
            return Err(SandboxError::unsupported("home", "simulated session ended"));
        }
        self.fake.run(spec, limits, cancel)
    }
}

#[derive(Clone, Copy)]
enum Scenario {
    Success,
    FailedProbe,
    ExpiredDuringProbe,
    FailedExport,
    MissingEvidence,
    ExpiredAfterCompile,
}

fn home_engine(bench: &Bench, scenario: Scenario) -> LeanEngine {
    let ready = Arc::new(AtomicBool::new(true));
    let active = Arc::clone(&ready);
    let mut engine = bench.engine(
        move |spec, limits| {
            spec.validate().unwrap();
            limits.validate().unwrap();
            let compiling = !spec.stdin.is_empty();
            let source = if compiling {
                assert_eq!(spec.outputs, [PathBuf::from("_stdin.olean")]);
                spec.stdin.clone()
            } else {
                assert_eq!(spec.outputs, [PathBuf::from("certificate.kproof")]);
                let src = spec.scratch.parent().unwrap().join("src");
                let input = src.join("_stdin.olean");
                assert_eq!(Path::new(&spec.args[1]), input);
                fs::read(input).unwrap()
            };
            let target = source == SOURCE.as_bytes() || source == REVIEW_SOURCE.as_bytes();
            if target {
                assert_eq!(limits.memory_bytes, GIB);
                assert_eq!(limits.max_file_bytes, 16 * MIB);
                assert_eq!(limits.swap_bytes, 0);
                assert!(limits.wall_time <= Duration::from_secs(60));
                match (compiling, scenario) {
                    (true, Scenario::ExpiredAfterCompile) => active.store(false, Ordering::SeqCst),
                    (false, Scenario::FailedExport) => return report(Termination::Exited(1), ""),
                    _ => {}
                }
            } else if !compiling {
                if matches!(scenario, Scenario::ExpiredDuringProbe) {
                    active.store(false, Ordering::SeqCst);
                }
                if matches!(
                    scenario,
                    Scenario::FailedProbe | Scenario::ExpiredDuringProbe
                ) {
                    return report(Termination::Exited(1), "");
                }
            }
            let output = spec.scratch.join(&spec.outputs[0]);
            let mut result = if compiling {
                fs::write(output, &source).unwrap();
                if target && matches!(scenario, Scenario::MissingEvidence) {
                    report(Termination::Exited(0), "")
                } else if source == REVIEW_SOURCE.as_bytes() {
                    let evidence = message(
                        "information",
                        "'ProofMesh.Node_a.goal' depends on axioms: [propext]",
                    );
                    report(
                        Termination::Exited(0),
                        &format!("{evidence}\n{}", version_line()),
                    )
                } else {
                    proved()
                }
            } else {
                if source == REVIEW_SOURCE.as_bytes() {
                    fs::write(output, REVIEW_PROOF).unwrap();
                } else {
                    fs::write(output, [KPROOF_MAGIC.as_slice(), &source].concat()).unwrap();
                }
                report(Termination::Exited(0), "")
            };
            result.outputs.clone_from(&spec.outputs);
            result
        },
        None,
        None,
    );
    let (runner, reduced) = choose::<_, Box<dyn SandboxRunner>>(
        engine.sandbox,
        HomeUiSupport::ImeUnavailable,
        std::convert::identity,
        |fake| Ok(Box::new(SimulatedHome { fake, ready })),
    )
    .unwrap();
    assert!(reduced);
    engine.sandbox = runner;
    assert!(engine.ready_for_claim());
    engine
}

fn exporter(bench: &Bench) -> Box<ExportTool> {
    let dir = bench.dir.path().join("export");
    fs::create_dir(&dir).unwrap();
    let program = dir.join("simulated-export");
    fs::write(&program, b"fixture").unwrap();
    let digest = hex::encode(Sha256::digest(b"fixture"));
    Box::new(ExportTool::locate(&program, &digest, "4.36.0").unwrap())
}

fn submit(engine: &LeanEngine) -> Submission {
    let job = formal(SOURCE);
    let control = control();
    let prepared = engine.prepare(&job, &control).unwrap();
    engine.execute(prepared, &job, &control)
}

fn assert_environment_fault(submission: &Submission, reason: &str) {
    let (class, detail) = fault(&submission.result);
    assert_eq!(class, FailureClass::Environment);
    assert!(detail.contains(reason), "{detail}");
    assert!(submission.attachments.is_empty());
    assert!(submission.chunk_file.is_none());
}

#[test]
fn formal_http_delivery_for_center_replay() {
    use crate::loop_runner::tests::order_math::attachment;
    let args = ["start".to_owned(), "--accept-ime-risk".to_owned()];
    assert!(matches!(
        crate::order_args::parse(&args),
        Ok(Some(crate::order_args::Command::Start(None)))
    ));
    let bench = Bench::new();
    let mut engine = home_engine(&bench, Scenario::Success);
    engine.enable_export(exporter(&bench)).unwrap();
    let mut order = formal(REVIEW_SOURCE);
    order.execution_spec.environment_id = "lean436-mathlib".into();
    order.target_payload.target_constants = vec!["ProofMesh.Node_a.goal".into()];
    let center = Center::new();
    center.with(|s| s.jobs.push_back(order.clone()));
    drive(&center, &engine, &FakeHost::default(), quick(), |_| {
        wait_until("formal HTTP upload", Duration::from_secs(15), || {
            center.with(|s| !s.submissions.is_empty() || !s.declines.is_empty())
        });
    });
    let runs = bench.runs();
    assert_eq!(runs.len(), 4);
    assert_eq!(runs[2].stdin, REVIEW_SOURCE.as_bytes());
    assert_eq!(runs[3].outputs, [PathBuf::from("certificate.kproof")]);
    center.with(|s| {
        assert!(s.declines.is_empty());
        assert_eq!(s.starts, [order.lease.lease_ref()]);
        assert!(s.heartbeats[0].sandbox_slots_free > 0);
        assert!(s.claims[0]
            .capabilities
            .contains(&order.execution_spec.capability));
        assert!(s.claims[0]
            .toolchains
            .contains(&order.execution_spec.toolchain));
        assert_eq!(s.submissions.len(), 1);
        let (body, meta) = &s.submissions[0];
        assert_eq!(meta.lease, s.starts[0]);
        assert_eq!(meta.worker_id, s.claims[0].worker_id);
        let EdgeResult::KproofUploaded(report) = &meta.result else {
            panic!("missing formal upload: {:?}", meta.result);
        };
        let encoded = attachment(meta, body).expect("missing multipart certificate");
        assert_eq!(report.encoded_size_bytes, encoded.len() as u64);
        let proof = match report.encoding {
            BlobEncoding::Identity => encoded.to_vec(),
            BlobEncoding::Zstd => zstd::bulk::decompress(encoded, REVIEW_PROOF.len()).unwrap(),
            other => panic!("unexpected encoding {other:?}"),
        };
        assert_eq!(proof.as_slice(), REVIEW_PROOF);
        assert_eq!(report.kproof_size_bytes, proof.len() as u64);
        assert_eq!(report.kproof_sha256, hex::encode(Sha256::digest(&proof)));
        // Output only fixture bytes, never an HTTP header or token.
        println!(
            "ORDER_HANDOFF_V1:{}:{}:{}",
            hex::encode(Sha256::digest(&runs[2].stdin)),
            hex::encode(meta.encode().unwrap()),
            hex::encode(proof)
        );
    });
}

#[test]
fn formal_probe_compile_and_export_share_the_selected_runner() {
    let bench = Bench::new();
    let mut engine = home_engine(&bench, Scenario::Success);
    engine.enable_export(exporter(&bench)).unwrap();
    assert!(engine.capabilities().contains("lean4:l1"));

    let mut unknown = formal(SOURCE);
    unknown.execution_spec.toolchain = "uninstalled".into();
    assert!(matches!(
        engine.prepare(&unknown, &control()),
        Err(DeclineReason::UnsupportedEnvironment)
    ));
    let submission = submit(&engine);
    let runs = bench.runs();
    let [probe, probe_export, compile, export] = runs.as_slice() else {
        panic!(
            "expected two sandbox calls per workspace, got {}",
            runs.len()
        );
    };
    assert_eq!(compile.program, probe.program);
    assert_eq!(export.program, probe_export.program);
    assert_ne!(compile.program, export.program);
    assert_ne!(compile.scratch, probe.scratch);
    assert_eq!(compile.scratch, export.scratch);
    assert_eq!(compile.stdin, SOURCE.as_bytes());
    assert!(has_flag(&compile.args, "--json"));
    assert_eq!(flag_value(&compile.args, "-j"), Some("2"));
    assert_eq!(fs::read_dir(bench.jobs()).unwrap().count(), 0);

    let EdgeResult::KproofUploaded(metadata) = &*submission.result else {
        panic!("{:?}", submission.result);
    };
    let expected = [KPROOF_MAGIC.as_slice(), SOURCE.as_bytes()].concat();
    assert_eq!(
        metadata.kproof_sha256,
        hex::encode(Sha256::digest(&expected))
    );
    assert_eq!(submission.attachments.len(), 1);
    let (name, body) = &submission.attachments[0];
    assert_eq!(*name, PART_KPROOF);
    match metadata.encoding {
        BlobEncoding::Identity => assert_eq!(body, &expected),
        BlobEncoding::Zstd => assert_eq!(zstd::bulk::decompress(body, 1024).unwrap(), expected),
        other => panic!("unexpected encoding {other:?}"),
    }
}

#[test]
fn missing_or_unusable_exporter_keeps_only_draft_capability() {
    for probe in [false, true] {
        let bench = Bench::new();
        let mut engine = home_engine(&bench, Scenario::FailedProbe);
        if probe {
            assert!(engine.enable_export(exporter(&bench)).is_err());
        }
        assert_eq!(engine.capabilities(), [DRAFT_CAPABILITY.to_owned()].into());
        crate::check_startup_sandbox(&engine).unwrap();
        assert_environment_fault(&submit(&engine), "cannot export");
        assert_eq!(bench.runs().len(), if probe { 2 } else { 0 });
        assert_eq!(fs::read_dir(bench.jobs()).unwrap().count(), 0);
    }
}

#[test]
fn an_expired_session_during_export_probe_cannot_start_as_draft() {
    let bench = Bench::new();
    let mut engine = home_engine(&bench, Scenario::ExpiredDuringProbe);
    assert!(engine.enable_export(exporter(&bench)).is_err());
    // 工具链仍在，不能只靠这份能力列表认定能接草稿。
    assert_eq!(engine.capabilities(), [DRAFT_CAPABILITY.to_owned()].into());
    let error = crate::check_startup_sandbox(&engine).unwrap_err();
    assert!(error.contains("沙箱保护失效") && error.contains("已停止接单"));
    assert_eq!(bench.runs().len(), 2);
}

#[test]
fn revoked_between_compile_and_export_reports_one_fault_and_leaves_the_next_order() {
    let bench = Bench::new();
    let mut engine = home_engine(&bench, Scenario::ExpiredAfterCompile);
    engine.enable_export(exporter(&bench)).unwrap();
    let center = Center::new();
    let mut first = formal(SOURCE);
    first.execution_spec.environment_id = "lean436-mathlib".into();
    let mut next = first.clone();
    next.lease = job(2).lease;
    center.with(|s| s.queue_orders([first.clone(), next.clone()]));
    drive(&center, &engine, &FakeHost::default(), quick(), |_| {
        wait_until("fault after compile", Duration::from_secs(15), || {
            center.with(|s| !s.submissions.is_empty() || !s.declines.is_empty())
        });
        let sent = center.with(|s| s.heartbeats.len());
        wait_until("capacity withdrawn", Duration::from_secs(15), || {
            center.with(|s| {
                s.heartbeats.len() > sent
                    && s.heartbeats.last().unwrap().sandbox_slots_free == 0
                    && s.capacity_withdrawn()
            })
        });
    });
    assert!(!engine.ready_for_claim());
    assert_eq!(bench.runs().len(), 3);
    assert_eq!(fs::read_dir(bench.jobs()).unwrap().count(), 0);
    center.with(|s| {
        assert!(s.declines.is_empty());
        assert_eq!(s.claims.len(), 1);
        assert_eq!(s.starts, [first.lease.lease_ref()]);
        assert_eq!(s.jobs.front(), Some(&next));
        assert_eq!(s.submissions.len(), 1);
        let (body, meta) = &s.submissions[0];
        assert_eq!(meta.lease, first.lease.lease_ref());
        assert_eq!(fault(&meta.result).0, FailureClass::Environment);
        let disposition = b"Content-Disposition:";
        assert_eq!(
            body.windows(disposition.len())
                .filter(|w| *w == disposition)
                .count(),
            1
        );
    });
}

#[test]
fn formal_faults_never_produce_an_attachment() {
    for (scenario, ready, runs, reason) in [
        (Scenario::MissingEvidence, true, 4, "version evidence"),
        (Scenario::FailedExport, true, 4, "certificate export failed"),
        (Scenario::ExpiredAfterCompile, false, 3, "sandbox:"),
    ] {
        let bench = Bench::new();
        let mut engine = home_engine(&bench, scenario);
        engine.enable_export(exporter(&bench)).unwrap();
        assert_environment_fault(&submit(&engine), reason);
        assert_eq!(engine.ready_for_claim(), ready);
        assert_eq!(bench.runs().len(), runs);
        assert_eq!(fs::read_dir(bench.jobs()).unwrap().count(), 0);
    }
}
