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
