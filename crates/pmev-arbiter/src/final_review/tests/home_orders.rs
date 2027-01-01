//! Local simulation from an edge upload to the center's verdict. The statement compiler
//! returns a fixture and the replay answers are scripted. No Lean process or signing key.

use super::*;
use pmev_contract::edge_v2::{
    BlobEncoding, DraftPassedReport, EdgeMessage, EdgeResult, KproofReport, LeaseRef,
    SubmitResultRequest, EDGE_PROTOCOL_VERSION, JOB_HANDLE_HEX_LEN,
};
use std::sync::atomic::AtomicUsize;

fn uploaded(dir: &Path, bytes: &[u8]) -> ReviewJob {
    let upload = SubmitResultRequest {
        protocol_version: EDGE_PROTOCOL_VERSION,
        worker_id: "draft-000000000012".into(),
        lease: LeaseRef {
            lease_id: format_lease_id(7),
            request_id: format!("job-{}", "a".repeat(JOB_HANDLE_HEX_LEN)),
            epoch: 1,
            attempt: 1,
        },
        elapsed_ms: 10,
        result: EdgeResult::KproofUploaded(KproofReport {
            kproof_sha256: hex::encode(Sha256::digest(bytes)),
            kproof_size_bytes: bytes.len() as u64,
            encoding: BlobEncoding::Identity,
            encoded_size_bytes: bytes.len() as u64,
        }),
    };
    let received = SubmitResultRequest::decode(&upload.encode().unwrap()).unwrap();
    // The authoritative task comes from the center, independently of the edge message.
    let payload = node_payload();
    assert!(received.result.fits_capability(&payload.request.capability));
    let EdgeResult::KproofUploaded(report) = received.result else {
        panic!("expected a certificate upload")
    };
    let kproof_path = dir.join(&report.kproof_sha256);
    fs::write(&kproof_path, bytes).unwrap();
    ReviewJob {
        payload,
        worker_id: received.worker_id,
        kproof_path,
        kproof_sha256: report.kproof_sha256,
    }
}

fn simulated_center(dir: &Path, replay: Replays) -> FinalReviewer {
    FinalReviewer::with_kernels(
        ReviewerConfig {
            environment_id: ENVIRONMENT.into(),
            samples: dir.to_owned(),
        },
        Box::new(CompiledStatements(Arc::new(Compiler(Ok(STATEMENTS))))),
        Box::new(Scripted {
            check: None,
            replay,
        }),
        Staging::open(&dir.join("staging")).unwrap(),
        Box::new(|_| panic!("unexpected disagreement in official-only mode")),
    )
}

#[test]
#[cfg(windows)]
#[ignore = "driven with the loopback upload by pmev-worker/tests/windows_order_handoff.py"]
fn review_exact_loopback_upload() {
    // Only an explicit test invocation receives this finite, public sample. Never
    // substitute a locally generated job if the worker failed to deliver its packet.
    let packet = std::env::var("PMEV_TEST_ONLY_HOME_PACKET").expect("missing test upload");
    assert!(packet.len() <= 32000);
    let mut items = packet.split(':');
    let payload = node_payload();
    assert_eq!(items.next(), Some(payload.request.content_sha256.as_str()));
    let raw = hex::decode(items.next().unwrap()).unwrap();
    let received = SubmitResultRequest::decode(&raw).unwrap();
    assert_eq!(
        received.lease,
        LeaseRef {
            lease_id: format_lease_id(1),
            request_id: format!("job-{:048x}", 1),
            epoch: 1,
            attempt: 1,
        }
    );
    assert!(received.result.fits_capability(&payload.request.capability));
    let EdgeResult::KproofUploaded(report) = received.result else {
        panic!("missing certificate metadata")
    };
    let bytes = hex::decode(items.next().unwrap()).unwrap();
    assert!(items.next().is_none());
    assert_eq!(bytes.as_slice(), SUBMISSION);
    assert_eq!(hex::encode(Sha256::digest(&bytes)), report.kproof_sha256);
    assert_eq!(bytes.len() as u64, report.kproof_size_bytes);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("received.kproof");
    fs::write(&path, bytes).unwrap();
    let job = ReviewJob {
        payload,
        worker_id: received.worker_id,
        kproof_path: path,
        kproof_sha256: report.kproof_sha256,
    };
    let accept = simulated_center(dir.path(), official_accepts()).review(&job);
    assert!(accept.passed(), "{:?}", accept.refusal());
    assert_eq!(accept.kproof_sha256(), job.kproof_sha256);
    let refused = simulated_center(
        dir.path(),
        official_refuses(KernelFailureKind::ProofRejected),
    )
    .review(&job);
    assert!(!refused.passed());
    assert_eq!(refused.refusal().unwrap().basis, Basis::Kernels);
    assert!(refused.certificate_is_invalid());
    println!("ORDER_REVIEW_V1:{}:accepted_and_refused", job.kproof_sha256);
}

#[test]
fn the_same_formal_upload_needs_a_fresh_center_verdict_each_time() {
    let dir = tempfile::tempdir().unwrap();
    let job = uploaded(dir.path(), SUBMISSION);
    let original = job.kproof_sha256.clone();
    let calls = AtomicUsize::new(0);
    let answers = [
        official_accepts(),
        official_refuses(KernelFailureKind::ProofRejected),
        official_fails(KernelFailureKind::Timeout),
    ];
    let reviewer = simulated_center(
        dir.path(),
        Box::new(move |proof, roots| {
            assert!(proof.is_unchanged());
            assert_ne!(proof.sha256(), original);
            assert_eq!(roots, ["ProofMesh.Node_a.goal", "proofMeshWitness.w0"]);
            answers[calls.fetch_add(1, Ordering::Relaxed)](proof, roots)
        }),
    );

    let accepted = reviewer.review(&job);
    assert!(accepted.passed(), "{:?}", accepted.refusal());
    assert_eq!(accepted.request(), &job.payload.request);
    assert_eq!(accepted.worker_id(), job.worker_id);
    assert_eq!(accepted.kproof_sha256(), job.kproof_sha256);

    let rejected = reviewer.review(&job);
    let refusal = rejected.refusal().unwrap();
    assert_eq!(refusal.basis, Basis::Kernels);
    assert_eq!(refusal.class, FailureClass::ProofRejected);
    assert!(rejected.certificate_is_invalid());
    assert!(rejected.needs_confirmation());

    let timeout = reviewer.review(&job);
    assert!(timeout.is_inconclusive());
    assert_eq!(timeout.refusal().unwrap().class, FailureClass::Timeout);
    assert!(!timeout.certificate_is_invalid());
    assert_eq!(fs::read_dir(reviewer.staging.dir()).unwrap().count(), 0);
}

#[test]
fn changed_statement_dependency_is_refused_before_replay() {
    let dir = tempfile::tempdir().unwrap();
    let other = include_bytes!("../../statement_lock/samples/other_definition.kproof.bin");
    let job = uploaded(dir.path(), other);
    let reviewer = simulated_center(dir.path(), Box::new(|_, _| panic!("unexpected replay")));
    let review = reviewer.review(&job);
    let refusal = review.refusal().unwrap();
    assert_eq!(refusal.basis, Basis::Statement);
    assert_eq!(refusal.class, FailureClass::Environment);
    assert!(refusal.detail.contains("ProofMesh.Shared.Good"));
    assert!(review.certificate_is_invalid());
    assert!(!review.needs_confirmation());
}

#[test]
fn draft_success_cannot_replace_formal_review() {
    let dir = tempfile::tempdir().unwrap();
    let mut job = uploaded(dir.path(), SUBMISSION);
    let draft = EdgeResult::DraftPassed(DraftPassedReport { diagnostics: None });
    assert!(!draft.fits_capability(&job.payload.request.capability));
    job.payload.request.capability = DRAFT_CAPABILITY.into();
    assert!(draft.fits_capability(&job.payload.request.capability));

    let reviewer = simulated_center(dir.path(), Box::new(|_, _| panic!("unexpected replay")));
    let review = reviewer.review(&job);
    assert_eq!(review.refusal().unwrap().basis, Basis::Infrastructure);
    assert!(!review.certificate_is_invalid());
}
