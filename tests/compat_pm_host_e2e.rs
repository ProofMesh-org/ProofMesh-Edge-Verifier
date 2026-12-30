//! Contract regression against the Host's own verifier.
//!
//! `pm_host_judge.rs` holds the unmodified upstream code. Everything here goes
//! through real bytes: our types are encoded, parsed as JSON the way the Host does,
//! and handed to the judge.
#![forbid(unsafe_code)]

mod pm_host_judge;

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

use hmac::{Hmac, Mac};
use pm_domain::DomainError;
use pm_host_judge::{
    verify_signed_status, TrustedJobStatus, VerifierLeanPayload, VerifierRequestEnvelope,
};
use pmev_arbiter::receipt_signer::{receipt_worker_id, ReceiptKey, ReceiptSigner};
use pmev_contract::pm_v1::{
    DraftResult, ExecutionLease, FailureClass, InternalJobState, JobState, LeanPayload, Outcome,
    Receipt, Request, SignedReceipt, StatusView, MAX_DETAIL_LEN, MAX_LEAN_PAYLOAD_BYTES,
    MAX_RESPONSE_BYTES,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::Path;

const KEY: &str = "receipt-key-0123456789abcdef01234567";
const OLD_KEY: &str = "retired-key-0123456789abcdef01234567";
const OUTCOMES: [Outcome; 4] = [
    Outcome::Passed,
    Outcome::Failed,
    Outcome::NotRun,
    Outcome::InfraFault,
];
const CLASSES: [Option<FailureClass>; 5] = [
    None,
    Some(FailureClass::ProofRejected),
    Some(FailureClass::ResourceLimit),
    Some(FailureClass::Timeout),
    Some(FailureClass::Environment),
];

fn request() -> Request {
    Request {
        schema_version: 1,
        request_id: "pmjob-0123456789abcdef0123456789abcdef".into(),
        project_id: "goldbach".into(),
        bench_id: "lean4-proof".into(),
        manifest_version: "0.1.0".into(),
        work_id: "n42".into(),
        work_version: 3,
        delivery_id: "vj_0123456789abcdef0123456789abcdef".into(),
        capability: "lean4:l1".into(),
        environment_id: "lean436-mathlib".into(),
        content_sha256: "e".repeat(64),
    }
}

fn lease(request: &Request, attempt: u32) -> ExecutionLease {
    ExecutionLease {
        lease_id: "lease-000000000001a4f2".into(),
        request_id: request.request_id.clone(),
        worker_id: "draft-a1b2c3d4e5f6".into(),
        epoch: 7,
        attempt,
        acquired_at: 100,
        expires_at: 220,
    }
}

fn receipt(outcome: Outcome, class: Option<FailureClass>, trusted: bool) -> Receipt {
    let request = request();
    let lease = lease(&request, 1);
    Receipt::from_request_and_lease(&request, &lease, outcome, class, trusted, None)
}

fn signer(secret: &str, kid: &str) -> ReceiptSigner {
    let key = ReceiptKey::new(secret, Some(kid.into())).unwrap();
    ReceiptSigner::new(Path::new("unused"), key, Vec::new()).unwrap()
}

/// The Host builds its own envelope; going through JSON proves the shapes agree.
fn envelope(request: &Request) -> VerifierRequestEnvelope {
    serde_json::from_value(serde_json::to_value(request).unwrap()).unwrap()
}

fn on_the_wire(view: &StatusView) -> Value {
    let bytes = view.encode().unwrap();
    assert!(bytes.len() < MAX_RESPONSE_BYTES);
    serde_json::from_slice(&bytes).unwrap()
}

fn judge(view: &Value, request: &Request) -> Result<TrustedJobStatus, DomainError> {
    verify_signed_status(view, &envelope(request), &[KEY], "*")
}

/// Sign arbitrary bytes, bypassing every check of our signer.
fn forge(payload: &str) -> SignedReceipt {
    let mut mac = Hmac::<Sha256>::new_from_slice(KEY.as_bytes()).unwrap();
    mac.update(b"pm-verifier-v1\n");
    mac.update(payload.as_bytes());
    SignedReceipt {
        payload: payload.into(),
        mac: hex::encode(mac.finalize().into_bytes()),
        kid: None,
    }
}

/// A completed answer around arbitrary content, as a faulty server would send it.
fn raw_view(request: &Request, attempts: u32, signed: &SignedReceipt) -> Value {
    json!({
        "request": request,
        "state": "completed",
        "attempts": attempts,
        "signed": signed,
    })
}

fn is_err_containing<T: std::fmt::Debug>(result: Result<T, DomainError>, text: &str) {
    let DomainError::Internal(message) = result.unwrap_err();
    assert!(message.contains(text), "{message}");
}

#[test]
fn unsettled_states() {
    use InternalJobState as I;
    for (internal, public) in [
        (I::Queued, "queued"),
        (I::Leased, "leased"),
        (I::VerifyingCentral, "leased"),
        (I::AwaitingQuorum, "leased"),
    ] {
        let view = StatusView::unsettled(request(), JobState::from(internal), 1);
        let wire = on_the_wire(&view);
        assert!(wire.as_object().unwrap().contains_key("signed"));
        assert_eq!(
            judge(&wire, &request()),
            Ok(TrustedJobStatus::Pending {
                state: public.into()
            })
        );
    }
    let internal = serde_json::to_value(I::VerifyingCentral).unwrap();
    let mut leaked = on_the_wire(&StatusView::unsettled(request(), JobState::Leased, 1));
    leaked["state"] = internal;
    is_err_containing(judge(&leaked, &request()), "unexpected state");
}

#[test]
fn an_expired_last_lease_is_exhausted_without_a_receipt() {
    let view = StatusView::unsettled(request(), JobState::Exhausted, 3);
    assert_eq!(
        judge(&on_the_wire(&view), &request()),
        Ok(TrustedJobStatus::Exhausted)
    );
}

#[test]
fn a_last_infra_fault_is_completed_with_a_receipt() {
    let request = request();
    let last = Receipt::from_request_and_lease(
        &request,
        &lease(&request, 3),
        Outcome::InfraFault,
        Some(FailureClass::Environment),
        false,
        Some("dependency file missing".into()),
    );
    let signed = signer(KEY, "k1").sign(&last).unwrap();
    let wire = on_the_wire(&StatusView::signed(request.clone(), 3, signed));
    let Ok(TrustedJobStatus::Completed {
        outcome,
        trusted,
        failure_class,
        verified,
        receipt_json,
    }) = judge(&wire, &request)
    else {
        panic!("expected a completed job");
    };
    assert_eq!(
        (outcome.as_str(), trusted, verified),
        ("infra_fault", false, false)
    );
    assert_eq!(failure_class.as_deref(), Some("environment"));
    assert_eq!(receipt_json["attempt"], 3);
    assert_eq!(wire["attempts"], 3);

    // One attempt off in either direction and the Host refuses it.
    for attempts in [2, 4] {
        let mut wrong = wire.clone();
        wrong["attempts"] = json!(attempts);
        is_err_containing(judge(&wrong, &request), "binding mismatch");
        // We refuse to send it in the first place.
        let ours: StatusView = serde_json::from_value(wrong).unwrap();
        assert!(ours.encode().is_err());
    }
}

/// Of all 40 combinations, our validation and the Host accept the same ones.
#[test]
fn outcome_combinations_match_the_host_exactly() {
    let signer = signer(KEY, "k1");
    let mut accepted = Vec::new();
    for outcome in OUTCOMES {
        for class in CLASSES {
            for trusted in [true, false] {
                let receipt = receipt(outcome, class, trusted);
                let forged = forge(&serde_json::to_string(&receipt).unwrap());
                let host = judge(&raw_view(&request(), 1, &forged), &request());
                let ours = signer.sign(&receipt);
                assert_eq!(
                    host.is_ok(),
                    ours.is_ok(),
                    "{outcome:?} {class:?} {trusted}"
                );
                let Ok(signed) = ours else {
                    is_err_containing(host, "invalid outcome/trust combination");
                    continue;
                };
                let wire = on_the_wire(&StatusView::signed(request(), 1, signed));
                let Ok(TrustedJobStatus::Completed { verified, .. }) = judge(&wire, &request())
                else {
                    panic!("signed receipt refused");
                };
                assert_eq!(verified, outcome == Outcome::Passed);
                accepted.push((outcome, class, trusted));
            }
        }
    }
    // passed, failed, not_run, and infra_fault with three classes and either trust.
    assert_eq!(accepted.len(), 3 + 6);
}

#[test]
fn drafts_are_never_signed() {
    let draft = Request {
        capability: "lean4:l1-draft".into(),
        ..request()
    };
    for (outcome, failure_class, text) in [
        (Outcome::Passed, None, "passed"),
        (Outcome::Failed, Some(FailureClass::ProofRejected), "failed"),
        (
            Outcome::InfraFault,
            Some(FailureClass::Timeout),
            "infra_fault",
        ),
    ] {
        let result = DraftResult {
            outcome,
            failure_class,
            detail: Some("第 3 行：type mismatch".into()),
            worker_id: "draft-a1b2c3d4e5f6".into(),
        };
        let wire = on_the_wire(&StatusView::draft(draft.clone(), 1, result));
        assert_eq!(wire.get("signed"), Some(&Value::Null));
        let Ok(TrustedJobStatus::DraftCompleted {
            outcome,
            failure_class: class,
            detail,
            worker_id,
        }) = judge(&wire, &draft)
        else {
            panic!("expected a draft");
        };
        assert_eq!(outcome, text);
        assert_eq!(class.is_some(), failure_class.is_some());
        assert_eq!(detail.as_deref(), Some("第 3 行：type mismatch"));
        assert_eq!(worker_id.as_deref(), Some("draft-a1b2c3d4e5f6"));

        let mut signed = wire.clone();
        signed["signed"] = json!(forge("{}"));
        is_err_containing(judge(&signed, &draft), "must never carry a signed receipt");
    }
    let lease = lease(&draft, 1);
    let receipt =
        Receipt::from_request_and_lease(&draft, &lease, Outcome::Passed, None, true, None);
    assert!(signer(KEY, "k1").sign(&receipt).is_err());
}

#[test]
fn key_rotation_with_fallback_keys() {
    let passed = receipt(Outcome::Passed, None, true);
    let dir = tempfile::tempdir().unwrap();
    let key = |secret, kid: &str| ReceiptKey::new(secret, Some(kid.into())).unwrap();
    let before = ReceiptSigner::new(dir.path(), key(OLD_KEY, "k0"), vec![]).unwrap();
    before.issue(&passed).unwrap();
    let after = ReceiptSigner::new(dir.path(), key(KEY, "k1"), vec![key(OLD_KEY, "k0")]).unwrap();
    let stored = after.load(&passed).unwrap().unwrap();
    assert_eq!(stored.kid.as_deref(), Some("k0"));
    let old = on_the_wire(&StatusView::signed(request(), 1, stored));
    let new = on_the_wire(&StatusView::signed(
        request(),
        1,
        after.sign(&passed).unwrap(),
    ));

    let host = |view: &Value, keys: &[&str]| {
        verify_signed_status(view, &envelope(&request()), keys, "*").is_ok()
    };
    assert!(host(&old, &[KEY, OLD_KEY]) && host(&new, &[KEY, OLD_KEY]));
    assert!(host(&new, &[OLD_KEY, KEY]));
    assert!(!host(&old, &[KEY]) && !host(&new, &[OLD_KEY]) && !host(&new, &[]));
}

/// Changing any field without the key breaks the MAC. Changing it with the key
/// still breaks the binding, except for fields the Host does not bind.
#[test]
fn every_field_is_protected() {
    let passed = receipt(Outcome::Passed, None, true);
    let signed = signer(KEY, "k1").sign(&passed).unwrap();
    let good = raw_view(&request(), 1, &signed);
    judge(&good, &request()).unwrap();
    let fields: Value = serde_json::from_str(&signed.payload).unwrap();
    let fields = fields.as_object().unwrap();
    assert_eq!(fields.len(), 19);

    for (name, value) in fields {
        let changed = match (name.as_str(), value) {
            ("lease_id", _) => json!("lease-0000000000000000"),
            ("worker_id", _) => json!(".."),
            ("epoch", _) => json!(0),
            ("outcome", _) => json!("failed"),
            ("failure_class", _) => json!("timeout"),
            ("detail", _) => json!("changed"),
            (_, Value::String(text)) => json!(format!("{text}x")),
            (_, Value::Number(number)) => json!(number.as_u64().unwrap() + 1),
            (_, Value::Bool(flag)) => json!(!flag),
            other => panic!("unexpected field {other:?}"),
        };
        let mut altered = fields.clone();
        altered.insert(name.clone(), changed);
        let payload = serde_json::to_string(&altered).unwrap();

        let mut unsigned = signed.clone();
        unsigned.payload = payload.clone();
        is_err_containing(
            judge(&raw_view(&request(), 1, &unsigned), &request()),
            "HMAC authentication failed",
        );
        let resigned = judge(&raw_view(&request(), 1, &forge(&payload)), &request());
        // The detail text is authenticated but free.
        assert_eq!(resigned.is_ok(), name == "detail", "{name}: {resigned:?}");

        altered.remove(name);
        let missing = forge(&serde_json::to_string(&altered).unwrap());
        let missing = judge(&raw_view(&request(), 1, &missing), &request());
        // An absent optional field reads as null.
        let optional = matches!(name.as_str(), "detail" | "failure_class");
        assert_eq!(missing.is_ok(), optional, "{name}: {missing:?}");
    }

    // The envelope of the answer is bound as well.
    for name in serde_json::to_value(request())
        .unwrap()
        .as_object()
        .unwrap()
        .keys()
    {
        let mut view = good.clone();
        view["request"][name] = json!("other");
        is_err_containing(judge(&view, &request()), "status request binding mismatch");
    }
    for (pointer, bad) in [
        ("/signed/mac", json!("0".repeat(64))),
        ("/signed/mac", json!("zz")),
        ("/signed/mac", json!("")),
        ("/signed/mac", Value::Null),
        ("/signed/payload", Value::Null),
        ("/signed", Value::Null),
        ("/state", json!("leased")),
        ("/state", json!("exhausted")),
    ] {
        let mut view = good.clone();
        *view.pointer_mut(pointer).unwrap() = bad;
        assert!(judge(&view, &request()).is_err(), "{pointer}");
    }
}

#[test]
fn a_reformatted_payload_is_refused() {
    let signed = signer(KEY, "k1")
        .sign(&receipt(Outcome::Passed, None, true))
        .unwrap();
    let value: Value = serde_json::from_str(&signed.payload).unwrap();
    let mut pretty = signed.clone();
    pretty.payload = serde_json::to_string_pretty(&value).unwrap();
    let mut newline = signed.clone();
    newline.payload.push('\n');
    for changed in [pretty, newline] {
        is_err_containing(
            judge(&raw_view(&request(), 1, &changed), &request()),
            "HMAC authentication failed",
        );
    }
}

#[test]
fn other_lanes_need_the_canonical_worker() {
    for capability in [
        "lean4:l2",
        "lean4:axioms",
        "lean4:certificate",
        "lean4:module-build",
    ] {
        let request = Request {
            capability: capability.into(),
            ..request()
        };
        let mut lease = lease(&request, 1);
        let edge = lease.worker_id.clone();
        lease.worker_id = receipt_worker_id(capability, &edge, "center-l2").into();
        let make = |lease: &ExecutionLease| {
            let receipt =
                Receipt::from_request_and_lease(&request, lease, Outcome::Passed, None, true, None);
            let signed = signer(KEY, "k1").sign(&receipt).unwrap();
            on_the_wire(&StatusView::signed(request.clone(), 1, signed))
        };
        let view = make(&lease);
        let host =
            |view: &Value, worker| verify_signed_status(view, &envelope(&request), &[KEY], worker);
        let Ok(TrustedJobStatus::Completed { verified, .. }) = host(&view, "center-l2") else {
            panic!("canonical worker refused");
        };
        // The Host only treats formal L1 results as proofs.
        assert!(!verified);
        assert!(host(&view, "*").is_err() && host(&view, "other").is_err());
        lease.worker_id = edge;
        assert!(host(&make(&lease), "center-l2").is_err());
    }
}

#[test]
fn request_id_forms_used_by_the_host() {
    let hex = "0123456789abcdef".repeat(4);
    for id in [
        format!("pmjob-{}", &hex[..32]),
        format!("pmreplan-{}", &hex[..32]),
        format!("merge-17-2-{}-1", &hex[..32]),
        format!("v4-{}", &hex[..48]),
    ] {
        let request = Request {
            request_id: id,
            ..request()
        };
        request.validate().unwrap();
        let receipt = Receipt::from_request_and_lease(
            &request,
            &lease(&request, 1),
            Outcome::Passed,
            None,
            true,
            None,
        );
        let dir = tempfile::tempdir().unwrap();
        let key = ReceiptKey::new(KEY, None).unwrap();
        let signer = ReceiptSigner::new(dir.path(), key, vec![]).unwrap();
        let signed = signer.issue(&receipt).unwrap();
        judge(
            &on_the_wire(&StatusView::signed(request.clone(), 1, signed)),
            &request,
        )
        .unwrap();
    }
}

/// A leaf obligation as `assemble_leaf_obligation` lays it out.
fn host_payload(padding: usize, submitter: Option<&str>) -> VerifierLeanPayload {
    let source = format!(
        "import Mathlib.Data.Nat.Prime.Basic\nsection\nnamespace ProofMesh.Node_n42\n\
         theorem goal : ∀ n : Nat, n = n :=\n  fun _ => rfl\n{}end ProofMesh.Node_n42\nend\n",
        "-- padding line\n".repeat(padding / 16)
    );
    let mut request = envelope(&request());
    request.content_sha256 = hex::encode(Sha256::digest(source.as_bytes()));
    VerifierLeanPayload {
        request,
        source,
        signatures: vec!["theorem goal : ∀ n : Nat, n = n".into()],
        allowed_imports: ["Mathlib.Data.Nat.Prime.Basic".to_owned()].into(),
        target_module: None,
        allow_sorry: false,
        submitter_member_id: submitter.map(Into::into),
    }
}

#[test]
fn payloads_written_by_the_host_are_accepted() {
    // Merges, replans and v4 deliveries name no submitter.
    for submitter in [Some("mem_9981"), None] {
        let host = host_payload(0, submitter);
        let body = serde_json::to_vec(&host).unwrap();
        let ours: LeanPayload = serde_json::from_slice(&body).unwrap();
        ours.validate().unwrap();
        assert_eq!(ours.submitter_member_id.as_deref(), submitter);
        // Nothing is lost or renamed on the way.
        assert_eq!(
            serde_json::to_value(&ours).unwrap(),
            serde_json::to_value(&host).unwrap()
        );
    }

    for extra in [2 * 1024 * 1024 - 1_024, 8 * 1024 * 1024 - 1_024] {
        let mut host = host_payload(extra, None);
        host.signatures
            .extend((0..20).map(|i| format!("theorem s{i} : {}", "x".repeat(16_000))));
        let body = serde_json::to_vec(&host).unwrap();
        assert!(body.len() > extra && body.len() <= MAX_LEAN_PAYLOAD_BYTES);
        let ours: LeanPayload = serde_json::from_slice(&body).unwrap();
        ours.validate().unwrap();
    }
}

/// xorshift64*; fixed seeds keep failures reproducible.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, limit: usize) -> usize {
        (self.next() % limit as u64) as usize
    }

    fn identifier(&mut self) -> String {
        const ALPHABET: &[u8] = b"abcXYZ0189-_:.";
        let len = 1 + self.below(128);
        (0..len)
            .map(|_| char::from(ALPHABET[self.below(ALPHABET.len())]))
            .collect()
    }

    fn detail(&mut self) -> Option<String> {
        const CHARS: [char; 10] = [
            'a', '"', '\\', '\n', '\0', '\u{1b}', 'é', '证', '𝔽', '\u{2028}',
        ];
        let len = self.below(1_200);
        let text: String = (0..len).map(|_| CHARS[self.below(CHARS.len())]).collect();
        (text.len() <= MAX_DETAIL_LEN && self.below(4) > 0).then_some(text)
    }

    fn request(&mut self) -> Request {
        Request {
            schema_version: 1,
            request_id: self.identifier(),
            project_id: self.identifier(),
            bench_id: self.identifier(),
            manifest_version: self.identifier(),
            work_id: self.identifier(),
            work_version: self.next().max(1),
            delivery_id: self.identifier(),
            capability: ["lean4:l1", "lean4:l1-glue"][self.below(2)].into(),
            environment_id: self.identifier(),
            content_sha256: hex::encode(Sha256::digest(self.next().to_le_bytes())),
        }
    }

    fn receipt(&mut self, request: &Request) -> Receipt {
        let lease = ExecutionLease {
            lease_id: format!("lease-{:016x}", self.next().max(1)),
            request_id: request.request_id.clone(),
            worker_id: self.identifier(),
            epoch: self.next().max(1),
            attempt: (self.next() as u32).max(1),
            acquired_at: 0,
            expires_at: 1,
        };
        let outcome = OUTCOMES[self.below(4)];
        let class = CLASSES[self.below(5)];
        let trusted = self.below(2) == 0;
        let detail = self.detail();
        Receipt::from_request_and_lease(request, &lease, outcome, class, trusted, detail)
    }
}

#[test]
fn random_receipts_agree_with_the_host() {
    let signer = signer(KEY, "k1");
    let mut random = Random(0x9e37_79b9_7f4a_7c15);
    let (mut accepted, mut refused) = (0, 0);
    for round in 0..4_000 {
        let request = random.request();
        let receipt = random.receipt(&request);
        let forged = forge(&serde_json::to_string(&receipt).unwrap());
        let host = judge(&raw_view(&request, receipt.attempt, &forged), &request);
        match signer.sign(&receipt) {
            Ok(signed) => {
                let view = StatusView::signed(request.clone(), receipt.attempt, signed);
                let status = judge(&on_the_wire(&view), &request);
                assert!(status.is_ok(), "round {round}: {status:?}");
                assert!(host.is_ok(), "round {round}: {host:?}");
                accepted += 1;
            }
            Err(err) => {
                assert!(host.is_err(), "round {round}: only we refuse: {err}");
                refused += 1;
            }
        }
    }
    assert!(accepted > 500 && refused > 500, "{accepted} / {refused}");
}

/// Flip random bytes of a valid answer. The Host must refuse it or read the same
/// verdict, and our own check must never accept what the Host refuses.
#[test]
fn random_corruption_never_changes_a_verdict() {
    let signed = signer(KEY, "k1")
        .sign(&receipt(Outcome::Passed, None, true))
        .unwrap();
    let view = StatusView::signed(request(), 1, signed);
    let good = view.encode().unwrap();
    let truth = judge(&on_the_wire(&view), &request()).unwrap();
    let mut random = Random(0xd1b5_4a32_d192_ed03);
    for _ in 0..20_000 {
        let mut bytes = good.clone();
        for _ in 0..=random.below(3) {
            let at = random.below(bytes.len());
            bytes[at] = random.next() as u8;
        }
        let Ok(value) = serde_json::from_slice::<Value>(&bytes) else {
            continue;
        };
        if let Ok(status) = judge(&value, &request()) {
            assert_eq!(status, truth);
        } else if let Ok(parsed) = serde_json::from_slice::<StatusView>(&bytes) {
            // Without the key our check can miss a damaged MAC or payload byte, but
            // the signer catches it.
            let intact = parsed.request == request()
                && parsed.validate().is_ok()
                && parsed.signed.is_some_and(|s| signer(KEY, "k1").verify(&s));
            assert!(!intact, "{}", String::from_utf8_lossy(&bytes));
        }
    }
}
