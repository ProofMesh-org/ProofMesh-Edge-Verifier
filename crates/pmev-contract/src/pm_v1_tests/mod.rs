use super::*;
use serde_json::{json, Value};

fn sha(text: &str) -> String {
    hex::encode(Sha256::digest(text.as_bytes()))
}

fn set(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|n| n.to_string()).collect()
}

fn payload() -> LeanPayload {
    let source = "import Mathlib.Data.Nat.Prime.Basic\ntheorem goal : True := trivial\n";
    LeanPayload {
        request: Request {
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
            content_sha256: sha(source),
        },
        source: source.into(),
        signatures: vec!["theorem goal : True".into()],
        allowed_imports: Some(set(&["Mathlib.Data.Nat.Prime.Basic"])),
        required_modules: BTreeSet::new(),
        target_module: None,
        allow_sorry: false,
        submitter_member_id: Some("mem_9981".into()),
    }
}

fn set_source(p: &mut LeanPayload, source: String) {
    p.request.content_sha256 = sha(&source);
    p.source = source;
}

fn accepts(change: impl FnOnce(&mut LeanPayload)) -> bool {
    let mut p = payload();
    change(&mut p);
    p.validate().is_ok()
}

include!("payload.rs");
include!("plans.rs");
include!("secrets.rs");
include!("status.rs");
