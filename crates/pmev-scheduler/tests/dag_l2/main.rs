//! 模块依赖图的纯逻辑：恶意清单、伪造上游、部分失败、闭包复核与重启恢复。

mod graphs;
mod jobs;
mod recovery;
mod sealing;
mod validation;

use pmev_contract::pm_v1::FailureClass;
use pmev_scheduler::dag_l2::*;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

const DEFS: &str = "def Big.two : Nat := 2\n";

fn sha(text: &str) -> String {
    Sha256::digest(text)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn proof(name: &str, deps: &[&str]) -> Module {
    let signature = format!("theorem {name}.main : Big.two = 2");
    Module {
        module_name: name.into(),
        role: Role::Proof,
        source_sha256: sha(&format!("{signature} := rfl\n")),
        deps: deps.iter().map(|d| (*d).into()).collect(),
        imports: BTreeSet::from(["Init".into()]),
        signatures: vec![signature],
    }
}

fn definitions(name: &str, deps: &[&str]) -> Module {
    Module {
        role: Role::Definitions,
        source_sha256: sha(DEFS),
        signatures: Vec::new(),
        ..proof(name, deps)
    }
}

/// Root 只直接依赖 B；A 与 Defs 是间接上游。Side 与 B 互不依赖。
fn manifest() -> Manifest {
    Manifest {
        schema_version: 1,
        root: "Big.Root".into(),
        modules: vec![
            proof("Big.Root", &["Big.B", "Big.Side"]),
            proof("Big.B", &["Big.A"]),
            proof("Big.Side", &["Big.Defs"]),
            proof("Big.A", &["Big.Defs"]),
            definitions("Big.Defs", &[]),
        ],
    }
}

fn parse(manifest: &Manifest) -> Result<Plan, ManifestError> {
    Plan::parse(&serde_json::to_string(manifest).unwrap())
}

fn plan() -> Plan {
    parse(&manifest()).unwrap()
}

fn source_of(module: &Module) -> String {
    match module.role {
        Role::Definitions => DEFS.into(),
        Role::Proof => format!("{} := rfl\n", module.signatures[0]),
    }
}

fn sources(manifest: &Manifest) -> BTreeMap<String, String> {
    let all = manifest.modules.iter().map(source_of);
    all.map(|s| (sha(&s), s)).collect()
}

fn kind(theorem: &str) -> String {
    sha(&format!("type of {theorem}"))
}

/// 诚实的中心对该模块给出的完整闭包证书（决策 D39：assumed 恒为空）。
fn certificate(plan: &Plan, progress: &Progress, name: &str) -> Certificate {
    let theorems = plan.module(name).unwrap().signatures.iter().map(|s| {
        let theorem = s.split(' ').nth(1).unwrap().to_owned();
        let kind = kind(&theorem);
        (theorem, kind)
    });
    Certificate {
        module_name: name.into(),
        artifact_sha256: sha(&format!("artifact of {name}")),
        dependencies: progress.order(plan, name).unwrap().dependencies,
        theorems: theorems.collect(),
        axioms: ["propext".into()].into(),
        assumed: BTreeMap::new(),
    }
}

fn seal(plan: &Plan, progress: &mut Progress, name: &str) {
    progress.start(plan, name).unwrap();
    let certificate = certificate(plan, progress, name);
    progress.seal(plan, &certificate).unwrap();
}

fn sealed(plan: &Plan) -> Progress {
    let mut progress = Progress::new(plan);
    while let Some(name) = progress.ready(plan).first().copied() {
        seal(plan, &mut progress, name);
    }
    progress
}

fn closure(plan: &Plan) -> ClosureCertificate {
    ClosureCertificate {
        manifest_sha256: plan.manifest_sha256().into(),
        definitions: [("Big.Defs".into(), sha("artifact of Big.Defs"))].into(),
        theorems: [("Big.Root.main".into(), kind("Big.Root.main"))].into(),
        axioms: ["Quot.sound".into(), "propext".into()].into(),
    }
}

/// 构造一份 D30 遗留格式的快照：全部模块已封口但 `closure` 仍为 `pending`。
fn legacy_pending_closure(plan: &Plan) -> Progress {
    let complete = sealed(plan);
    let mut value: serde_json::Value = serde_json::from_str(&complete.to_json()).unwrap();
    value["closure"] = serde_json::json!("pending");
    Progress::from_json(plan, &value.to_string()).unwrap()
}
