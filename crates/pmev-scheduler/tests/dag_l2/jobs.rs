use super::*;
use pmev_contract::pm_v1::{LeanPayload, Request};

fn parent(manifest: &Manifest) -> LeanPayload {
    let source = serde_json::to_string(manifest).unwrap();
    LeanPayload {
        request: Request {
            schema_version: 1,
            request_id: "req-1".into(),
            project_id: "project".into(),
            bench_id: "lean4".into(),
            manifest_version: "m1".into(),
            work_id: "work".into(),
            work_version: 1,
            delivery_id: "delivery".into(),
            capability: DAG_CAPABILITY.into(),
            environment_id: "lean436".into(),
            content_sha256: sha(&source),
        },
        source,
        signatures: manifest.modules[0].signatures.clone(),
        allowed_imports: None,
        required_modules: BTreeSet::new(),
        target_module: Some(manifest.root.clone()),
        allow_sorry: false,
        submitter_member_id: Some("member".into()),
    }
}

#[test]
fn module_jobs_are_bound_to_the_sealed_inputs() {
    let (manifest, plan) = (manifest(), plan());
    let parent = parent(&manifest);
    parent.validate().unwrap();
    let mut progress = Progress::new(&plan);
    let order = progress.order(&plan, "Big.Defs").unwrap();
    assert_eq!(module_payload(&plan, &parent, &order, DEFS), None);
    seal(&plan, &mut progress, "Big.Defs");

    let order = progress.order(&plan, "Big.A").unwrap();
    let source = source_of(&manifest.modules[3]);
    let job = module_payload(&plan, &parent, &order, &source).unwrap();
    job.validate().unwrap();
    assert_eq!(job.request.capability, MODULE_CAPABILITY);
    assert_eq!(
        job.source,
        format!("import Big.Defs\nimport Init\n{source}")
    );
    assert_eq!(job.request.content_sha256, sha(&job.source));
    assert_eq!(job.target_module.as_deref(), Some("Big.A"));
    assert_eq!(job.submitter_member_id, parent.submitter_member_id);
    assert_eq!(job.request.request_id, module_task_id(&parent, &order));
    assert_eq!(
        module_payload(&plan, &parent, &order, &source),
        Some(job.clone())
    );

    // 上游产物、父请求或模块变了，就是另一个任务。
    let id = |order: &Order, parent: &LeanPayload| {
        let payload = module_payload(&plan, parent, order, &source).unwrap();
        payload.request.request_id
    };
    let mut other = order.clone();
    other.dependencies.insert("Big.Defs".into(), sha("x"));
    let mut again = parent.clone();
    again.request.request_id = "req-2".into();
    let ids = BTreeSet::from([
        job.request.request_id,
        id(&other, &parent),
        id(&order, &again),
    ]);
    assert_eq!(ids.len(), 3);

    // 不属于这份清单的父请求，或换过的源码。
    again.request.content_sha256 = sha("x");
    assert_eq!(module_payload(&plan, &again, &order, &source), None);
    assert_eq!(module_payload(&plan, &parent, &order, "theorem x"), None);
}
