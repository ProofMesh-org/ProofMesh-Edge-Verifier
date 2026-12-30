use super::{put, sha256_hex, Order, Plan, Role, MODULE_CAPABILITY};
use pmev_contract::pm_v1::LeanPayload;
use std::collections::BTreeSet;

const TASK_CONTEXT: &str = "pm-aegis dag-l2 v1 module task";

/// 证明模块的内部任务的编号，见 [`module_payload`]。
pub fn module_task_id(parent: &LeanPayload, order: &Order) -> String {
    let mut h = blake3::Hasher::new_derive_key(TASK_CONTEXT);
    put(&mut h, parent.request.request_id.as_bytes());
    put(&mut h, parent.request.content_sha256.as_bytes());
    put(&mut h, order.module_name.as_bytes());
    for (name, artifact) in &order.dependencies {
        put(&mut h, name.as_bytes());
        put(&mut h, artifact.as_bytes());
    }
    format!("dag-{}", &h.finalize().to_hex()[..48])
}

/// 证明模块的内部任务。编号由整体请求、模块名和所用上游产物决定，所以重复派发是重放，
/// 而上游换了产物就是另一个任务。
///
/// 定义模块返回 `None`：它只由中心编译，不得进入任何节点可领的队列。
/// `source` 须已通过 [`Plan::check_sources`]。
pub fn module_payload(
    plan: &Plan,
    parent: &LeanPayload,
    order: &Order,
    source: &str,
) -> Option<LeanPayload> {
    let module = plan.module(&order.module_name)?;
    if module.role != Role::Proof
        || parent.request.content_sha256 != plan.sha256
        || sha256_hex(source.as_bytes()) != module.source_sha256
    {
        return None;
    }
    let source = plan.assemble(&module.module_name, source)?;
    let mut request = parent.request.clone();
    request.request_id = module_task_id(parent, order);
    request.capability = MODULE_CAPABILITY.to_owned();
    request.content_sha256 = sha256_hex(source.as_bytes());
    Some(LeanPayload {
        request,
        source,
        signatures: module.signatures.clone(),
        allowed_imports: Some(module.imports.iter().chain(&module.deps).cloned().collect()),
        required_modules: BTreeSet::new(),
        target_module: Some(module.module_name.clone()),
        allow_sorry: false,
        submitter_member_id: parent.submitter_member_id.clone(),
    })
}
