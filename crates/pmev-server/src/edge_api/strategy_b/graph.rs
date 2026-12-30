//! Discover the community module closure and order its dependencies.

use super::{EdgeEnvironment, PackIndex, PlanRequest, StrategyBError, MAX_DEPENDENCY_DEPTH};
use pmev_contract::edge_v2::{MAX_PRECOMPILED_MODULES, MAX_SOURCE_MODULES};
use pmev_contract::lane::valid_module_name;
use pmev_store::ModuleArtifact;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Maximum community modules allowed in one dependency closure.
const MAX_CLOSURE_MODULES: usize = MAX_PRECOMPILED_MODULES + MAX_SOURCE_MODULES;

/// Batch size matching `pmev_store::module_repo::MAX_BATCH_LOOKUP_NAMES`.
const STORE_LOOKUP_BATCH: usize = 4_096;

/// Lean toolchain root namespaces shipped inside every Lean installation (`lib/lean`).
/// `xtask index-modules` extracts `import Init` / `Std` / `Lean` / `Lake` into `depends_on`;
/// skipping them when not indexed as community `module_artifacts` avoids false
/// `dependency_unavailable` failures (Audit HIGH #5).
const TOOLCHAIN_NAMESPACES: [&str; 4] = ["Init", "Std", "Lean", "Lake"];

fn is_toolchain_module(module_name: &str) -> bool {
    let root = module_name.split('.').next().unwrap_or(module_name);
    TOOLCHAIN_NAMESPACES.contains(&root)
}

pub(super) fn collect_base_pack_modules(
    environment: &EdgeEnvironment,
    pack_index: Option<&PackIndex>,
) -> Result<BTreeSet<String>, StrategyBError> {
    let mut modules = BTreeSet::new();
    let Some(index) = pack_index else {
        return Ok(modules);
    };
    for pack in &environment.base_packs {
        let Some(manifest) = index.manifest(&pack.bao_root) else {
            // Audit HIGH #5: do NOT silently skip unloaded base pack manifests; return
            // `ManifestsPending` so the caller postpones/retries rather than permanently
            // abandoning the job as `dependency_unavailable`.
            return Err(StrategyBError::ManifestsPending(format!(
                "base pack manifest `{}` is not loaded yet",
                pack.pack_id
            )));
        };
        if manifest.pack_id != pack.pack_id
            || manifest.lcas_len != pack.size
            || manifest.toolchain != environment.toolchain
        {
            return Err(StrategyBError::DependencyUnavailable(format!(
                "base pack manifest mismatch for `{}`",
                pack.pack_id
            )));
        }
        for module in &manifest.modules {
            modules.insert(module.name.clone());
        }
    }
    Ok(modules)
}

pub(super) struct CommunityClosure {
    pub(super) artifacts: BTreeMap<String, ModuleArtifact>,
    pub(super) edges: BTreeMap<String, Vec<String>>,
}

pub(super) fn discover_community_closure(
    req: &PlanRequest<'_>,
    base_pack_modules: &BTreeSet<String>,
) -> Result<CommunityClosure, StrategyBError> {
    let mut discovered: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<String> = VecDeque::new();
    for name in req.required_modules {
        if base_pack_modules.contains(name) {
            continue;
        }
        if discovered.insert(name.clone()) {
            queue.push_back(name.clone());
        }
    }
    if discovered.len() > MAX_CLOSURE_MODULES {
        return Err(StrategyBError::DependencyUnavailable(
            "required module closure exceeds limit".into(),
        ));
    }

    let mut artifacts: BTreeMap<String, ModuleArtifact> = BTreeMap::new();
    let mut edges: BTreeMap<String, Vec<String>> = BTreeMap::new();

    while !queue.is_empty() {
        let mut batch = Vec::with_capacity(queue.len().min(STORE_LOOKUP_BATCH));
        while batch.len() < STORE_LOOKUP_BATCH {
            let Some(name) = queue.pop_front() else {
                break;
            };
            batch.push(name);
        }
        let found = req.store.modules_for_names(req.environment_id, &batch)?;
        for name in batch {
            let Some(artifact) = found.get(&name) else {
                if req.pack_index.is_some()
                    && req
                        .catalog
                        .and_then(|c| c.get(req.environment_id, &name))
                        .is_some()
                {
                    return Err(StrategyBError::ManifestsPending(format!(
                        "module `{name}` index import for environment `{}` is still pending",
                        req.environment_id
                    )));
                }
                return Err(StrategyBError::DependencyUnavailable(format!(
                    "module `{name}` is not available in environment `{}`",
                    req.environment_id
                )));
            };
            artifacts.insert(name.clone(), artifact.clone());

            let mut deps = BTreeSet::new();
            if let Some(entry) = req.catalog.and_then(|c| c.get(req.environment_id, &name)) {
                for dep in &entry.depends_on {
                    if !valid_module_name(dep) {
                        return Err(StrategyBError::DependencyUnavailable(format!(
                            "invalid dependency `{dep}` of module `{name}`"
                        )));
                    }
                    if base_pack_modules.contains(dep) || is_toolchain_module(dep) {
                        continue;
                    }
                    deps.insert(dep.clone());
                    if discovered.insert(dep.clone()) {
                        if discovered.len() > MAX_CLOSURE_MODULES {
                            return Err(StrategyBError::DependencyUnavailable(
                                "transitive dependency closure exceeds limit".into(),
                            ));
                        }
                        queue.push_back(dep.clone());
                    }
                }
            }
            edges.insert(name, deps.into_iter().collect());
        }
    }

    Ok(CommunityClosure { artifacts, edges })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum VisitState {
    Visiting,
    Visited,
}

/// Iterative deterministic topological sort (dependencies before dependents).
/// Rejects any cycle and any dependency chain deeper than [`MAX_DEPENDENCY_DEPTH`].
pub(super) fn topological_sort(
    artifacts: &BTreeMap<String, ModuleArtifact>,
    edges: &BTreeMap<String, Vec<String>>,
) -> Result<Vec<String>, StrategyBError> {
    let mut state: BTreeMap<&str, VisitState> = BTreeMap::new();
    let mut depths: BTreeMap<&str, usize> = BTreeMap::new();
    let mut order: Vec<String> = Vec::with_capacity(artifacts.len());

    for root in artifacts.keys() {
        if state.get(root.as_str()) == Some(&VisitState::Visited) {
            continue;
        }
        state.insert(root.as_str(), VisitState::Visiting);
        let mut stack: Vec<(&str, usize)> = vec![(root.as_str(), 0)];
        while let Some((node, next_idx)) = stack.last_mut() {
            let node = *node;
            let deps = edges.get(node).map(Vec::as_slice).unwrap_or(&[]);
            if *next_idx < deps.len() {
                let dep = deps[*next_idx].as_str();
                *next_idx += 1;
                match state.get(dep) {
                    Some(VisitState::Visiting) => {
                        return Err(StrategyBError::DependencyUnavailable(format!(
                            "dependency cycle detected involving `{dep}`"
                        )));
                    }
                    Some(VisitState::Visited) => {}
                    None => {
                        if stack.len() >= MAX_DEPENDENCY_DEPTH {
                            return Err(StrategyBError::DependencyUnavailable(format!(
                                "dependency depth exceeds {MAX_DEPENDENCY_DEPTH}"
                            )));
                        }
                        state.insert(dep, VisitState::Visiting);
                        stack.push((dep, 0));
                    }
                }
            } else {
                stack.pop();
                let child_max = deps
                    .iter()
                    .filter_map(|d| depths.get(d.as_str()).copied())
                    .max()
                    .unwrap_or(0);
                let node_depth = child_max + 1;
                if node_depth > MAX_DEPENDENCY_DEPTH {
                    return Err(StrategyBError::DependencyUnavailable(format!(
                        "dependency depth exceeds {MAX_DEPENDENCY_DEPTH}"
                    )));
                }
                depths.insert(node, node_depth);
                state.insert(node, VisitState::Visited);
                order.push(node.to_owned());
            }
        }
    }

    Ok(order)
}
