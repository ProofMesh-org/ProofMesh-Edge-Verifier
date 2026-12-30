use super::graph::{collect_base_pack_modules, discover_community_closure, topological_sort};
use super::manifest::{collect_allowed_packs, file_costs, resolve_pack_and_manifest};
use super::{
    verify_d7_manifest_entry, ModuleDecisionRecord, PlanRequest, ResolvedDependencies,
    StrategyBError, ZSTD_LEVEL,
};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use pmev_cas::fetch_policy::{CompileProfile, Decision, Delivery};
use pmev_contract::edge_v2::{
    module_key64, PackRef, PrecompiledModule, SourceModule, MAX_EDGE_SOURCE_BYTES,
    MAX_PRECOMPILED_MODULES, MAX_SOURCE_MODULES,
};
use pmev_contract::lane::valid_module_name;
use pmev_contract::pm_v1::{is_valid_identifier, is_valid_sha256_hex};

/// Cumulative base64 budget for `compile_from_source_modules` inside one assignment,
/// leaving generous headroom beneath `ClaimAssignment::MAX_BYTES` (64 MiB).
const MAX_TOTAL_SOURCE_B64_BYTES: usize = 48 * 1024 * 1024;

/// Resolve `req.required_modules` into `precompiled_modules` and topologically ordered
/// `compile_from_source_modules` according to [`ArtifactFetchPolicy`](super::ArtifactFetchPolicy).
///
/// `worker_has_key` reports whether the target worker's cache digest claims to hold a
/// 64-bit key (either a pack's `bao_root` key or an individual file's BLAKE3 key).
pub fn plan_dependencies(
    req: &PlanRequest<'_>,
    worker_has_key: impl Fn(u64) -> bool,
) -> Result<ResolvedDependencies, StrategyBError> {
    if req.required_modules.is_empty() {
        return Ok(ResolvedDependencies::default());
    }
    if !is_valid_identifier(req.environment_id) {
        return Err(StrategyBError::DependencyUnavailable(
            "invalid environment_id".into(),
        ));
    }
    for name in req.required_modules {
        if !valid_module_name(name) {
            return Err(StrategyBError::DependencyUnavailable(format!(
                "invalid required module name `{name}`"
            )));
        }
    }

    let allowed_packs = collect_allowed_packs(req.environment, req.extension_packs)?;
    let base_pack_modules = collect_base_pack_modules(req.environment, req.pack_index)?;

    let closure = discover_community_closure(req, &base_pack_modules)?;
    if closure.artifacts.is_empty() {
        // Every required module is already satisfied by `environment.base_packs`.
        return Ok(ResolvedDependencies::default());
    }
    let topo_order = topological_sort(&closure.artifacts, &closure.edges)?;

    let mut precompiled_modules = Vec::new();
    let mut compile_from_source_modules = Vec::new();
    let mut decisions = Vec::with_capacity(topo_order.len());
    let mut total_source_b64_bytes = 0usize;

    for module_name in topo_order {
        let artifact = &closure.artifacts[&module_name];
        let (pack_ref, manifest_entry) =
            resolve_pack_and_manifest(req, &allowed_packs, &module_name, artifact)?;
        let (files, expected_public_olean_blake3) = match manifest_entry {
            Some(entry) => {
                let expected_olean = verify_d7_manifest_entry(&entry)?;
                let pack_cached = module_key64(&pack_ref.bao_root).is_some_and(&worker_has_key);
                let files = file_costs(&entry, |key| pack_cached || worker_has_key(key));
                (files, Some(expected_olean))
            }
            None => (Vec::new(), None),
        };

        let profile = CompileProfile {
            compile_ms: artifact.median_compile_ms,
            peak_rss_mb: u64::from(artifact.median_peak_rss_mb),
        };
        let decision: Decision = req.policy.decide(&profile, &files);

        let mut fell_back_to_precompiled = false;
        match decision.delivery {
            Delivery::CompileFromSource => {
                let built = if req.allow_source_compile {
                    try_build_source_module(
                        req,
                        &module_name,
                        expected_public_olean_blake3,
                        compile_from_source_modules.len(),
                        total_source_b64_bytes,
                    )
                } else {
                    None
                };
                match built {
                    Some((source_mod, b64_len)) => {
                        total_source_b64_bytes = total_source_b64_bytes.saturating_add(b64_len);
                        compile_from_source_modules.push(source_mod);
                    }
                    None => {
                        fell_back_to_precompiled = true;
                        push_precompiled(
                            &mut precompiled_modules,
                            module_name.clone(),
                            pack_ref.clone(),
                        )?;
                    }
                }
            }
            // Note on `Delivery::AlreadyCached`:
            // Community modules outside `base_packs` MUST still be listed in
            // `precompiled_modules`. `pmev-worker`'s `LeanEngine::fetch` only links
            // files from `base_packs`, `precompiled_modules`, and
            // `compile_from_source_modules` into `workspace/lib`; `HttpFetcher::install_modules`
            // resolves already-cached files straight from `LocalStore` with 0 network bytes.
            Delivery::AlreadyCached | Delivery::Precompiled => {
                push_precompiled(
                    &mut precompiled_modules,
                    module_name.clone(),
                    pack_ref.clone(),
                )?;
            }
        }

        decisions.push(ModuleDecisionRecord {
            module: module_name,
            delivery: decision.delivery,
            reason: decision.reason,
            missing_zst_bytes: decision.missing_zst_bytes,
            missing_raw_bytes: decision.missing_raw_bytes,
            decode_raw_bytes: decision.decode_raw_bytes,
            fell_back_to_precompiled,
        });
    }

    Ok(ResolvedDependencies {
        precompiled_modules,
        compile_from_source_modules,
        decisions,
    })
}

fn push_precompiled(
    out: &mut Vec<PrecompiledModule>,
    module: String,
    pack: PackRef,
) -> Result<(), StrategyBError> {
    if out.len() >= MAX_PRECOMPILED_MODULES {
        return Err(StrategyBError::DependencyUnavailable(
            "precompiled_modules exceeds protocol limit".into(),
        ));
    }
    out.push(PrecompiledModule { module, pack });
    Ok(())
}

fn try_build_source_module(
    req: &PlanRequest<'_>,
    module_name: &str,
    expected_public_olean_blake3: Option<String>,
    existing_source_count: usize,
    total_source_b64_bytes: usize,
) -> Option<(SourceModule, usize)> {
    if existing_source_count >= MAX_SOURCE_MODULES {
        return None;
    }
    let expected_olean = expected_public_olean_blake3?;
    if !is_valid_sha256_hex(&expected_olean) {
        return None;
    }
    let source_text = req
        .catalog?
        .get(req.environment_id, module_name)?
        .source_text
        .as_deref()?;
    if source_text.is_empty()
        || source_text.len() > MAX_EDGE_SOURCE_BYTES
        || source_text.as_bytes().contains(&0)
    {
        return None;
    }
    let compressed = zstd::bulk::compress(source_text.as_bytes(), ZSTD_LEVEL).ok()?;
    if compressed.is_empty() || compressed.len() > MAX_EDGE_SOURCE_BYTES {
        return None;
    }
    let encoded = STANDARD.encode(&compressed);
    let b64_len = encoded.len();
    if total_source_b64_bytes.saturating_add(b64_len) > MAX_TOTAL_SOURCE_B64_BYTES {
        return None;
    }
    Some((
        SourceModule {
            module: module_name.to_owned(),
            source_zst_b64: encoded,
            expected_public_olean_blake3: expected_olean,
        },
        b64_len,
    ))
}
