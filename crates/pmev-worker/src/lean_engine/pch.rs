//! 管理 PCH 快照和草案自动 module 编译与回退。

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use pmev_cas::local_store::ResolvedFile;
use pmev_cas::packfile::FileKind;
use pmev_contract::edge_v2::DeliveryMode;
use pmev_contract::pm_v1::DRAFT_CAPABILITY;
use pmev_sandbox::outcome::ExecReport;

use super::{
    extract_canonical_header, fresh_dir, LeanEngine, PreparedJob, Run, MIN_PID_RETRY_TIME,
};
use crate::log;
use crate::loop_runner::Submission;
use crate::pch_cache::{
    derive_snap_key, extract_d_options, extract_setup_and_trust, probe_header_imports_are_module,
    should_poison_pch_and_retry, HeaderKind, ImportProbeVerdict, PchPlan, SnapHandle,
    SnapKeyInputs, StableLibScope, DEFAULT_IMPORT_WORKERS, DEPS_OUTPUT_NAME,
    LEAN_IMPORT_WORKERS_ENV, SNAP_OUTPUT_NAME,
};
use crate::verdict::stopped_by_limits;

/// 预热一次纯头 PCH 快照所需的最小剩余预算，避免邻近超时任务被预热拖垮。
const MIN_PCH_BUILD_TIME: Duration = Duration::from_secs(15);

impl LeanEngine {
    /// 返回当前作业可用的持久化只读库作用域（无缝对接 `#9 CachedBaseView`！）；
    /// 若存在临时每任务覆盖库则返回 `None`，杜绝把易失 `pmev-job-<lease>/lib` 路径写进 `.snap.deps`。
    fn stable_lib_scope(&self, prepared: &PreparedJob) -> Option<StableLibScope> {
        if !prepared.files.is_empty() || !prepared.builds.is_empty() {
            return None;
        }
        match &prepared.base_view {
            Some(view) => StableLibScope::with_base_view(view.key, view.workspace.lib_dir()),
            None => Some(StableLibScope::toolchain_only()),
        }
    }

    /// 草案专用 T1 自动 `module` 注入门控（严格 6 重条件 + 105 字节二进制探针，正式档永不触发）。
    fn maybe_apply_draft_t1_module(
        &self,
        run: &Run<'_>,
        prepared: &PreparedJob,
        base_lib: Option<&Path>,
        source: &[u8],
    ) -> Option<Vec<u8>> {
        if !self.draft_auto_module
            || run.spec.capability != DRAFT_CAPABILITY
            || run.spec.delivery_mode != DeliveryMode::DraftDiagnostics
            || !prepared.builds.is_empty()
        {
            return None;
        }
        let header = extract_canonical_header(source)?;
        if header.kind != HeaderKind::Classic || has_non_module_imports(&header.text) {
            return None;
        }
        let ws_lib = prepared.workspace.lib_dir();
        let tc_lib = run.toolchain.root.join("lib").join("lean");
        let mut search_roots: Vec<&Path> = Vec::with_capacity(3);
        search_roots.push(ws_lib.as_path());
        if let Some(base) = base_lib {
            search_roots.push(base);
        }
        search_roots.push(tc_lib.as_path());

        let upstream_is_module = match probe_header_imports_are_module(&search_roots, &header.text)
        {
            ImportProbeVerdict::AllModule => true,
            ImportProbeVerdict::HasClassicOrInvalid => false,
            ImportProbeVerdict::Unresolved => {
                all_dependencies_are_module(&prepared.files)
                    || (prepared.files.is_empty()
                        && prepared.base_view.is_none()
                        && all_imports_are_lean_stdlib(&header.text))
            }
        };
        if !upstream_is_module {
            return None;
        }
        let mut transformed = Vec::with_capacity(7 + source.len());
        transformed.extend_from_slice(b"module ");
        transformed.extend_from_slice(source);
        Some(transformed)
    }

    /// 按 6 重安全不变量尝试获取或独家预热本机只读 PCH 快照（支持 `Classic` 与 `Module` 双模式 + `#9 CachedBaseView`）。
    pub(super) fn acquire_pch(
        &self,
        run: &Run<'_>,
        prepared: &PreparedJob,
        base_lib: Option<&Path>,
        source: &[u8],
        target_args: &[OsString],
    ) -> Option<Arc<SnapHandle>> {
        let cache = self.pch_cache.as_ref()?;
        let scope = self.stable_lib_scope(prepared)?;
        let header = extract_canonical_header(source)?;
        let toolchain_exe_hash = cache.exe_hash(&run.toolchain.lean).ok()?;
        let d_opts_owned = extract_d_options(target_args);
        let d_opts: Vec<&str> = d_opts_owned.iter().map(String::as_str).collect();
        let (setup_hash, trust_flag) = extract_setup_and_trust(target_args).ok()?;
        let key = derive_snap_key(&SnapKeyInputs {
            toolchain_version: &run.toolchain.version,
            toolchain_root: &run.toolchain.root,
            toolchain_exe_hash,
            base_view_key: scope.base_view_key,
            stable_lib_dir: scope.stable_lib_dir.as_deref(),
            lean_d_options: &d_opts,
            setup_hash,
            trust_flag,
            header_kind: header.kind,
            canonical_header: &header.text,
        });
        match cache.lookup_or_plan(key) {
            PchPlan::Use(handle) => Some(handle),
            PchPlan::Skip => None,
            PchPlan::Build(guard) => {
                if run.remaining() < MIN_PCH_BUILD_TIME {
                    return None;
                }
                let mut build_args = target_args.to_vec();
                build_args.push(format!("--incr-header-save={SNAP_OUTPUT_NAME}").into());
                build_args.push("--stdin".into());
                let outputs = vec![
                    PathBuf::from(SNAP_OUTPUT_NAME),
                    PathBuf::from(DEPS_OUTPUT_NAME),
                ];
                let Ok((report, _)) = self.run_lean_with_extras(
                    run,
                    &prepared.workspace,
                    base_lib,
                    build_args,
                    header.text.into_bytes(),
                    outputs,
                    false,
                    &[],
                    &[],
                ) else {
                    return None;
                };
                let published =
                    guard.publish_from_scratch(&prepared.workspace.scratch_dir(), &report);
                let _ = fresh_dir(&prepared.workspace.scratch_dir());
                match published {
                    Ok(handle) => Some(handle),
                    Err(error) => {
                        log!("PCH snapshot build skipped: {error}");
                        None
                    }
                }
            }
        }
    }

    pub(super) fn run_draft_target(
        &self,
        run: &Run<'_>,
        prepared: &PreparedJob,
        base_lib: Option<&Path>,
        source: Vec<u8>,
    ) -> Result<ExecReport, Submission> {
        if let Some(module_source) =
            self.maybe_apply_draft_t1_module(run, prepared, base_lib, &source)
        {
            let report = self.run_draft_once(run, prepared, base_lib, module_source)?;
            if should_fallback_draft_t1_to_classic(&report, run.memory_bytes())
                && run.remaining() >= MIN_PID_RETRY_TIME
            {
                log!("draft auto-module hit module-incompatible upstream or unexposed def; falling back to classic source");
                return self.run_draft_once(run, prepared, base_lib, source);
            }
            return Ok(report);
        }
        self.run_draft_once(run, prepared, base_lib, source)
    }

    fn run_draft_once(
        &self,
        run: &Run<'_>,
        prepared: &PreparedJob,
        base_lib: Option<&Path>,
        source: Vec<u8>,
    ) -> Result<ExecReport, Submission> {
        let extra_args: [OsString; 1] = ["--stdin".into()];
        let base_args = self.lean_args_for_target(run.spec);
        let Some(snap) = self.acquire_pch(run, prepared, base_lib, &source, &base_args) else {
            return self.run_lean_with_pid_retry(
                run,
                &prepared.workspace,
                base_lib,
                &extra_args,
                source,
                Vec::new(),
                false,
                false,
            );
        };
        let mut pch_args = base_args;
        pch_args.push(format!("--incr-load={}", snap.snap_path().display()).into());
        pch_args.push("--stdin".into());
        let extra_ro = snap.sandbox_read_only_paths();
        let extra_env = [(
            OsString::from(LEAN_IMPORT_WORKERS_ENV),
            OsString::from(DEFAULT_IMPORT_WORKERS),
        )];
        let (report, source) = self.run_lean_with_extras(
            run,
            &prepared.workspace,
            base_lib,
            pch_args,
            source,
            Vec::new(),
            false,
            &extra_ro,
            &extra_env,
        )?;
        if should_poison_pch_and_retry(&report, run.memory_bytes()) {
            if let Some(cache) = &self.pch_cache {
                cache.poison(&snap, &report);
            }
            drop(snap);
            if run.remaining() >= MIN_PID_RETRY_TIME {
                log!(
                    "PCH draft run failed abnormally ({:?}), retrying cold",
                    report.termination
                );
                return self.run_lean_with_pid_retry(
                    run,
                    &prepared.workspace,
                    base_lib,
                    &extra_args,
                    source,
                    Vec::new(),
                    false,
                    false,
                );
            }
            log!(
                "PCH draft run failed abnormally ({:?}), too little time for cold retry",
                report.termination
            );
            return Ok(report);
        }
        if self.can_retry_serial(run, &report) {
            drop(snap);
            log!(
                "lean PCH run hit process limit (pids_hits={}); retrying cold serially with -j 1 -DElab.async=false",
                report.process_limit_hits
            );
            let mut serial = self.serial_lean_args(run.spec);
            serial.push("--stdin".into());
            let (retry, _) = self.run_lean(
                run,
                &prepared.workspace,
                base_lib,
                serial,
                source,
                Vec::new(),
                false,
            )?;
            return Ok(retry);
        }
        Ok(report)
    }
}

/// 按 D7 `ModuleLayout::WithSidecars` 不变量检查工作区外部依赖是否全部为 `module` 产物：
/// 遇空切片 `&[]` 返回 `false`（杜绝空真误判）。
pub(super) fn all_dependencies_are_module(files: &[ResolvedFile]) -> bool {
    if files.is_empty() {
        return false;
    }
    let mut oleans: BTreeSet<&str> = BTreeSet::new();
    let mut privates: BTreeSet<&str> = BTreeSet::new();
    for file in files {
        match file.kind {
            FileKind::Olean => {
                if let Some(stem) = file.target.strip_suffix(".olean") {
                    oleans.insert(stem);
                }
            }
            FileKind::OleanPrivate => {
                if let Some(stem) = file.target.strip_suffix(".olean.private") {
                    privates.insert(stem);
                }
            }
            _ => {}
        }
    }
    !oleans.is_empty() && oleans.iter().all(|stem| privates.contains(stem))
}

/// 核验头内全部导入模块是否均属于 Lean 4.36.0 工具链内置 `module` 命名空间。
fn all_imports_are_lean_stdlib(header_text: &str) -> bool {
    let mut count = 0usize;
    for line in header_text.lines() {
        if line == "module" {
            continue;
        }
        let Some(module) = line.split_whitespace().last() else {
            return false;
        };
        let root = module.split('.').next().unwrap_or_default();
        if !matches!(root, "Init" | "Std" | "Lean" | "Lake") {
            return false;
        }
        count += 1;
    }
    count > 0
}

/// 排除 Lean 4.36.0 工具链内仅存的 3 个非 `module` CLI 驱动模块。
fn has_non_module_imports(header_text: &str) -> bool {
    header_text.lines().any(|line| {
        let Some(module) = line.split_whitespace().last() else {
            return false;
        };
        matches!(module, "Leanc" | "LeanChecker" | "LeanExport")
    })
}

/// 识别 Draft T1 自动 `module` 特有的上游不兼容或缺失 `@[expose]` 报错，触发一次性冷回退 Classic。
fn should_fallback_draft_t1_to_classic(report: &ExecReport, memory_bytes: u64) -> bool {
    if report.success() || stopped_by_limits(report, memory_bytes).is_some() {
        return false;
    }
    let stdout = String::from_utf8_lossy(&report.stdout.bytes);
    let stderr = String::from_utf8_lossy(&report.stderr.bytes);
    let is_module_incompat = |text: &str| {
        [
            "cannot import non-`module`",
            "not an inductive type",
            "not exposed",
            "is opaque",
            "failed to unfold",
            "must be marked `meta`",
            "only available at meta",
        ]
        .iter()
        .any(|needle| text.contains(needle))
    };
    is_module_incompat(&stdout) || is_module_incompat(&stderr)
}
