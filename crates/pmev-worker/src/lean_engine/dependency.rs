//! 预检源码依赖，将编译产物与计划核对后写入 CAS。

use std::ffi::OsString;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::PoisonError;

use base64::Engine as _;
use pmev_cas::local_store::{ResolvedFile, StoreError};
use pmev_cas::packfile::FileKind;
use pmev_cas::Hash;
use pmev_contract::edge_v2::{SourceModule, MAX_EDGE_SOURCE_BYTES};
use pmev_contract::pm_v1::FailureClass;
use pmev_sandbox::limits::MIB;
use pmev_sandbox::outcome::Termination;
use pmev_sandbox::workspace_asm::JobWorkspace;

use super::{open_regular_file, CachedBaseView, DagJob, LeanEngine, Run, SourceBuild, DAG_MODULE};
use crate::loop_runner::{infra_fault, Submission};
use crate::verdict::{stopped_by_limits, Verdict};

const MAX_REMEMBERED_BUILDS: usize = 4_096;

impl SourceBuild {
    pub(super) fn prepare(module: &SourceModule, dag: Option<&mut DagJob>) -> Option<Self> {
        // start 之前必须逐份解码并校验长度和 UTF-8，包括可能命中缓存的依赖。
        let source = LeanEngine::decode_source(&module.source_zst_b64)?;
        if let Some(dag) = dag {
            dag.check_dependency(&module.module, &source)?;
        }
        Some(Self {
            module: module.module.clone(),
            encoded_hash: blake3::hash(module.source_zst_b64.as_bytes()),
            expected: Hash::from_hex(&module.expected_public_olean_blake3).ok()?,
        })
    }

    pub(super) fn source(&self, encoded: &str) -> Option<Vec<u8>> {
        // prepare 和 execute 分两次借用任务，只接受预检过的那份输入。
        if blake3::hash(encoded.as_bytes()) != self.encoded_hash {
            return None;
        }
        LeanEngine::decode_source(encoded)
    }
}

impl LeanEngine {
    pub(super) fn decode_source(encoded: &str) -> Option<Vec<u8>> {
        let compressed = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .ok()?;
        let decoder = zstd::stream::read::Decoder::new(&compressed[..]).ok()?;
        let mut source = Vec::new();
        decoder
            .take(MAX_EDGE_SOURCE_BYTES as u64 + 1)
            .read_to_end(&mut source)
            .ok()?;
        (source.len() <= MAX_EDGE_SOURCE_BYTES && std::str::from_utf8(&source).is_ok())
            .then_some(source)
    }

    /// 从源码编译一个依赖，核对公开 olean 的哈希，把整组产物放进 CAS。
    pub(super) fn build_dependency(
        &self,
        build: &SourceBuild,
        encoded: &str,
        run: &Run<'_>,
        workspace: &JobWorkspace,
        base_view: Option<&CachedBaseView>,
    ) -> Result<Vec<ResolvedFile>, Submission> {
        const STEM: &str = "module";
        let environment = |detail: &str| infra_fault(FailureClass::Environment, detail);
        let base_lib_buf = base_view.map(|v| v.workspace.lib_dir());
        let base_lib = base_lib_buf.as_deref();
        let relative = build.module.replace('.', "/");
        // Shadowing guard (BUG 9-BV-3): reject any SourceBuild whose output path would
        // shadow an immutable base-pack artifact in `<job_lib>:<base_lib>` LEAN_PATH order.
        if let Some(base) = base_view {
            for kind in FileKind::ALL {
                let target = format!("{relative}{}", kind.extension()).to_ascii_lowercase();
                if base.file_hashes.contains_key(&target) {
                    return Err(environment(
                        "a source dependency would shadow an immutable base pack file",
                    ));
                }
            }
        }
        let key = (build.module.clone(), build.expected);
        // The regular source cache is keyed by public .olean alone. Never import
        // cached private artifacts from another lease or toolchain in a DAG.
        let dag = run.spec.capability == DAG_MODULE;
        if !dag {
            if let Some(files) = self.remembered(&key, &relative) {
                return Ok(files);
            }
        }
        let path = {
            let source = build
                .source(encoded)
                .ok_or_else(|| environment("cannot decode the prepared dependency"))?;
            workspace
                .write_source(&format!("{relative}.lean"), &source)
                .map_err(|error| run.sandbox_fault(&error))?
        };
        let extra_args: Vec<OsString> = vec![
            "-R".into(),
            workspace.src_dir().into(),
            "-o".into(),
            format!("{STEM}.olean").into(),
            path.into(),
        ];
        let outputs = FileKind::ALL
            .iter()
            .map(|kind| format!("{STEM}{}", kind.extension()).into())
            .collect();
        let report = self.run_lean_with_pid_retry(
            run,
            workspace,
            base_lib,
            &extra_args,
            Vec::new(),
            outputs,
            true,
            true,
        )?;
        if let Some(Verdict::Fault(fault)) = stopped_by_limits(&report, run.memory_bytes()) {
            return Err(fault);
        }
        if report.termination != Termination::Exited(0) {
            // 中心保证这些依赖能编译，所以失败不能算到提交者头上。
            return Err(environment("a dependency failed to compile from source"));
        }
        // Classic DAG sources cannot use the module system. The current
        // DispatchBundle commits only the public .olean. Fail closed on other
        // outputs until the center supplies their digests as well.
        if dag
            && report
                .outputs
                .iter()
                .any(|file| file != Path::new("module.olean"))
        {
            return Err(environment("unexpected unsigned DAG dependency sidecar"));
        }
        let mut files = Vec::new();
        for kind in FileKind::ALL {
            let name = PathBuf::from(format!("{STEM}{}", kind.extension()));
            if !report.outputs.contains(&name) {
                continue;
            }
            let output = workspace.scratch_dir().join(name);
            let (mut input, len) = open_regular_file(&output)
                .map_err(|_| environment("cannot read a compiled dependency"))?;
            if len > u64::from(run.spec.fsize_cap_mb) * MIB {
                return Err(environment("cannot read a compiled dependency"));
            }
            let mut hasher = blake3::Hasher::new();
            hasher
                .update_reader((&mut input).take(len.saturating_add(1)))
                .map_err(|_| environment("cannot read a compiled dependency"))?;
            if hasher.count() != len {
                return Err(environment("a compiled dependency changed length"));
            }
            let hash = hasher.finalize();
            if kind == FileKind::Olean && hash != build.expected {
                return Err(environment(
                    "a compiled dependency differs from the expected module",
                ));
            }
            let mut store_file = || -> Result<_, StoreError> {
                std::io::Seek::rewind(&mut input)?;
                self.store.get_or_put_reader(hash, len, &mut input)
            };
            let put = match store_file() {
                Err(StoreError::CapacityExceeded { .. }) if self.evict_idle_base_views() => {
                    let _ = self.store.shrink_to(0);
                    store_file()
                }
                other => other,
            };
            drop(input);
            // 下一次运行要求暂存目录为空。
            fs::remove_file(&output)
                .map_err(|_| environment("cannot clean up a compiled dependency"))?;
            let file = put.map_err(|error| {
                let class = match error {
                    StoreError::CapacityExceeded { .. } => FailureClass::ResourceLimit,
                    _ => FailureClass::Environment,
                };
                infra_fault(class, "cannot store a compiled dependency")
            })?;
            files.push(ResolvedFile {
                kind,
                target: format!("{relative}{}", kind.extension()),
                file,
            });
        }
        if files
            .first()
            .is_none_or(|file| file.kind != FileKind::Olean)
        {
            return Err(environment("a dependency produced no olean"));
        }
        if dag {
            return Ok(files);
        }
        let mut builds = self.builds.lock().unwrap_or_else(PoisonError::into_inner);
        if builds.len() >= MAX_REMEMBERED_BUILDS {
            builds.clear();
        }
        builds.insert(
            key,
            files
                .iter()
                .map(|file| (file.kind, file.file.hash()))
                .collect(),
        );
        Ok(files)
    }

    /// 编译过且整组文件仍在 CAS 中时直接复用。
    fn remembered(&self, key: &(String, Hash), relative: &str) -> Option<Vec<ResolvedFile>> {
        let kinds = self
            .builds
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(key)?
            .clone();
        kinds
            .into_iter()
            .map(|(kind, hash)| {
                Some(ResolvedFile {
                    kind,
                    target: format!("{relative}{}", kind.extension()),
                    file: self.store.get(&hash)?,
                })
            })
            .collect()
    }
}
