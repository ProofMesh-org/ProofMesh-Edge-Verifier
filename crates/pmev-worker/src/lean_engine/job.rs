//! 向领单循环提供能力、信任根同步、预热、准备及执行接口。

use std::collections::BTreeSet;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, PoisonError};

use pmev_cas::local_store::{LocalStore, StoreError};
use pmev_cas::packfile::{FileKind, PackError};
use pmev_cas::r2_fetcher::{is_presigned_pack, FetchError, FetchErrorKind};
use pmev_contract::edge_v2::{ClaimAssignment, DeclineReason, DeliveryMode, P2pStatus, PackRef};
use pmev_contract::pm_v1::DRAFT_CAPABILITY;
use pmev_sandbox::outcome::SandboxError;

use super::{DagJob, LeanEngine, PreparedJob, SourceBuild, DAG_MODULE, FORMAL_CAPABILITIES};
use crate::log;
use crate::loop_runner::{JobControl, JobEngine, PrewarmOutcome, Submission};

impl JobEngine for LeanEngine {
    type Prepared = PreparedJob;

    fn ready_for_claim(&self) -> bool {
        self.sandbox.ready_for_claim()
    }

    fn capabilities(&self) -> BTreeSet<String> {
        if self.toolchains.is_empty() {
            return BTreeSet::new();
        }
        let formal = self.exporter.as_ref().map(|_| FORMAL_CAPABILITIES);
        formal
            .into_iter()
            .flatten()
            .chain([DRAFT_CAPABILITY])
            .map(Into::into)
            .collect()
    }

    fn toolchains(&self) -> BTreeSet<String> {
        self.toolchains.keys().cloned().collect()
    }

    fn p2p_status(&self) -> P2pStatus {
        self.p2p.status()
    }

    fn trust_root_version(&self) -> Option<u64> {
        self.trust_snapshot.as_ref().map(|snapshot| {
            snapshot
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .root()
                .version()
        })
    }

    fn sync_trust_root(
        &self,
        min_version: u64,
        announced_base_url: Option<&str>,
        cancel: &Arc<AtomicBool>,
    ) -> Result<u64, String> {
        let Some(ledger) = &self.trust else {
            return Err("no pack_trust_root configured".to_owned());
        };
        if let Some(current) = self.trust_root_version() {
            if current >= min_version {
                return Ok(current);
            }
        }
        let mut candidates: Vec<&str> = Vec::with_capacity(2);
        if let Some(configured) = self.trust_root_base_url.as_deref() {
            candidates.push(configured);
        }
        if let Some(announced) = announced_base_url {
            if !candidates.contains(&announced) {
                candidates.push(announced);
            }
        }
        if candidates.is_empty() {
            return Err("no trust_root_base_url configured or announced".to_owned());
        }
        let fetcher = self.fetcher.with_cancel(Arc::clone(cancel));
        let mut guard = ledger.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.version() >= min_version {
            return Ok(guard.version());
        }
        let mut last_error: Option<String> = None;
        for base_url in candidates {
            let before = guard.version();
            let result = fetcher.rotate_ledger(base_url, min_version, &mut guard);
            if guard.version() > before {
                let updated = guard.store().clone();
                let new_version = updated.root().version();
                if let Some(snapshot) = &self.trust_snapshot {
                    *snapshot.lock().unwrap_or_else(PoisonError::into_inner) = updated.clone();
                }
                self.purge_stale_base_views(new_version);
                self.p2p.refresh_shared(updated);
            }
            match result {
                Ok(version) if version >= min_version => return Ok(version),
                Ok(version) => {
                    last_error = Some(format!(
                        "trust root reached v{version}, still below required v{min_version}"
                    ));
                }
                Err(error) => {
                    last_error = Some(error.to_string());
                }
            }
        }
        if guard.version() >= min_version {
            Ok(guard.version())
        } else {
            Err(last_error.unwrap_or_else(|| "trust root rotation failed".to_owned()))
        }
    }

    fn prewarm_pack(&self, pack: &PackRef, cancel: &Arc<AtomicBool>) -> PrewarmOutcome {
        // V1 私有依赖只随具体租约下发。没有租约时不缓存或消费短效授权。
        if is_presigned_pack(pack) {
            return PrewarmOutcome::Skipped;
        }
        if cancel.load(Ordering::SeqCst) {
            return PrewarmOutcome::Cancelled;
        }
        let Some(trust) = self.trust_store_snapshot() else {
            return PrewarmOutcome::Skipped;
        };
        let toolchains: Vec<String> = self.toolchains.keys().cloned().collect();
        if toolchains.is_empty() {
            return PrewarmOutcome::Skipped;
        }
        let base_fetcher = self.fetcher.for_preparation(Arc::clone(cancel));
        if toolchains
            .iter()
            .any(|tc| base_fetcher.is_whole_pack_cached(pack, tc, &trust, &self.store))
        {
            return PrewarmOutcome::AlreadyCached;
        }
        if cancel.load(Ordering::SeqCst) {
            return PrewarmOutcome::Cancelled;
        }
        for tc in &toolchains {
            match self.install_whole_pack_with_reclaim(&base_fetcher, pack, tc, &trust) {
                Ok(_) => {
                    if self.p2p.is_enabled() {
                        if let Some(latest) = self.trust_store_snapshot() {
                            self.p2p.refresh_shared(latest);
                        }
                    }
                    return PrewarmOutcome::Downloaded;
                }
                Err(FetchError::Cancelled) => return PrewarmOutcome::Cancelled,
                Err(FetchError::Store(StoreError::CapacityExceeded { .. })) => {
                    return PrewarmOutcome::CapacityExceeded;
                }
                Err(FetchError::Pack(PackError::Mismatch("toolchain"))) => continue,
                Err(FetchError::Pack(PackError::LimitExceeded("unpack workspace"))) => {
                    return PrewarmOutcome::TransientError;
                }
                Err(error) if error.kind() == FetchErrorKind::Network => {
                    return PrewarmOutcome::TransientError;
                }
                Err(error) if error.kind() == FetchErrorKind::StorageFull => {
                    return PrewarmOutcome::CapacityExceeded;
                }
                Err(_) => return PrewarmOutcome::Skipped,
            }
        }
        PrewarmOutcome::Skipped
    }

    fn prepare(
        &self,
        job: &ClaimAssignment,
        control: &JobControl,
    ) -> Result<PreparedJob, DeclineReason> {
        let spec = &job.execution_spec;
        let lease = &job.lease.lease_id;
        let Some(toolchain) = self.toolchains.get(&spec.toolchain) else {
            log!("{lease}: toolchain {} is not installed", spec.toolchain);
            return Err(DeclineReason::UnsupportedEnvironment);
        };
        // 只交回执要在本机复核凭证，尚未实现。
        if spec.delivery_mode == DeliveryMode::QuorumReceipt {
            log!("{lease}: quorum receipts are not supported");
            return Err(DeclineReason::UnsupportedEnvironment);
        }
        let invalid_source = || {
            log!("{lease}: a source in the assignment cannot be decoded");
            DeclineReason::UnsupportedEnvironment
        };
        let source = Self::decode_source(&job.target_payload.assembled_lean_source_zst_b64)
            .ok_or_else(invalid_source)?;
        let mut dag = if spec.capability == DAG_MODULE {
            if self.exporter.is_none() {
                return Err(DeclineReason::UnsupportedEnvironment);
            }
            Some(DagJob::new(job).ok_or_else(invalid_source)?)
        } else {
            None
        };
        let builds = job
            .dependency_plan
            .compile_from_source_modules
            .iter()
            .map(|module| SourceBuild::prepare(module, dag.as_mut()).ok_or_else(invalid_source))
            .collect::<Result<Vec<_>, _>>()?;
        if let Some(dag) = &mut dag {
            dag.check_target(&source).ok_or_else(invalid_source)?;
        }
        let (base_view, files) = self
            .fetch_overlay(&job.dependency_plan, &spec.toolchain, control)
            .map_err(|failure| {
                if let FetchFailure::Fetch(error) = &failure {
                    if error.is_presigned_access_denied() {
                        log!("{lease}: dependency grant refused, waiting for a fresh claim");
                    } else {
                        log!("{lease}: dependencies unavailable: {:?}", error.kind());
                    }
                } else {
                    log!("{lease}: dependencies unavailable: {failure}");
                }
                failure.reason()
            })?;
        if dag
            .as_ref()
            .is_some_and(|dag| !dag.imports_available(toolchain, base_view.as_deref()))
        {
            log!("{lease}: DAG import absent from the toolchain and signed base");
            return Err(DeclineReason::DependencyUnavailable);
        }
        if let Some(base) = &base_view {
            for module in builds
                .iter()
                .map(|build| &build.module)
                .chain(dag.iter().map(|job| &job.target))
            {
                let relative = module.replace('.', "/");
                for kind in FileKind::ALL {
                    let target = format!("{relative}{}", kind.extension()).to_ascii_lowercase();
                    if base.file_hashes.contains_key(&target) {
                        log!("{lease}: source module {module} conflicts with immutable base pack");
                        return Err(DeclineReason::UnsupportedEnvironment);
                    }
                }
            }
        }
        let workspace = self.assemble(lease, &files).map_err(|error| {
            log!("{lease}: cannot assemble the workspace: {error}");
            match error {
                SandboxError::Io { source, .. } if source.kind() == io::ErrorKind::StorageFull => {
                    DeclineReason::InsufficientDisk
                }
                _ => DeclineReason::DependencyUnavailable,
            }
        })?;
        Ok(PreparedJob {
            workspace,
            files,
            base_view,
            builds,
            dag,
            source,
        })
    }

    fn execute(
        &self,
        prepared: PreparedJob,
        job: &ClaimAssignment,
        control: &JobControl,
    ) -> Submission {
        let (Ok(submission) | Err(submission)) = self.execute_inner(prepared, job, control);
        submission
    }

    fn store(&self) -> Option<&LocalStore> {
        Some(&self.store)
    }
}

#[derive(Debug, thiserror::Error)]
pub(super) enum FetchFailure {
    #[error("no pack trust root is configured")]
    NoTrustRoot,
    #[error("the dependency plan contradicts itself")]
    Conflict,
    #[error(transparent)]
    Fetch(#[from] FetchError),
}

impl FetchFailure {
    fn reason(&self) -> DeclineReason {
        match self {
            Self::NoTrustRoot => DeclineReason::UnsupportedEnvironment,
            Self::Fetch(FetchError::Pack(PackError::LimitExceeded(_))) => {
                DeclineReason::InsufficientMemory
            }
            Self::Fetch(error) if error.kind() == FetchErrorKind::StorageFull => {
                DeclineReason::InsufficientDisk
            }
            _ => DeclineReason::DependencyUnavailable,
        }
    }
}
