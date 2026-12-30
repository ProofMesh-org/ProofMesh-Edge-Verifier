use super::config::manifests;
use super::{CentralEnvironment, DagReview, PreparedEnvironment, LOG_TARGET};
use crate::canary_checker::{CanaryCheckerLimits, CenterCanaryChecker};
use crate::central_review::{alert, CentralKernels};
use crate::dag_driver::{
    ArbiterDagClosureReviewer, ArbiterDagClosureReviewerConfig, SandboxDagCompiler,
};
use crate::metrics::Metrics;
use crate::statement_compiler::{
    CenterCompiler, CompilerLimits, LeanInstall, LeanInstallConfig, LibraryRoot,
};
use pmev_arbiter::final_review::{FinalReviewer, ReviewerConfig};
use pmev_arbiter::kernel_pool::{
    BaseInventory, BaseRoot, KernelConfig, KernelPool, PoolLimits, PoolStatus, Staging,
};
use pmev_arbiter::official_replay::{ReplayConfig, ReplayPool};
use pmev_cas::packfile::TrustStore;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

const READY_POLL: Duration = Duration::from_secs(1);
/// Finished jobs waiting for a review thread. The rest waits in the store.
const REVIEW_QUEUE: usize = 64;

/// Returns once the pool serves. A pool that fails to start keeps trying by itself.
fn await_pool(
    name: &str,
    environment: &str,
    ready: impl Fn(Duration) -> bool,
    status: impl Fn() -> PoolStatus,
    stop: &AtomicBool,
    required_within: Option<Duration>,
) -> Result<(), String> {
    let started = std::time::Instant::now();
    let mut reported = None;
    while !ready(READY_POLL) {
        if stop.load(Ordering::Relaxed) {
            return Err("the server is stopping".into());
        }
        let error = status().last_error;
        if required_within.is_some_and(|limit| error.is_some() || started.elapsed() >= limit) {
            return Err(format!("required {name} pool failed to become ready"));
        }
        if error.is_some() && error != reported {
            tracing::error!(target: LOG_TARGET,
                environment,
                kernel = name,
                ?error,
                "a central kernel does not start"
            );
            reported = error;
        }
    }
    Ok(())
}

/// Reads the whole base several times and starts the kernels.
#[allow(clippy::too_many_arguments)]
pub(super) fn prepare(
    id: &str,
    environment: &CentralEnvironment,
    toolchain: &str,
    trust: &TrustStore,
    directory: &Path,
    metrics: Arc<Metrics>,
    stop: &Arc<AtomicBool>,
    dag_enabled: bool,
) -> Result<PreparedEnvironment, String> {
    let resources = &environment.resources;
    let mut library = Vec::new();
    let mut base = Vec::new();
    for root in &environment.library {
        let packs = manifests(root, toolchain, trust)?;
        base.push(BaseRoot {
            dir: root.dir.clone(),
            packs: packs.clone(),
        });
        library.push(LibraryRoot {
            dir: root.dir.clone(),
            packs,
        });
    }
    let install = LeanInstallConfig {
        toolchain: toolchain.to_owned(),
        root: environment.lean.clone(),
        native: environment.native.clone(),
        exporter: environment.exporter.program.clone(),
        exporter_sha256: environment.exporter.sha256.clone(),
        library,
    };
    let install = Arc::new(LeanInstall::verify(install, stop).map_err(|error| error.to_string())?);
    let compiler_limits = CompilerLimits {
        memory_bytes: resources.compiler_memory_mb << 20,
        parallel: resources.effective_compiler_parallel(),
        ..CompilerLimits::default()
    };
    let compiler = CenterCompiler::start(
        BTreeMap::from([(id.to_owned(), install.clone())]),
        &directory.join("compiler"),
        compiler_limits.clone(),
        stop.clone(),
    )?;
    let canary = CenterCanaryChecker::start(
        install.clone(),
        &directory.join("canary"),
        CanaryCheckerLimits {
            memory_bytes: resources.compiler_memory_mb << 20,
            wall_timeout: Duration::from_secs(resources.check_secs).min(Duration::from_secs(180)),
            ..CanaryCheckerLimits::default()
        },
        stop.clone(),
    )?
    .with_compile_gate(compiler.compile_gate());

    let samples = directory.join("disagreements");
    std::fs::create_dir_all(&samples).map_err(|error| format!("sample directory: {error}"))?;
    let staging = Staging::open(&directory.join("staging"))
        .map_err(|error| format!("staging directory: {error}"))?;
    let base =
        Arc::new(BaseInventory::new(toolchain, base).map_err(|error| format!("base: {error}"))?);
    let base_limits = PoolLimits {
        workers: resources.effective_replay_workers(),
        max_waiting: REVIEW_QUEUE,
        queue_timeout: Duration::from_secs(resources.check_secs),
        startup_timeout: Duration::from_secs(resources.startup_secs),
        check_timeout: Duration::from_secs(resources.check_secs),
        ping_interval: Duration::from_secs(60),
        ping_timeout: Duration::from_secs(30),
        memory_limit_bytes: resources.kernel_memory_mb << 20,
        recycle_memory_bytes: resources.effective_recycle_memory_bytes(),
        recycle_growth_bytes: resources.effective_recycle_growth_bytes(),
        backoff_min: Duration::from_secs(1),
        backoff_max: Duration::from_secs(300),
    };
    let sieve = match &environment.sieve {
        Some(program) => {
            let mut sieve_limits = base_limits.clone();
            sieve_limits.workers = resources.effective_sieve_workers();
            let config = KernelConfig {
                program: program.program.clone(),
                program_sha256: program.sha256.clone(),
                preload: environment.preload.clone(),
                threads: resources.kernel_threads,
                limits: sieve_limits,
            };
            let pool = KernelPool::start(config, base.clone(), staging.clone())
                .map_err(|error| format!("sieve: {error}"))?;
            Some(Arc::new(pool))
        }
        None => {
            tracing::warn!(target: LOG_TARGET,
                environment = %id,
                proofs_per_process = resources.proofs_per_process.get(),
                "central review starting in official-only mode without secondary kernel (D46); \
                 official kproof-replay, guard, and statement lock remain enforced"
            );
            None
        }
    };
    let official = ReplayConfig {
        program: environment.replay.program.clone(),
        program_sha256: environment.replay.sha256.clone(),
        toolchain: environment.lean.clone(),
        preload: environment.preload.clone(),
        proofs_per_process: resources.proofs_per_process,
        limits: base_limits,
    };
    let official = Arc::new(
        ReplayPool::start(official, base, &staging)
            .map_err(|error| format!("official replay: {error}"))?,
    );
    // Ordinary lanes can wait in the background. DAG opt-in must prove that all
    // configured kernels are ready within the configured startup budget.
    let required_within = dag_enabled.then(|| Duration::from_secs(resources.startup_secs));
    if let Some(sieve_pool) = &sieve {
        await_pool(
            "sieve",
            id,
            |time| sieve_pool.wait_ready(time),
            || sieve_pool.status(),
            stop,
            required_within,
        )?;
    }
    await_pool(
        "official",
        id,
        |time| official.wait_ready(time),
        || official.status(),
        stop,
        required_within,
    )?;
    let dag = if dag_enabled {
        let dag_compiler = Arc::new(
            SandboxDagCompiler::start(
                BTreeMap::from([(id.to_owned(), install)]),
                &directory.join("dag-compiler"),
                compiler_limits,
                stop.clone(),
            )?
            .with_compile_gate(compiler.compile_gate()),
        );
        let reviewer = ArbiterDagClosureReviewer::with_optional_secondary(
            ArbiterDagClosureReviewerConfig::new(id, directory.join("dag-disagreements")),
            dag_compiler.clone(),
            sieve.clone(),
            official.clone(),
            staging.clone(),
            metrics.clone(),
        );
        Some(DagReview {
            compiler: dag_compiler,
            reviewer: Arc::new(reviewer),
        })
    } else {
        None
    };

    let reviewer = FinalReviewer::with_optional_secondary(
        ReviewerConfig {
            environment_id: id.to_owned(),
            samples,
        },
        Arc::new(compiler),
        sieve.clone(),
        official.clone(),
        staging,
        alert(metrics),
    );
    Ok(PreparedEnvironment {
        kernels: CentralKernels {
            reviewer: Arc::new(reviewer),
            sieve,
            official,
            threads: resources.workers,
        },
        canary,
        dag,
    })
}
