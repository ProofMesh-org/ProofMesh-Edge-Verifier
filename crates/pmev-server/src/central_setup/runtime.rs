use super::prepare::prepare;
use super::{CentralSetup, DagReview, LOG_TARGET};
use crate::http_util::stopped;
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::watch;

/// Prepare exactly the DAG environment synchronously before accepting work. Remove it
/// from the normal asynchronous pass to avoid duplicate kernels or clearing live files.
pub(crate) async fn prepare_dag(
    setup: &mut CentralSetup,
    id: &str,
    stop: Arc<AtomicBool>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<DagReview, String> {
    let environment = setup
        .config
        .remove(id)
        .ok_or("DAG central environment missing")?;
    let trust = setup
        .packs
        .as_ref()
        .ok_or("DAG pack trust missing")?
        .trust_store();
    let toolchain = setup
        .edge
        .environments
        .get(id)
        .ok_or("DAG edge environment missing")?
        .toolchain
        .clone();
    let name = hex::encode(&Sha256::digest(id.as_bytes())[..8]);
    let directory = setup.state_dir.join("central").join(name);
    let metrics = setup.metrics.clone();
    let owned = id.to_owned();
    let work = {
        let stop = stop.clone();
        tokio::task::spawn_blocking(move || {
            prepare(
                &owned,
                &environment,
                &toolchain,
                &trust,
                &directory,
                metrics,
                &stop,
                true,
            )
        })
    };
    let prepared = tokio::select! {
        result = work => result.map_err(|_| "DAG preparation aborted")??,
        () = stopped(&mut shutdown) => {
            stop.store(true, Ordering::Relaxed);
            return Err("server stopped during DAG preparation".into());
        }
    };
    let dag = prepared.dag.ok_or("DAG compiler and reviewer missing")?;
    setup
        .central
        .attach(id, prepared.kernels)
        .map_err(|error| error.to_string())?;
    setup.canaries.attach(id, Box::new(prepared.canary));
    Ok(dag)
}

/// Attach one environment after the other while the server already listens, then wait for
/// shutdown. An environment that fails stays without a review: its jobs wait unsigned.
pub async fn run(setup: CentralSetup, shutdown: watch::Receiver<bool>) {
    run_with_stop(setup, shutdown, Arc::new(AtomicBool::new(false))).await;
}

pub(crate) async fn run_with_stop(
    setup: CentralSetup,
    mut shutdown: watch::Receiver<bool>,
    stop: Arc<AtomicBool>,
) {
    let work = {
        let stop = stop.clone();
        tokio::task::spawn_blocking(move || attach_all(&setup, &stop))
    };
    stopped(&mut shutdown).await;
    stop.store(true, Ordering::Relaxed);
    if work.await.is_err() {
        tracing::error!(target: LOG_TARGET, "the setup of the central review ended abnormally");
    }
}

fn attach_all(setup: &CentralSetup, stop: &Arc<AtomicBool>) {
    for (id, environment) in &setup.config {
        if stop.load(Ordering::Relaxed) {
            return;
        }
        // Both were checked by `read_config`.
        let trust = setup
            .packs
            .as_ref()
            .map(|packs| packs.trust_store())
            .or_else(|| setup.edge.pack_trust.clone());
        let (Some(offered), Some(trust)) = (setup.edge.environments.get(id), trust) else {
            continue;
        };
        let name = hex::encode(&Sha256::digest(id.as_bytes())[..8]);
        let directory = setup.state_dir.join("central").join(name);
        let prepared = prepare(
            id,
            environment,
            &offered.toolchain,
            &trust,
            &directory,
            setup.metrics.clone(),
            stop,
            false,
        );
        let attached = prepared.and_then(|prepared| {
            setup
                .central
                .attach(id, prepared.kernels)
                .map_err(|error| error.to_string())?;
            setup.canaries.attach(id, Box::new(prepared.canary));
            Ok(())
        });
        match attached {
            Ok(()) => {
                tracing::info!(target: LOG_TARGET, environment = %id, "central review is ready")
            }
            Err(_) if stop.load(Ordering::Relaxed) => return,
            Err(error) => tracing::error!(target: LOG_TARGET,
                environment = %id,
                %error,
                "no central review; delivered proofs wait and nothing is signed as passed"
            ),
        }
    }
}
