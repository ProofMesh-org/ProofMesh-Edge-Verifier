//! Assembles the server: one store, all listeners and the periodic tasks.
//!
//! To add a listener, build its `Router` in [`start`] and call `Server::listen`.

mod maintenance;
mod startup;

pub use startup::start;

use crate::config::{ConfigError, ConnectionLimits, LaneConfig};
use crate::edge_api::{self, EdgeSetupError};
use crate::http_util::serve;
use axum::Router;
use pmev_arbiter::receipt_signer::{ReceiptKey, ReceiptSigner, SignerError};
use pmev_store::Store;
use std::fmt;
use std::net::SocketAddr;
use std::path::Path;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinSet;

const LOG_TARGET: &str = module_path!();

#[derive(Debug)]
pub enum StartError {
    Config(ConfigError),
    Store(pmev_store::StoreError),
    Signer(String, SignerError),
    Bind(String, std::io::Error),
    Edge(EdgeSetupError),
    Dag(String),
    Callback,
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(error) => write!(f, "configuration: {error}"),
            Self::Store(error) => write!(f, "store: {error}"),
            Self::Signer(lane, error) => write!(f, "receipt keys of lane {lane}: {error}"),
            Self::Bind(name, error) => write!(f, "cannot listen for {name}: {error}"),
            Self::Edge(error) => write!(f, "edge listener: {error}"),
            Self::Dag(error) => write!(f, "DAG setup: {error}"),
            Self::Callback => f.write_str("cannot set up the Host callback client"),
        }
    }
}

impl std::error::Error for StartError {}

/// A task ended although nobody asked for shutdown.
#[derive(Debug)]
pub struct TaskStopped;

impl fmt::Display for TaskStopped {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a server task stopped unexpectedly")
    }
}

impl std::error::Error for TaskStopped {}

pub struct Server {
    /// Bound addresses by listener name: the lane ids, and `admin`.
    pub addresses: Vec<(String, SocketAddr)>,
    pub store: Store,
    tasks: JoinSet<()>,
    shutdown: watch::Receiver<bool>,
}

impl Server {
    async fn listen(
        &mut self,
        name: &str,
        address: SocketAddr,
        app: Router,
        limits: ConnectionLimits,
    ) -> Result<(), StartError> {
        let bind_error = |error| StartError::Bind(name.to_owned(), error);
        let listener = TcpListener::bind(address).await.map_err(bind_error)?;
        let address = listener.local_addr().map_err(bind_error)?;
        tracing::info!(listener = name, %address, "listening");
        self.addresses.push((name.to_owned(), address));
        self.tasks
            .spawn(serve(listener, app, limits, self.shutdown.clone()));
        Ok(())
    }

    pub fn address(&self, name: &str) -> Option<SocketAddr> {
        self.addresses
            .iter()
            .find(|(listener, _)| listener == name)
            .map(|(_, address)| *address)
    }

    /// Wait until shutdown was requested and all tasks have finished.
    pub async fn wait(mut self) -> Result<(), TaskStopped> {
        while let Some(ended) = self.tasks.join_next().await {
            if ended.is_err() || !*self.shutdown.borrow() {
                self.tasks.shutdown().await;
                return Err(TaskStopped);
            }
        }
        Ok(())
    }
}

/// Signer of one lane. Each lane has its own keys and directory.
pub fn lane_signer(state_dir: &Path, lane: &LaneConfig) -> Result<ReceiptSigner, SignerError> {
    let keys = &lane.receipt_keys;
    let retired = keys
        .retired
        .iter()
        .map(|(key, kid)| ReceiptKey::new(key.expose(), kid.clone()))
        .collect::<Result<_, _>>()?;
    ReceiptSigner::new(
        &state_dir.join("lanes").join(&lane.id),
        ReceiptKey::new(keys.active.expose(), keys.kid.clone())?,
        retired,
    )
}

// Invalidate conservatively on deployment changes, including a toolchain
// replacement under an unchanged environment ID. Never hash signed URLs.
pub(crate) fn resource_runtime(
    environments: &std::collections::BTreeMap<String, edge_api::EdgeEnvironment>,
) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut digest = Sha256::new();
    for (name, env) in environments {
        for field in [name, &env.toolchain] {
            digest.update((field.len() as u64).to_be_bytes());
            digest.update(field);
        }
        for packs in [&env.base_packs, &env.extension_packs] {
            digest.update((packs.len() as u64).to_be_bytes());
            for pack in packs {
                digest.update((pack.bao_root.len() as u64).to_be_bytes());
                digest.update(&pack.bao_root);
            }
        }
    }
    digest.finalize().into()
}
