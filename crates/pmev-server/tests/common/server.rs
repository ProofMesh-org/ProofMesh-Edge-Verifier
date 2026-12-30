use super::Host;
use pmev_server::app::{self, Server};
use pmev_server::config::ServerConfig;
use pmev_store::Store;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;
use tokio::sync::watch;

pub const SUBMIT: &str = "e2e-submit-token-0123456789abcdef-01";
pub const RECEIPT: &str = "e2e-receipt-key-0123456789abcdef-001";
pub const AX_SUBMIT: &str = "e2e-ax-submit-token-0123456789abcdef";
pub const AX_RECEIPT: &str = "e2e-ax-receipt-key-0123456789abcdef0";
pub const CALLBACK: &str = "e2e-callback-token-0123456789abcdef0";
pub const ADMIN: &str = "e2e-admin-token-0123456789abcdef-001";
pub const SECRETS: [&str; 6] = [SUBMIT, RECEIPT, AX_SUBMIT, AX_RECEIPT, CALLBACK, ADMIN];

pub type Vars = BTreeMap<String, String>;

/// Two lanes and the admin port, all on free loopback ports.
pub fn vars(state: &Path) -> Vars {
    [
        ("PM_VERIFY_STATE", state.to_str().unwrap()),
        ("PM_VERIFY_BIND", "127.0.0.1:0"),
        ("PM_VERIFY_ENVIRONMENT", "env-v1"),
        ("PM_VERIFY_SUBMIT_TOKEN", SUBMIT),
        ("PM_VERIFY_RECEIPT_KEY", RECEIPT),
        ("PM_VERIFY_RECEIPT_KEY_ID", "k1"),
        ("PM_VERIFY_LANES", "AXIOMS"),
        ("PM_VERIFY_AXIOMS_BIND", "127.0.0.1:0"),
        ("PM_VERIFY_AXIOMS_ENVIRONMENT", "env-ax"),
        ("PM_VERIFY_AXIOMS_SUBMIT_TOKEN", AX_SUBMIT),
        ("PM_VERIFY_AXIOMS_RECEIPT_KEY", AX_RECEIPT),
        ("PM_VERIFY_AXIOMS_WORKER_ID", "axioms-worker"),
        ("PM_VERIFY_ADMIN_BIND", "127.0.0.1:0"),
        ("PM_VERIFY_ADMIN_TOKEN", ADMIN),
    ]
    .map(|(key, value)| (key.to_owned(), value.to_owned()))
    .into()
}

pub fn config(vars: &Vars) -> ServerConfig {
    ServerConfig::load(&|name| Ok(vars.get(name).cloned())).unwrap()
}

pub struct Running {
    pub server: Server,
    stop: watch::Sender<bool>,
}

impl Running {
    pub async fn start(config: ServerConfig) -> Self {
        let (stop, shutdown) = watch::channel(false);
        let server = app::start(config, shutdown).await.unwrap();
        Self { server, stop }
    }

    pub fn address(&self, name: &str) -> SocketAddr {
        self.server.address(name).unwrap()
    }

    pub fn host(&self, lane: &str) -> Host {
        let token = if lane == "L1" { SUBMIT } else { AX_SUBMIT };
        Host::new(self.address(lane), token)
    }

    pub fn store(&self) -> &Store {
        &self.server.store
    }

    pub fn request_stop(&self) {
        self.stop.send(true).unwrap();
    }

    pub async fn stop(self) {
        self.request_stop();
        self.wait().await;
    }

    pub async fn wait(self) {
        tokio::time::timeout(Duration::from_secs(20), self.server.wait())
            .await
            .expect("shutdown takes too long")
            .unwrap();
    }
}
