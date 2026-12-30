//! 可选的 P2P 依赖分发封装（D37）。
//!
//! - 默认编译不启用 `p2p` feature，此时始终保持禁用（仅 HTTPS），零 iroh 依赖。
//! - 启用 `p2p` feature 时，仍受本机配置 `p2p.enabled` 控制（默认 `false`），中心不能远程开启。
//! - 开启后，启动时打印 D37 隐私提示，不记录任何对端或本机 IP 地址。
//! - `refresh_shared` 在后台合并执行，避免并发调用派生无界线程。

use std::fmt;
use std::sync::Arc;

use pmev_cas::local_store::LocalStore;
use pmev_cas::packfile::TrustStore;
use pmev_cas::r2_fetcher::RangeSource;
use pmev_contract::edge_v2::{NatType, P2pStatus, PackRef};

use crate::config::P2pConfig;
use crate::log;

/// 未开启 P2P 时的心跳上报状态（D37 §2）。
pub fn disabled_p2p_status() -> P2pStatus {
    P2pStatus {
        iroh_node_id: None,
        listen_port: None,
        nat_type: NatType::Symmetric,
        uplink_kbps: 0,
        upload_limit_kbps: 0,
    }
}

#[cfg(feature = "p2p")]
mod imp;

#[cfg(not(feature = "p2p"))]
mod imp {
    use super::*;

    pub struct WorkerP2p;

    impl WorkerP2p {
        pub fn disabled() -> Self {
            Self
        }

        pub fn start(config: &P2pConfig, _store: LocalStore) -> Result<Self, String> {
            if config.enabled {
                log!(
                    "p2p is enabled in config, but this binary was built without the `p2p` feature; staying disabled (HTTPS only)"
                );
            }
            Ok(Self)
        }

        pub fn is_enabled(&self) -> bool {
            false
        }

        pub fn keep_packs(&self) -> bool {
            false
        }

        pub fn status(&self) -> P2pStatus {
            disabled_p2p_status()
        }

        pub fn refresh_shared(&self, _trust: TrustStore) {}

        pub fn source_for(&self, _pack: &PackRef) -> Option<Arc<dyn RangeSource>> {
            None
        }

        pub fn shutdown(&self) {}
    }
}

pub use imp::WorkerP2p;

impl fmt::Debug for WorkerP2p {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let status = self.status();
        f.debug_struct("WorkerP2p")
            .field("enabled", &self.is_enabled())
            .field("upload_limit_kbps", &status.upload_limit_kbps)
            .finish()
    }
}

#[cfg(test)]
mod tests;
