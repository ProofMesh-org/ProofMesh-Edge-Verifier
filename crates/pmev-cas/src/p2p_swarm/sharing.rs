use std::collections::HashSet;
use std::sync::atomic::Ordering;

use pmev_contract::edge_v2::{NatType, P2pStatus};

use super::{lock, Swarm, SwarmStats, UploadPolicy};
use crate::local_store::StoreError;
use crate::packfile::TrustStore;

impl Swarm {
    /// 运行中调整限额，设为 0 时正在进行的上传立即中止。
    pub fn set_upload_policy(&self, policy: UploadPolicy) {
        *lock(&self.shared.policy) = policy;
        self.shared.limiter.set_ceiling(policy.limit());
    }

    /// 供心跳上报的状态。只下载时不公开节点标识与监听端口。
    pub fn status(&self) -> P2pStatus {
        let policy = *lock(&self.shared.policy);
        let limit = policy.limit();
        let listen_port = (limit > 0)
            .then(|| {
                let addrs = self.local_addrs();
                let preferred = match policy.nat_type {
                    NatType::PublicV6 => addrs.iter().find(|a| a.is_ipv6()),
                    NatType::PublicV4 | NatType::Cone => addrs.iter().find(|a| a.is_ipv4()),
                    NatType::Symmetric => None,
                };
                preferred.or_else(|| addrs.first()).map(|a| a.port())
            })
            .flatten();
        P2pStatus {
            iroh_node_id: (limit > 0).then(|| self.node_id()),
            listen_port,
            nat_type: policy.nat_type,
            uplink_kbps: policy.uplink_kbps,
            // 上限 2 MB/s，窄化不会截断。
            upload_limit_kbps: (limit * 8 / 1000) as u32,
        }
    }

    pub fn stats(&self) -> SwarmStats {
        let counters = &self.shared.counters;
        SwarmStats {
            uploaded_bytes: counters.uploaded.load(Ordering::Relaxed),
            downloaded_bytes: counters.downloaded.load(Ordering::Relaxed),
            poisoned: counters.poisoned.load(Ordering::Relaxed),
        }
    }

    /// 重建可分享列表，返回包数。启动后、装完包后和信任根轮转后都要调用。
    ///
    /// 只收录清单在 `trust` 下验签通过且本机存有整包的对象，首次收录时重算整包哈希，
    /// 因此可能阻塞较久。
    pub fn refresh_shared(&self, trust: &TrustStore) -> Result<usize, StoreError> {
        let store = &self.shared.store;
        let known = lock(&self.shared.offered).clone();
        let mut offered = HashSet::new();
        for root in store.cached_pack_roots() {
            if store.is_private_pack(&root) {
                continue;
            }
            let Some(signed) = store.cached_manifest(&root) else {
                continue;
            };
            let Ok(manifest) = trust.open_manifest(&signed) else {
                continue;
            };
            if manifest.lcas_root != root {
                continue;
            }
            let complete = store
                .peek(&root)
                .is_some_and(|pack| pack.len() == manifest.lcas_len);
            if complete && (known.contains(&root) || store.scrub(&root)?) {
                offered.insert(root);
            }
        }
        let count = offered.len();
        *lock(&self.shared.offered) = offered;
        Ok(count)
    }
}
