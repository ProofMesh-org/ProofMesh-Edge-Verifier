use std::net::SocketAddr;
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use iroh::endpoint::{presets, QuicTransportConfig};
use iroh::{Endpoint, RelayMode};
use tokio::sync::Semaphore;

use super::upload::accept_loop;
use super::{
    Background, Counters, Limiter, Shared, Swarm, SwarmConfig, SwarmError, ALPN, MAX_INBOUND,
    MAX_UPLOADS, STREAMS_PER_CONNECTION,
};
use crate::local_store::LocalStore;

fn outbound_transport() -> QuicTransportConfig {
    QuicTransportConfig::builder()
        .max_concurrent_bidi_streams(0u32.into())
        .max_concurrent_uni_streams(0u32.into())
        .datagram_receive_buffer_size(None)
        .stream_receive_window((512u32 * 1024).into())
        .receive_window((1024u32 * 1024).into())
        .send_window(16 * 1024)
        .build()
}

fn inbound_transport() -> QuicTransportConfig {
    QuicTransportConfig::builder()
        .max_concurrent_bidi_streams((STREAMS_PER_CONNECTION as u32).into())
        .max_concurrent_uni_streams(0u32.into())
        .datagram_receive_buffer_size(None)
        .stream_receive_window(1024u32.into())
        .receive_window(4096u32.into())
        .send_window(256 * 1024)
        .build()
}

async fn bind(bind: Vec<SocketAddr>) -> Result<Endpoint, SwarmError> {
    // Minimal 只设置加密后端，没有中继和地址发现。
    let mut builder = Endpoint::builder(presets::Minimal)
        .alpns(vec![ALPN.to_vec()])
        .relay_mode(RelayMode::Disabled)
        .transport_config(outbound_transport());
    if !bind.is_empty() {
        builder = builder.clear_ip_transports();
    }
    for addr in bind {
        builder = builder
            .bind_addr(addr)
            .map_err(|error| SwarmError::Endpoint(error.to_string()))?;
    }
    builder
        .bind()
        .await
        .map_err(|error| SwarmError::Endpoint(error.to_string()))
}

impl Swarm {
    /// 启动节点。身份密钥每次随机生成，不落盘。
    ///
    /// 会短暂阻塞，但可以在异步上下文中调用。开始分享前还需调用 [`Self::refresh_shared`]。
    pub fn start(config: SwarmConfig, store: LocalStore) -> Result<Self, SwarmError> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(8)
            .thread_name("pmev-p2p")
            .enable_all()
            .build()?;
        let runtime = Background(Some(runtime));
        let handle = match &runtime.0 {
            Some(runtime) => runtime.handle().clone(),
            None => return Err(SwarmError::Timeout),
        };
        let (sender, receiver) = mpsc::channel();
        handle.spawn(async move {
            let _ = sender.send(bind(config.bind).await);
        });
        let endpoint = receiver
            .recv_timeout(Duration::from_secs(10))
            .map_err(|_| SwarmError::Timeout)??;
        let inbound = endpoint
            .create_server_config_builder(vec![ALPN.to_vec()])
            .set_transport_config(inbound_transport())
            .build();
        let shared = Arc::new(Shared {
            endpoint,
            inbound: Arc::new(inbound),
            store,
            allow_loopback: config.allow_loopback,
            policy: Mutex::new(config.upload),
            limiter: Limiter::new(config.upload.limit()),
            offered: Mutex::default(),
            uploads: Arc::new(Semaphore::new(MAX_UPLOADS)),
            connections: Arc::new(Semaphore::new(MAX_INBOUND)),
            inbound_ips: Mutex::default(),
            penalties: Mutex::default(),
            counters: Counters::default(),
        });
        handle.spawn(accept_loop(shared.clone()));
        Ok(Self {
            shared,
            handle,
            _runtime: runtime,
        })
    }

    /// 本节点标识，64 位小写十六进制。
    pub fn node_id(&self) -> String {
        self.shared.endpoint.id().to_string()
    }

    /// 实际监听的地址。监听全部网卡时 IP 部分为未指定地址，只有端口有意义。
    pub fn local_addrs(&self) -> Vec<SocketAddr> {
        self.shared.endpoint.bound_sockets()
    }
}
