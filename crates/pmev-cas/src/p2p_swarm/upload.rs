//! 入站连接配额、请求解析与分块上传。

use std::io::{Read, Seek, SeekFrom};
use std::net::IpAddr;
use std::ops::Range;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use blake3::Hash;
use iroh::endpoint::{Connection, Incoming, IncomingAddr, RecvStream, SendStream};
use tokio::sync::OwnedSemaphorePermit;
use tokio::task::JoinSet;
use tokio::time::{sleep_until, timeout, Instant};

use super::limiter::RttBaseline;
use super::{
    lock, patience, Shared, BLOCK_LEN, GROUP, GROUP_LEN, REQUEST_LEN, STATUS_BUSY,
    STATUS_NOT_FOUND, STATUS_OK, STATUS_REFUSED,
};

pub(super) const MAX_INBOUND_PER_IP: usize = 8;
/// 一条入站连接上被拒绝的请求超过此数就断开。
pub(super) const MAX_REJECTED: u32 = 8;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const INBOUND_IDLE: Duration = Duration::from_secs(30);

/// 一条入站连接占用的名额。
struct Inbound {
    shared: Arc<Shared>,
    ip: IpAddr,
    _permit: OwnedSemaphorePermit,
}

impl Inbound {
    fn admit(shared: &Arc<Shared>, ip: IpAddr) -> Option<Self> {
        let permit = shared.connections.clone().try_acquire_owned().ok()?;
        let mut ips = lock(&shared.inbound_ips);
        let count = ips.entry(ip).or_default();
        if *count >= MAX_INBOUND_PER_IP {
            return None;
        }
        *count += 1;
        drop(ips);
        Some(Self {
            shared: shared.clone(),
            ip,
            _permit: permit,
        })
    }
}

impl Drop for Inbound {
    fn drop(&mut self) {
        let mut ips = lock(&self.shared.inbound_ips);
        if let Some(count) = ips.get_mut(&self.ip) {
            *count -= 1;
            if *count == 0 {
                ips.remove(&self.ip);
            }
        }
    }
}

pub(super) async fn accept_loop(shared: Arc<Shared>) {
    while let Some(incoming) = shared.endpoint.accept().await {
        if shared.limiter.ceiling() == 0 {
            incoming.refuse();
            continue;
        }
        // 先确认对方确实在该地址上，避免被用来向第三方放大流量。
        if !incoming.remote_addr_validated() {
            let _ = incoming.retry();
            continue;
        }
        let slot = match incoming.remote_addr() {
            IncomingAddr::Ip(addr) => Inbound::admit(&shared, addr.ip().to_canonical()),
            _ => None,
        };
        match slot {
            Some(slot) => drop(tokio::spawn(serve_connection(slot, incoming))),
            None => incoming.refuse(),
        }
    }
}

async fn serve_connection(slot: Inbound, incoming: Incoming) {
    let Ok(accepting) = incoming.accept_with(slot.shared.inbound.clone()) else {
        return;
    };
    let Ok(Ok(connection)) = timeout(HANDSHAKE_TIMEOUT, accepting).await else {
        return;
    };
    let baseline = Arc::new(Mutex::new(RttBaseline::new()));
    let mut requests = JoinSet::new();
    let mut rejected = 0;
    let mut active = Instant::now();
    while rejected <= MAX_REJECTED {
        tokio::select! {
            stream = connection.accept_bi() => {
                let Ok((send, recv)) = stream else { break };
                let shared = slot.shared.clone();
                let baseline = baseline.clone();
                let connection = connection.clone();
                requests.spawn(async move {
                    serve_request(&shared, &connection, &baseline, send, recv).await
                });
            }
            Some(served) = requests.join_next() => {
                active = Instant::now();
                if !matches!(served, Ok(true)) {
                    rejected += 1;
                }
            }
            // iroh 的保活会让连接一直不超时，空闲由这里判断。
            () = sleep_until(active + INBOUND_IDLE), if requests.is_empty() => break,
        }
    }
    connection.close(0u32.into(), b"");
}

/// 处理一次请求，返回对端是否守规矩。忙和中途断开不算违规。
async fn serve_request(
    shared: &Arc<Shared>,
    connection: &Connection,
    baseline: &Mutex<RttBaseline>,
    mut send: SendStream,
    mut recv: RecvStream,
) -> bool {
    let mut request = [0; REQUEST_LEN];
    let received = timeout(REQUEST_TIMEOUT, recv.read_exact(&mut request)).await;
    if !matches!(received, Ok(Ok(()))) {
        return false;
    }
    let _ = recv.stop(0u32.into());
    match open_block(shared, &request).await {
        Ok((root, block, _permit)) => {
            if !send_block(shared, connection, baseline, &mut send, &root, &block).await {
                let _ = send.reset(0u32.into());
            }
            true
        }
        Err(status) => {
            let _ = timeout(REQUEST_TIMEOUT, send.write_all(&[status])).await;
            let _ = send.finish();
            status == STATUS_BUSY
        }
    }
}

pub(super) fn parse_request(request: &[u8; REQUEST_LEN]) -> Option<(Hash, Range<u64>)> {
    let (root, range) = request.split_first_chunk::<32>()?;
    let (start, end) = range.split_first_chunk::<8>()?;
    let start = u64::from_le_bytes(*start);
    let end = u64::from_le_bytes(end.try_into().ok()?);
    let len = end.checked_sub(start)?;
    let valid = len > 0 && len <= BLOCK_LEN && start.is_multiple_of(GROUP);
    valid.then(|| (Hash::from_bytes(*root), start..end))
}

/// 核对请求、占用一个上传名额并读出数据，否则返回应答状态。
async fn open_block(
    shared: &Arc<Shared>,
    request: &[u8; REQUEST_LEN],
) -> Result<(Hash, Vec<u8>, OwnedSemaphorePermit), u8> {
    let (root, range) = parse_request(request).ok_or(STATUS_REFUSED)?;
    if !lock(&shared.offered).contains(&root) || shared.store.is_private_pack(&root) {
        return Err(STATUS_NOT_FOUND);
    }
    let permit = shared.uploads.clone().try_acquire_owned();
    let permit = permit.map_err(|_| STATUS_BUSY)?;
    let store = shared.store.clone();
    let read = tokio::task::spawn_blocking(move || {
        let pack = store.peek(&root).ok_or(STATUS_NOT_FOUND)?;
        if range.end > pack.len() || (!range.end.is_multiple_of(GROUP) && range.end != pack.len()) {
            return Err(STATUS_REFUSED);
        }
        let len = range.end - range.start;
        let mut block = Vec::with_capacity(len as usize);
        let read = pack.open().and_then(|mut file| {
            file.seek(SeekFrom::Start(range.start))?;
            file.take(len).read_to_end(&mut block)
        });
        match read {
            Ok(count) if count as u64 == len => Ok(block),
            _ => Err(STATUS_NOT_FOUND),
        }
    });
    let block = read.await.map_err(|_| STATUS_BUSY)??;
    Ok((root, block, permit))
}

/// 按限速发送，对端迟迟不收时放弃。返回是否全部送达。
async fn send_block(
    shared: &Shared,
    connection: &Connection,
    baseline: &Mutex<RttBaseline>,
    send: &mut SendStream,
    root: &Hash,
    block: &[u8],
) -> bool {
    // 只累计写不出去的时间，排队等限速的时间不算在对端头上。
    let mut patience = patience(block.len() as u64);
    if !matches!(
        timeout(patience, send.write_all(&[STATUS_OK])).await,
        Ok(Ok(()))
    ) {
        return false;
    }
    for group in block.chunks(GROUP_LEN) {
        // 等待限速期间可能收到私有授权，此时不能继续发送旧副本。
        if !shared.limiter.acquire(group.len()).await || shared.store.is_private_pack(root) {
            return false;
        }
        let started = Instant::now();
        if !matches!(timeout(patience, send.write_all(group)).await, Ok(Ok(()))) {
            return false;
        }
        patience = patience.saturating_sub(started.elapsed());
        let sent = group.len() as u64;
        shared.counters.uploaded.fetch_add(sent, Ordering::Relaxed);
        let paths = connection.paths();
        let selected = paths.iter().find(|path| path.is_selected());
        if let Some(rtt) = selected.map(|path| path.rtt()) {
            let congested = lock(baseline).is_congested(rtt);
            shared.limiter.report(congested);
        }
    }
    let _ = send.finish();
    matches!(timeout(patience, send.stopped()).await, Ok(Ok(None)))
}
