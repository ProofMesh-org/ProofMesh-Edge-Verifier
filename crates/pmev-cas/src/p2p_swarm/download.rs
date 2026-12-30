//! 有序下载窗口、对端选择与分块校验。

use std::cmp::Reverse;
use std::collections::VecDeque;
use std::io;
use std::ops::Range;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::Duration;

use blake3::Hash;
use iroh::endpoint::{
    ConnectError, ConnectingError, Connection, ConnectionError, TransportErrorCode,
};
use tokio::task::AbortHandle;
use tokio::time::{timeout, Instant};

use super::{
    lock, patience, Link, Links, Outboard, PeerSource, RangeSource, ALPN, BLOCK_LEN, GROUP_LEN,
    REQUEST_LEN, STATUS_BUSY, STATUS_NOT_FOUND, STATUS_OK,
};
use crate::bao_verify::{StreamVerifier, VerifiedGroup, VerifiedRange};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// 按序交付的下载窗口，最多占用 `WINDOW * BLOCK_LEN` 内存。
const WINDOW: usize = 4;
/// 一个来源累计这么多个对端失败后不再尝试 P2P。
const MAX_PEER_FAILURES: u32 = 3;
/// 预热期过后整体速率低于此值就改走 HTTPS。
const MIN_SOURCE_RATE: u64 = 512 * 1024;
const WARM_UP: Duration = Duration::from_secs(10);
/// 对端都忙时的重问间隔与最长等待。
pub(super) const BUSY_RETRY: Duration = Duration::from_millis(250);
pub(super) const BUSY_PATIENCE: Duration = Duration::from_secs(10);
pub(super) const COOLDOWN: Duration = Duration::from_secs(5 * 60);
pub(super) const POISON_BAN: Duration = Duration::from_secs(24 * 3600);
const CANCEL_POLL: Duration = Duration::from_millis(100);

enum Failure {
    Busy,
    Missing,
    /// 连不上、超时、断开或拒绝合法请求。
    Broken,
    /// 发来的内容不符。
    Poisoned,
}

/// 等待中的一块。丢弃时中止下载。
struct Pending {
    block: mpsc::Receiver<Option<VerifiedRange>>,
    task: AbortHandle,
}

impl Drop for Pending {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl PeerSource {
    fn request(&self, outboard: &Arc<Outboard>, range: Range<u64>) -> Pending {
        let (sender, block) = mpsc::channel();
        let links = self.inner.clone();
        let outboard = outboard.clone();
        let task = self.handle.spawn(async move {
            let _ = sender.send(links.fetch_block(&outboard, range).await);
        });
        Pending {
            block,
            task: task.abort_handle(),
        }
    }
}

/// 取不到、已取消或节点已停止时返回 `None`。
fn wait(pending: &Pending, cancel: &AtomicBool) -> Option<VerifiedRange> {
    loop {
        match pending.block.recv_timeout(CANCEL_POLL) {
            Ok(block) => return block,
            Err(mpsc::RecvTimeoutError::Disconnected) => return None,
            Err(mpsc::RecvTimeoutError::Timeout) if cancel.load(Ordering::Relaxed) => return None,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
    }
}

impl RangeSource for PeerSource {
    fn stream(
        &self,
        outboard: &Outboard,
        range: Range<u64>,
        cancel: &AtomicBool,
        sink: &mut dyn FnMut(VerifiedGroup<'_>) -> io::Result<()>,
    ) -> io::Result<()> {
        if !self.inner.has_usable(&outboard.root()) {
            return Ok(());
        }
        let outboard = Arc::new(outboard.clone());
        let mut next = range.start;
        let mut window = VecDeque::new();
        let mut waited = Duration::ZERO;
        let mut received = 0u64;
        loop {
            while window.len() < WINDOW && next < range.end {
                let end = range.end.min(next.saturating_add(BLOCK_LEN));
                window.push_back(self.request(&outboard, next..end));
                next = end;
            }
            let Some(pending) = window.pop_front() else {
                return Ok(());
            };
            let started = Instant::now();
            let Some(block) = wait(&pending, cancel) else {
                return Ok(());
            };
            waited += started.elapsed();
            for group in block.groups() {
                sink(group)?;
            }
            received += block.data().len() as u64;
            if waited > WARM_UP && (received as f64) < waited.as_secs_f64() * MIN_SOURCE_RATE as f64
            {
                // 每个对端都勉强达标也可能整体太慢，本来源不再使用 P2P。
                self.inner
                    .failures
                    .store(MAX_PEER_FAILURES, Ordering::Relaxed);
                return Ok(());
            }
        }
    }
}

fn is_refusal(error: &ConnectError) -> bool {
    let source = match error {
        ConnectError::Connection { source, .. } => source,
        ConnectError::Connecting {
            source: ConnectingError::ConnectionError { source, .. },
            ..
        } => source,
        _ => return false,
    };
    matches!(source, ConnectionError::ConnectionClosed(close)
        if close.error_code == TransportErrorCode::CONNECTION_REFUSED)
}

impl Links {
    fn is_usable(&self, index: usize, root: &Hash) -> bool {
        !self.shared.store.is_private_pack(root)
            && !lock(&self.shared.penalties).is_active(&self.peers[index].addr.id)
            && !lock(&self.missing).contains(&(index, *root))
    }

    fn has_usable(&self, root: &Hash) -> bool {
        self.failures.load(Ordering::Relaxed) < MAX_PEER_FAILURES
            && (0..self.peers.len()).any(|index| self.is_usable(index, root))
    }

    /// 依次尝试各个对端，优先选空闲的，同样空闲时按调用方给的顺序。全都忙时稍等再问，最多等 [`BUSY_PATIENCE`]。
    async fn fetch_block(&self, outboard: &Outboard, range: Range<u64>) -> Option<VerifiedRange> {
        let root = outboard.root();
        let give_up = Instant::now() + BUSY_PATIENCE;
        let mut untried: Vec<usize> = (0..self.peers.len()).collect();
        let mut busy = Vec::new();
        while self.failures.load(Ordering::Relaxed) < MAX_PEER_FAILURES {
            untried.retain(|index| self.is_usable(*index, &root));
            let idlest = untried
                .iter()
                .copied()
                .enumerate()
                .min_by_key(|(_, index)| Reverse(self.peers[*index].gate.available_permits()));
            let Some((position, index)) = idlest else {
                if busy.is_empty() || Instant::now() >= give_up {
                    return None;
                }
                tokio::time::sleep(BUSY_RETRY).await;
                untried.append(&mut busy);
                continue;
            };
            let peer = &self.peers[index];
            let _permit = peer.gate.acquire().await.ok()?;
            if !self.is_usable(index, &root) {
                continue;
            }
            untried.swap_remove(position);
            let limit = patience(range.end - range.start);
            let fetched = timeout(limit, self.request(peer, outboard, range.clone())).await;
            match fetched.unwrap_or(Err(Failure::Broken)) {
                Ok(block) => {
                    let len = block.data().len() as u64;
                    let counters = &self.shared.counters;
                    counters.downloaded.fetch_add(len, Ordering::Relaxed);
                    return Some(block);
                }
                Err(Failure::Busy) => busy.push(index),
                Err(Failure::Missing) => drop(lock(&self.missing).insert((index, root))),
                Err(Failure::Broken) => self.punish(peer, COOLDOWN).await,
                Err(Failure::Poisoned) => {
                    let counters = &self.shared.counters;
                    counters.poisoned.fetch_add(1, Ordering::Relaxed);
                    self.punish(peer, POISON_BAN).await;
                }
            }
        }
        None
    }

    async fn punish(&self, peer: &Link, time: Duration) {
        if lock(&self.shared.penalties).add(peer.addr.id, time) {
            self.failures.fetch_add(1, Ordering::Relaxed);
        }
        if let Some(connection) = peer.connection.lock().await.take() {
            connection.close(0u32.into(), b"");
        }
    }

    async fn connect(&self, peer: &Link) -> Result<Connection, Failure> {
        let mut current = peer.connection.lock().await;
        if let Some(connection) = &*current {
            if connection.close_reason().is_none() {
                return Ok(connection.clone());
            }
        }
        // 等锁期间另一块可能刚连接失败，不必再等一次超时。
        if lock(&self.shared.penalties).is_active(&peer.addr.id) {
            return Err(Failure::Broken);
        }
        let connecting = self.shared.endpoint.connect(peer.addr.clone(), ALPN);
        match timeout(CONNECT_TIMEOUT, connecting).await {
            Ok(Ok(connection)) => {
                *current = Some(connection.clone());
                Ok(connection)
            }
            // 连接数已满或已关闭上传的节点会明确拒绝，这不是故障，本来源不再找它即可。
            Ok(Err(error)) if is_refusal(&error) => Err(Failure::Missing),
            _ => Err(Failure::Broken),
        }
    }

    async fn request(
        &self,
        peer: &Link,
        outboard: &Outboard,
        range: Range<u64>,
    ) -> Result<VerifiedRange, Failure> {
        let broken = |_| Failure::Broken;
        let connection = self.connect(peer).await?;
        let (mut send, mut recv) = connection.open_bi().await.map_err(broken)?;
        let mut request = Vec::with_capacity(REQUEST_LEN);
        request.extend_from_slice(outboard.root().as_bytes());
        request.extend_from_slice(&range.start.to_le_bytes());
        request.extend_from_slice(&range.end.to_le_bytes());
        send.write_all(&request)
            .await
            .map_err(|_| Failure::Broken)?;
        let _ = send.finish();
        let mut status = [0];
        let read = recv.read_exact(&mut status).await;
        read.map_err(|_| Failure::Broken)?;
        match status[0] {
            STATUS_OK => {}
            STATUS_BUSY => return Err(Failure::Busy),
            STATUS_NOT_FOUND => return Err(Failure::Missing),
            _ => return Err(Failure::Broken),
        }
        let mut block = VerifiedRange::empty(outboard.root(), range.start);
        let mut verifier = StreamVerifier::new(outboard, range).map_err(|_| Failure::Broken)?;
        while let Some(bytes) = recv
            .read_chunk(GROUP_LEN)
            .await
            .map_err(|_| Failure::Broken)?
        {
            verifier
                .push(&bytes, &mut |group| {
                    block.append(&group).map_err(io::Error::other)
                })
                .map_err(|_| Failure::Poisoned)?;
        }
        verifier.finish().map_err(|_| Failure::Broken)?;
        Ok(block)
    }
}
