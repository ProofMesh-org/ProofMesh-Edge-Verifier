//! 正常停机时，只撤回本轮尚在等待的领单请求。

use super::*;
use std::sync::mpsc;
use std::thread;

/// 后台领单和迟到退租照常进行。它们先结束时，只用同一截止点前的余量等撤回。
pub(crate) struct Withdrawal {
    until: Instant,
    confirmed: mpsc::Receiver<()>,
}

impl Drop for Withdrawal {
    fn drop(&mut self) {
        let left = self.until.saturating_duration_since(Instant::now());
        if self.confirmed.recv_timeout(left).is_err() {
            crate::log!("shutdown: claim withdrawal was not confirmed");
        }
    }
}

impl EdgeClient {
    pub(crate) fn withdraw_pending_claim(
        self: &Arc<Self>,
        owner: thread::ThreadId,
        until: Instant,
    ) -> Option<Withdrawal> {
        let poll_id = self.pending_claim_id(owner)?;
        let client = Arc::clone(self);
        let (notify, confirmed) = mpsc::sync_channel(1);
        // 线程创建失败、请求失败或超时都会断开通道。不要重试或据此推断租约状态。
        let _ = thread::Builder::new()
            .name("pmev-claim-withdraw".into())
            .spawn(move || {
                let request = ClaimWithdrawRequest {
                    protocol_version: EDGE_PROTOCOL_VERSION,
                    worker_id: client.worker_id.clone(),
                    poll_id,
                };
                // message 使用独立的取消标志，总超时是发送、接收两段之和。
                let timeout = until.saturating_duration_since(Instant::now()) / 2;
                if !timeout.is_zero()
                    && client
                        .message(PATH_CLAIM_WITHDRAW, &request, timeout, 0)
                        .is_ok_and(|reply| reply.status == 204)
                {
                    let _ = notify.send(());
                }
            });
        Some(Withdrawal { until, confirmed })
    }
}
