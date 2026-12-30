//! 上行限额、发送节奏与 RTT 退避。

use std::sync::Mutex;
use std::time::Duration;

use pmev_contract::edge_v2::NatType;
use tokio::time::{sleep_until, Instant};

use super::{lock, UploadPolicy};

/// 上行低于此值时只下载不上传。
const MIN_UPLINK_KBPS: u32 = 20_000;
pub(super) const DEFAULT_UPLOAD_CAP: u64 = 1_000_000;
/// 用户可调的上传上限不得超过此值。
pub(super) const MAX_UPLOAD_CAP: u64 = 2_000_000;
/// 退避的下限，上传限额更低时以限额为准。
pub(super) const MIN_UPLOAD_RATE: u64 = 32 * 1024;
const ADJUST_INTERVAL: Duration = Duration::from_millis(500);
pub(super) const RTT_BUCKET: Duration = Duration::from_secs(120);
const RTT_MARGIN: Duration = Duration::from_millis(25);

impl Default for UploadPolicy {
    fn default() -> Self {
        Self {
            nat_type: NatType::Symmetric,
            uplink_kbps: 0,
            max_bytes_per_sec: DEFAULT_UPLOAD_CAP,
        }
    }
}

impl UploadPolicy {
    /// 允许的上传速率（字节/秒）：不超过上行的 20% 与用户上限，0 表示只下载。
    pub fn limit(&self) -> u64 {
        if self.uplink_kbps < MIN_UPLINK_KBPS || self.nat_type == NatType::Symmetric {
            return 0;
        }
        let share = u64::from(self.uplink_kbps) * 1000 / 8 / 5;
        share.min(self.max_bytes_per_sec).min(MAX_UPLOAD_CAP)
    }
}

pub(super) struct Pace {
    /// 0 表示不上传。
    ceiling: u64,
    pub(super) rate: u64,
    /// 下一组最早可以发出的时刻。
    free_at: Instant,
    adjusted: Instant,
}

/// 全部上传共用的限速器：按到达顺序排队，每组发出后占用与其长度相应的时间，
/// 因此任意时段内的发送量不超过“速率乘时长加一组”。
pub(super) struct Limiter(pub(super) Mutex<Pace>);

impl Limiter {
    pub(super) fn new(ceiling: u64) -> Self {
        let now = Instant::now();
        Self(Mutex::new(Pace {
            ceiling,
            rate: ceiling,
            free_at: now,
            adjusted: now,
        }))
    }

    pub(super) fn ceiling(&self) -> u64 {
        lock(&self.0).ceiling
    }

    /// 立即生效，设为 0 时排队中的发送也会停止。
    pub(super) fn set_ceiling(&self, ceiling: u64) {
        let mut pace = lock(&self.0);
        pace.rate = match pace.rate {
            0 => ceiling,
            rate => rate.min(ceiling),
        };
        pace.ceiling = ceiling;
    }

    /// 等到可以发送 `len` 字节，上传已关闭时返回 false。
    pub(super) async fn acquire(&self, len: usize) -> bool {
        let start = {
            let mut pace = lock(&self.0);
            if pace.rate == 0 {
                return false;
            }
            let start = pace.free_at.max(Instant::now());
            // 多计八分之一，抵掉包头、确认和重传。
            let billed = len as f64 * 1.125;
            pace.free_at = start + Duration::from_secs_f64(billed / pace.rate as f64);
            start
        };
        sleep_until(start).await;
        self.ceiling() != 0
    }

    /// 延迟抬升时速率减半，恢复后每半秒加回限额的 5%。
    pub(super) fn report(&self, congested: bool) {
        let mut pace = lock(&self.0);
        let now = Instant::now();
        if now.duration_since(pace.adjusted) < ADJUST_INTERVAL {
            return;
        }
        pace.adjusted = now;
        pace.rate = if congested {
            (pace.rate / 2).max(MIN_UPLOAD_RATE)
        } else {
            pace.rate + pace.ceiling / 20
        }
        .min(pace.ceiling);
    }
}

/// 一条连接的 RTT 基线，取最近两个时间桶的最小值，路由变化后会自行更新。
pub(super) struct RttBaseline {
    current: Duration,
    previous: Duration,
    since: Instant,
}

impl RttBaseline {
    pub(super) fn new() -> Self {
        Self {
            current: Duration::MAX,
            previous: Duration::MAX,
            since: Instant::now(),
        }
    }

    /// 记录一次 RTT，返回它是否明显高于基线。
    pub(super) fn is_congested(&mut self, rtt: Duration) -> bool {
        let now = Instant::now();
        if now.duration_since(self.since) >= RTT_BUCKET {
            self.previous = std::mem::replace(&mut self.current, rtt);
            self.since = now;
        }
        self.current = self.current.min(rtt);
        let base = self.current.min(self.previous);
        rtt > base + (base / 2).max(RTT_MARGIN)
    }
}
