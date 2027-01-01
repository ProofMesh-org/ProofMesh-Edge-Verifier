//! Tickets survive poll replacement. Each member receives one opportunity
//! before its remaining machines compete with subsequent arrivals.
use super::{Demand, Probe, Waiter};
use crate::internal_api::ONLINE_WINDOW_MS;
use pmev_store::DraftProgress;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock};
use std::time::Instant;

const BATCH: usize = 4;
type Position = (u64, u64);

/// Monotonic milliseconds for in-memory rotation only.
pub(super) fn turn_ms() -> u64 {
    static START: LazyLock<Instant> = LazyLock::new(Instant::now);
    u64::try_from(START.elapsed().as_millis()).unwrap_or(u64::MAX)
}

struct Ticket {
    member: String,
    scope: String,
    expected: DraftProgress,
    negative: bool,
    seen: u64,
    order: Position,
    waiting_for_stock: Option<(u64, Position)>,
}

#[derive(Default)]
pub(super) struct Rotation {
    serial: u64,
    stock_version: [u64; 2],
    tickets: HashMap<String, Ticket>,
    served: HashMap<String, Position>,
}

impl Rotation {
    pub(super) fn enter(&mut self, worker: &str, probe: &Probe, now: u64) -> bool {
        if let Some(old) = self.tickets.get_mut(worker) {
            if old.member.eq_ignore_ascii_case(&probe.member_id)
                && old.scope == probe.scope
                && old.expected == probe.expected
                && now.saturating_sub(old.seen) <= ONLINE_WINDOW_MS
            {
                // A replacement poll must not restart the pacing delay.
                old.seen = now;
                return old.negative;
            }
        }
        self.serial += 1;
        self.tickets.insert(
            worker.into(),
            Ticket {
                member: probe.member_id.to_ascii_lowercase(),
                scope: probe.scope.clone(),
                expected: probe.expected.clone(),
                negative: probe.negative,
                seen: now,
                order: (now.saturating_add(probe.delay_ms), self.serial),
                waiting_for_stock: None,
            },
        );
        probe.negative
    }

    pub(super) fn sweep(&mut self, now: u64) {
        self.tickets
            .retain(|_, t| now.saturating_sub(t.seen) <= ONLINE_WINDOW_MS);
        self.served
            .retain(|_, at| now.saturating_sub(at.0) <= ONLINE_WINDOW_MS);
    }

    pub(super) fn batch(&self, waiting: &HashMap<String, Waiter>, now: u64) -> Vec<Arc<Demand>> {
        let mut ready = waiting
            .values()
            .filter_map(|w| {
                w.probe.as_ref()?;
                let t = self.tickets.get(&w.demand.worker_id)?;
                if t.order.0 > now {
                    return None;
                }
                // A missing class only gets a periodic retry at the tail.
                // A matching refill restores the original place immediately.
                let mut turn = t.order;
                if let Some((version, last)) = t.waiting_for_stock {
                    if version == self.stock_version[usize::from(t.negative)] {
                        if now.saturating_sub(last.0) < 1_000 {
                            return None;
                        }
                        turn = last;
                    }
                }
                let member = self.served.get(&t.member).copied().unwrap_or_default();
                Some((member.max(turn), t.order, &t.member, &w.demand))
            })
            .collect::<Vec<_>>();
        ready.sort_unstable_by_key(|(turn, order, _, _)| (*turn, *order));
        let mut used = HashSet::new();
        ready
            .into_iter()
            .filter(|(_, _, member, _)| used.insert(*member))
            .take(BATCH)
            .map(|(_, _, _, d)| d.clone())
            .collect()
    }

    pub(super) fn version(&self) -> [u64; 2] {
        self.stock_version
    }

    pub(super) fn restocked(&mut self, mask: u8) {
        for (bit, version) in self.stock_version.iter_mut().enumerate() {
            if mask & (1 << bit) != 0 {
                *version += 1;
            }
        }
    }

    pub(super) fn missing(&mut self, worker: &str, version: [u64; 2], now: u64) {
        // Preserve the ticket. The timeout also recovers if a poll was
        // replaced and the stock task no longer holds its weak demand.
        if let Some(t) = self.tickets.get_mut(worker) {
            self.serial += 1;
            t.waiting_for_stock = Some((version[usize::from(t.negative)], (now, self.serial)));
        }
    }

    pub(super) fn defer(&mut self, worker: &str, now: u64) {
        // Rotate only the busy node. Its business claims must not reset
        // the queue position of another machine owned by the same member.
        if let Some(t) = self.tickets.get_mut(worker) {
            self.serial += 1;
            t.order = (now.max(t.order.0), self.serial);
            t.waiting_for_stock = None;
        }
    }

    pub(super) fn served(&mut self, worker: &str, now: u64) {
        if let Some(t) = self.tickets.remove(worker) {
            self.serial += 1;
            self.served.insert(t.member, (now, self.serial));
        }
    }
}
