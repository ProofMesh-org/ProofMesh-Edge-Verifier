//! Only unmatched, idle probation polls get a turn. The clock belongs to
//! the member, not the HTTP request, so short repolls do not buy more turns.
use super::{Demand, Queue};
use crate::internal_api::ONLINE_WINDOW_MS;
use std::collections::HashMap;
use std::sync::Arc;

const INTERVAL_MS: u64 = 5_000;
const BATCH: usize = 4;

#[derive(Default)]
pub(super) struct Turns {
    members: HashMap<String, u64>,
    devices: HashMap<String, u64>,
}

impl Turns {
    pub(super) fn due(&self, member: &str, now: u64) -> bool {
        self.members
            .get(member)
            .is_none_or(|at| now.saturating_sub(*at) >= INTERVAL_MS)
    }

    pub(super) fn sweep(&mut self, now: u64) {
        for turns in [&mut self.members, &mut self.devices] {
            turns.retain(|_, at| now.saturating_sub(*at) <= ONLINE_WINDOW_MS);
        }
    }
}

impl Queue {
    pub(super) fn add_idle(
        &mut self,
        open: &HashMap<String, Arc<Demand>>,
        batch: &mut Vec<Arc<Demand>>,
        now: u64,
    ) {
        let mut turns = Vec::new();
        for (id, demand) in open {
            let Some(w) = self.waiting.get(id) else {
                continue;
            };
            let Some(member) = w.idle_member.as_ref() else {
                continue;
            };
            if !Arc::ptr_eq(demand, &w.demand) || w.reply.is_closed() || !w.poll.current() {
                continue;
            }
            if self.idle.due(member, now) {
                let last = self.idle.members.get(member).copied();
                turns.push((last, self.idle.devices.get(id).copied(), id, member));
            }
        }
        turns.sort_unstable();
        let mut left = BATCH;
        for (_, _, id, member) in turns {
            if self.idle.members.get(member) == Some(&now) {
                continue;
            }
            self.idle.members.insert(member.clone(), now);
            self.idle.devices.insert(id.clone(), now);
            batch.push(open[id].clone());
            left -= 1;
            if left == 0 {
                break;
            }
        }
    }
}
