use super::{Policy, QuorumError};
use crate::stealth_canary::{below, RandomSource, TrustState};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

const DRAW_TRIES: usize = 64;

// ---------------------------------------------------------------------------
// 选取
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Candidate {
    pub worker_id: String,
    pub member_id: String,
    pub machine_id: String,
    /// 中心看到的 IPv4 /16 或 IPv6 /32。
    pub network: String,
    pub os: String,
    pub kernel_build: String,
    pub trust: TrustState,
    /// 在线且资源足够。离线节点也要传入，它们用来找出关联关系。
    pub available: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Exclusions {
    /// 合并、重规划和 v4 交付没有提交者，此时为 `None`，终态会记下这一点。
    pub submitter: Option<String>,
    /// 其他途径得知与提交者有关的成员。
    pub linked_members: BTreeSet<String>,
    /// 先前执行过这一单的节点。它们是自己抢到任务的，不是抽中的，所以不参加投票。
    pub prior_workers: BTreeSet<String>,
}

/// 排除提交者一方：沿共用成员或共用机器传递，再加上这些节点所在的网络。
/// 网络只排除一层，因为一个 /16 里有大量互不相干的人。
pub(super) fn eligible<'a>(pool: &'a [Candidate], exclusions: &Exclusions) -> Vec<&'a Candidate> {
    let mut by_member: HashMap<String, Vec<usize>> = HashMap::new();
    let mut by_machine: HashMap<&str, Vec<usize>> = HashMap::new();
    for (i, c) in pool.iter().enumerate() {
        by_member
            .entry(c.member_id.to_ascii_lowercase())
            .or_default()
            .push(i);
        by_machine.entry(&c.machine_id).or_default().push(i);
    }
    let mut queue: Vec<String> = exclusions
        .linked_members
        .iter()
        .chain(&exclusions.submitter)
        .map(|m| m.to_ascii_lowercase())
        .collect();
    queue.extend(
        pool.iter()
            .filter(|c| exclusions.prior_workers.contains(&c.worker_id))
            .map(|c| c.member_id.to_ascii_lowercase()),
    );
    let mut members: HashSet<String> = HashSet::new();
    let mut networks: HashSet<&str> = HashSet::new();
    while let Some(member) = queue.pop() {
        for &i in by_member.get(&member).into_iter().flatten() {
            networks.insert(&pool[i].network);
            // 取出后不再重复访问同一台机器。
            for j in by_machine
                .remove(pool[i].machine_id.as_str())
                .into_iter()
                .flatten()
            {
                let other = pool[j].member_id.to_ascii_lowercase();
                if !members.contains(&other) {
                    queue.push(other);
                }
            }
        }
        by_member.remove(&member);
        members.insert(member);
    }
    pool.iter()
        .filter(|c| {
            c.available
                && matches!(c.trust, TrustState::Active | TrustState::HighTrust)
                && !members.contains(&c.member_id.to_ascii_lowercase())
                && !networks.contains(c.network.as_str())
        })
        .collect()
}

pub(super) fn unrelated(a: &Candidate, b: &Candidate) -> bool {
    !a.member_id.eq_ignore_ascii_case(&b.member_id)
        && a.machine_id != b.machine_id
        && a.network != b.network
}

/// `next` 入座后，剩余的空位是否还够凑齐种类数。
pub(super) fn diverse_enough(seated: &[&Candidate], next: &Candidate, policy: &Policy) -> bool {
    let open = policy.voters.saturating_sub(seated.len() + 1);
    let kinds = |field: fn(&Candidate) -> &str| {
        seated
            .iter()
            .map(|c| field(c))
            .chain([field(next)])
            .collect::<HashSet<_>>()
            .len()
    };
    kinds(|c| &c.os) + open >= policy.min_distinct_os
        && kinds(|c| &c.kernel_build) + open >= policy.min_distinct_kernels
}

/// 随机排出名单与候补顺序。每个成员只有一签，机器再多也不增加机会。
pub(super) fn draw(
    eligible: &[&Candidate],
    policy: &Policy,
    rng: &mut dyn RandomSource,
) -> Result<(Vec<Candidate>, Vec<Candidate>), QuorumError> {
    let mut members: BTreeMap<String, Vec<&Candidate>> = BTreeMap::new();
    for c in eligible {
        members
            .entry(c.member_id.to_ascii_lowercase())
            .or_default()
            .push(c);
    }
    for _ in 0..DRAW_TRIES {
        let mut order: Vec<&Candidate> = members
            .values()
            .map(|nodes| nodes[below(rng, nodes.len())])
            .collect();
        for i in (1..order.len()).rev() {
            order.swap(i, below(rng, i + 1));
        }
        let mut seats: Vec<&Candidate> = Vec::new();
        let mut reserve = Vec::new();
        for c in order {
            if seats.len() < policy.voters
                && seats.iter().all(|s| unrelated(s, c))
                && diverse_enough(&seats, c, policy)
            {
                seats.push(c);
            } else {
                reserve.push(c.clone());
            }
        }
        if seats.len() == policy.voters {
            return Ok((seats.into_iter().cloned().collect(), reserve));
        }
    }
    Err(QuorumError::NotEnoughDiverseVoters)
}
