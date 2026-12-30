use super::{
    put, random_32, Ballot, Candidate, Endorsement, Quorum, QuorumError, State, Terminal,
    MAX_AUDIT_ATTEMPTS, MAX_AUDIT_GROUPS,
};
use crate::stealth_canary::RandomSource;
use pmev_cas::bao_verify::{Outboard, GROUP_LEN};
use std::collections::{BTreeSet, HashSet};

const SEED_CONTEXT: &str = "pm-aegis quorum-das v1 audit seed";
const SAMPLE_CONTEXT: &str = "pm-aegis quorum-das v1 audit groups";

// ---------------------------------------------------------------------------
// 抽查
// ---------------------------------------------------------------------------

/// 由种子确定某个节点要交出的组号，升序、不重复。末组必查，用来核对长度；
/// 其余 `samples` 组从前面各组中等概率不放回抽取。公开种子后任何人都能重算。
pub fn audit_groups(
    seed: &[u8; 32],
    worker_id: &str,
    group_count: u64,
    samples: usize,
) -> Vec<u64> {
    let Some(last) = group_count.checked_sub(1) else {
        return Vec::new();
    };
    let samples = samples.min(MAX_AUDIT_GROUPS) as u64;
    if samples >= last {
        return (0..group_count).collect();
    }
    let mut h = blake3::Hasher::new_derive_key(SAMPLE_CONTEXT);
    put(&mut h, seed);
    put(&mut h, worker_id.as_bytes());
    let mut stream = h.finalize_xof();
    let mut chosen = BTreeSet::from([last]);
    // Floyd 算法：每个大小为 samples 的子集概率相同。
    for j in last - samples..last {
        let mut word = [0; 8];
        stream.fill(&mut word);
        let pick = ((u128::from(u64::from_le_bytes(word)) * (u128::from(j) + 1)) >> 64) as u64;
        if !chosen.insert(pick) {
            chosen.insert(j);
        }
    }
    chosen.into_iter().collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditChallenge {
    pub worker_id: String,
    pub bao_root_hash: String,
    pub kproof_size_bytes: u64,
    /// 16 KiB 组号，升序。回答按同样顺序给出各组字节。
    pub groups: Vec<u64>,
}

impl Quorum {
    /// 不可预测性来自此刻新取的随机数；混入承诺只是把种子固定在这一场上。
    pub(super) fn draw_seed(&self, rng: &mut dyn RandomSource) -> [u8; 32] {
        let mut h = blake3::Hasher::new_derive_key(SEED_CONTEXT);
        put(&mut h, &random_32(rng));
        put(&mut h, &self.id);
        for seat in &self.seats {
            put(&mut h, seat.node.worker_id.as_bytes());
            put(&mut h, &seat.commitment.unwrap_or_default());
        }
        *h.finalize().as_bytes()
    }

    /// 某个节点尚未完成的抽查。
    pub fn challenge(&self, worker_id: &str) -> Option<AuditChallenge> {
        let State::Audit { seed, .. } = &self.state else {
            return None;
        };
        let seat = self
            .seats
            .iter()
            .find(|s| s.node.worker_id == worker_id && !s.audited)?;
        let Some(Ballot::Accept {
            kproof_size_bytes,
            bao_root_hash,
            ..
        }) = &seat.ballot
        else {
            return None;
        };
        Some(AuditChallenge {
            worker_id: worker_id.to_owned(),
            bao_root_hash: bao_root_hash.clone(),
            kproof_size_bytes: *kproof_size_bytes,
            groups: audit_groups(
                seed,
                worker_id,
                kproof_size_bytes.div_ceil(GROUP_LEN as u64),
                self.policy.audit_groups,
            ),
        })
    }

    /// 核对抽查回答：`outboard` 是整棵哈希树，`groups` 按题目顺序给出各组字节。
    /// 接收方应先用 [`Outboard::encoded_len`] 限制上传大小。
    pub fn answer_audit(
        &mut self,
        worker_id: &str,
        outboard: &[u8],
        groups: &[Vec<u8>],
        now_ms: u64,
    ) -> Result<(), QuorumError> {
        self.advance(now_ms);
        let index = self.seat_index(worker_id)?;
        let challenge = self.challenge(worker_id).ok_or(QuorumError::WrongPhase)?;
        if holds(&challenge, outboard, groups) {
            self.seats[index].audited = true;
            if self.seats.iter().all(|s| s.audited) {
                self.finish();
            }
            return Ok(());
        }
        self.seats[index].audit_attempts += 1;
        if self.seats[index].audit_attempts >= MAX_AUDIT_ATTEMPTS {
            self.state = State::Done(Terminal::AuditFailed {
                mismatched: vec![worker_id.to_owned()],
                unanswered: Vec::new(),
            });
        }
        Err(QuorumError::AuditMismatch)
    }

    fn finish(&mut self) {
        let State::Audit { seed, .. } = self.state else {
            return;
        };
        let kinds =
            |field: fn(&Candidate) -> &str| self.voters().map(field).collect::<HashSet<_>>().len();
        self.state = State::Done(Terminal::Endorsed(Endorsement {
            job: self.job.clone(),
            admission: self.admission,
            ballots: self
                .seats
                .iter()
                .filter_map(|s| Some((s.node.worker_id.clone(), s.ballot.clone()?)))
                .collect(),
            audit_seed: seed,
            distinct_os: kinds(|c| &c.os),
            distinct_kernels: kinds(|c| &c.kernel_build),
            replacements: self.replaced.len() as u8,
            submitter_known: self.submitter_known,
        }));
    }
}

fn holds(challenge: &AuditChallenge, outboard: &[u8], groups: &[Vec<u8>]) -> bool {
    let Ok(root) = blake3::Hash::from_hex(&challenge.bao_root_hash) else {
        return false;
    };
    groups.len() == challenge.groups.len()
        && Outboard::parse(root, challenge.kproof_size_bytes, outboard).is_ok_and(|tree| {
            challenge
                .groups
                .iter()
                .zip(groups)
                .all(|(index, data)| tree.verify_group(index * GROUP_LEN as u64, data).is_ok())
        })
}
