use super::{
    ballot::{accept_is_sound, agree},
    commitment, random_32,
    selection::{diverse_enough, draw, eligible, unrelated},
    Admission, Ballot, Candidate, Exclusions, JobBinding, Opening, Phase, Policy, Quorum,
    QuorumError, Seat, State, Terminal,
};
use crate::stealth_canary::RandomSource;

impl Quorum {
    /// `pool` 是全部已登记的节点，不只是在线的。`deadline_ms` 是总期限（决策 D11）。
    #[allow(clippy::too_many_arguments)]
    pub fn open(
        admission: Admission,
        job: JobBinding,
        policy: Policy,
        pool: &[Candidate],
        exclusions: &Exclusions,
        deadline_ms: u64,
        now_ms: u64,
        rng: &mut dyn RandomSource,
    ) -> Result<Self, QuorumError> {
        job.validate()?;
        policy.validate()?;
        if deadline_ms <= now_ms {
            return Err(QuorumError::InvalidPolicy("deadline already passed"));
        }
        let (seats, reserve) = draw(&eligible(pool, exclusions), &policy, rng)?;
        let commit_by = now_ms
            .saturating_add(policy.commit_window_ms)
            .min(deadline_ms);
        Ok(Self {
            id: random_32(rng),
            job,
            admission,
            deadline_ms,
            submitter_known: exclusions.submitter.is_some(),
            seats: seats
                .into_iter()
                .map(|node| Seat::new(node, commit_by))
                .collect(),
            policy,
            reserve,
            replaced: Vec::new(),
            state: State::Commit,
        })
    }

    pub fn id(&self) -> &[u8; 32] {
        &self.id
    }

    pub fn job(&self) -> &JobBinding {
        &self.job
    }

    pub fn phase(&self) -> Phase {
        match self.state {
            State::Commit => Phase::Commit,
            State::Reveal { .. } => Phase::Reveal,
            State::Audit { .. } => Phase::Audit,
            State::Done(_) => Phase::Done,
        }
    }

    pub fn terminal(&self) -> Option<&Terminal> {
        match &self.state {
            State::Done(t) => Some(t),
            _ => None,
        }
    }

    pub fn voters(&self) -> impl Iterator<Item = &Candidate> {
        self.seats.iter().map(|s| &s.node)
    }

    /// 当前阶段还欠东西的节点。
    pub fn pending(&self) -> Vec<&str> {
        self.seats
            .iter()
            .filter(|s| match self.state {
                State::Commit => s.commitment.is_none(),
                State::Reveal { .. } => s.ballot.is_none(),
                State::Audit { .. } => !s.audited,
                State::Done(_) => false,
            })
            .map(|s| s.node.worker_id.as_str())
            .collect()
    }

    /// 下一次需要调用 [`Quorum::advance`] 的时刻。
    pub fn next_deadline_ms(&self) -> Option<u64> {
        match self.state {
            State::Commit => self
                .seats
                .iter()
                .filter(|s| s.commitment.is_none())
                .map(|s| s.commit_by_ms)
                .min(),
            State::Reveal { by_ms } | State::Audit { by_ms, .. } => Some(by_ms),
            State::Done(_) => None,
        }
    }

    fn window(&self, now_ms: u64, len_ms: u64) -> u64 {
        now_ms.saturating_add(len_ms).min(self.deadline_ms)
    }

    pub(super) fn seat_index(&self, worker_id: &str) -> Result<usize, QuorumError> {
        self.seats
            .iter()
            .position(|s| s.node.worker_id == worker_id)
            .ok_or(QuorumError::NotAVoter)
    }

    /// 处理到期。其他操作会先调用它。
    pub fn advance(&mut self, now_ms: u64) {
        match self.state {
            State::Commit => {
                for i in 0..self.seats.len() {
                    if self.seats[i].commitment.is_none() && self.seats[i].commit_by_ms <= now_ms {
                        self.replace(i, now_ms);
                    }
                }
            }
            State::Reveal { by_ms } if by_ms <= now_ms => {
                let missing = self.pending().into_iter().map(str::to_owned).collect();
                self.state = State::Done(Terminal::Incomplete { missing });
            }
            State::Audit { by_ms, .. } if by_ms <= now_ms => {
                let (tried, silent): (Vec<&Seat>, Vec<&Seat>) = self
                    .seats
                    .iter()
                    .filter(|s| !s.audited)
                    .partition(|s| s.audit_attempts > 0);
                let ids =
                    |seats: Vec<&Seat>| seats.iter().map(|s| s.node.worker_id.clone()).collect();
                self.state = State::Done(Terminal::AuditFailed {
                    mismatched: ids(tried),
                    unanswered: ids(silent),
                });
            }
            _ => {}
        }
    }

    /// 按开场时排好的候补顺序换人，换不了就结束。
    fn replace(&mut self, index: usize, now_ms: u64) {
        if !matches!(self.state, State::Commit) {
            return;
        }
        let exhausted = now_ms >= self.deadline_ms
            || self.replaced.len() >= usize::from(self.policy.max_replacements);
        let next = if exhausted {
            None
        } else {
            let leaving = &self.seats[index].node;
            let staying: Vec<&Candidate> = self
                .seats
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != index)
                .map(|(_, s)| &s.node)
                .collect();
            self.reserve.iter().position(|c| {
                staying
                    .iter()
                    .copied()
                    .chain(&self.replaced)
                    .chain([leaving])
                    .all(|other| unrelated(other, c))
                    && diverse_enough(&staying, c, &self.policy)
            })
        };
        let Some(next) = next else {
            self.state = State::Done(Terminal::Unavailable);
            return;
        };
        let node = self.reserve.remove(next);
        let seat = Seat::new(node, self.window(now_ms, self.policy.commit_window_ms));
        let old = std::mem::replace(&mut self.seats[index], seat);
        self.replaced.push(old.node);
    }

    /// 节点在承诺前报告环境故障或内存不足。这不算反对，换人继续。
    pub fn report_fault(&mut self, worker_id: &str, now_ms: u64) -> Result<(), QuorumError> {
        self.advance(now_ms);
        let index = self.seat_index(worker_id)?;
        if self.phase() != Phase::Commit || self.seats[index].commitment.is_some() {
            return Err(QuorumError::WrongPhase);
        }
        self.replace(index, now_ms);
        Ok(())
    }

    /// 记录承诺。最后一份到齐时名单封定。重发同一份是幂等的。
    pub fn commit(
        &mut self,
        worker_id: &str,
        commitment: [u8; 32],
        now_ms: u64,
    ) -> Result<(), QuorumError> {
        self.advance(now_ms);
        let index = self.seat_index(worker_id)?;
        match self.seats[index].commitment {
            Some(known) if known == commitment => return Ok(()),
            Some(_) => return Err(QuorumError::CommitmentConflict),
            None if self.phase() != Phase::Commit => return Err(QuorumError::WrongPhase),
            None => self.seats[index].commitment = Some(commitment),
        }
        if self.seats.iter().all(|s| s.commitment.is_some()) {
            self.state = State::Reveal {
                by_ms: self.window(now_ms, self.policy.reveal_window_ms),
            };
        }
        Ok(())
    }

    /// 揭示选票。全部揭示且一致后才从 `rng` 取抽查种子，此前不会取用随机数。
    pub fn reveal(
        &mut self,
        worker_id: &str,
        opening: Opening,
        now_ms: u64,
        rng: &mut dyn RandomSource,
    ) -> Result<(), QuorumError> {
        self.advance(now_ms);
        let index = self.seat_index(worker_id)?;
        if self.phase() != Phase::Reveal {
            return Err(QuorumError::WrongPhase);
        }
        let expected = commitment(&self.id, &self.job, worker_id, &opening);
        if self.seats[index].commitment != Some(expected) {
            return Err(QuorumError::BadOpening);
        }
        self.seats[index].ballot = Some(opening.ballot);
        if self.seats.iter().all(|s| s.ballot.is_some()) {
            self.state = match self.dispute() {
                Some(terminal) => State::Done(terminal),
                None => State::Audit {
                    by_ms: self.window(now_ms, self.policy.audit_window_ms),
                    seed: self.draw_seed(rng),
                },
            };
        }
        Ok(())
    }

    /// 全部揭示后的裁定；`None` 表示一致接受。
    fn dispute(&self) -> Option<Terminal> {
        let ids = |keep: &dyn Fn(&Ballot) -> bool| -> Vec<String> {
            self.seats
                .iter()
                .filter(|s| s.ballot.as_ref().is_some_and(keep))
                .map(|s| s.node.worker_id.clone())
                .collect()
        };
        let is_reject = |b: &Ballot| matches!(b, Ballot::Reject { .. });
        let rejecting = ids(&is_reject);
        if rejecting.len() == self.seats.len() {
            return Some(Terminal::RejectedByAll);
        }
        let invalid = ids(&|b| !is_reject(b) && !accept_is_sound(b, &self.job, &self.policy));
        let ballots: Vec<&Ballot> = self.seats.iter().flat_map(|s| &s.ballot).collect();
        let consistent = ballots.iter().all(|b| agree(ballots[0], b));
        (!rejecting.is_empty() || !invalid.is_empty() || !consistent)
            .then_some(Terminal::Disputed { rejecting, invalid })
    }
}
