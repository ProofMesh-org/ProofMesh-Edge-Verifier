//! 兼容会话的本机 HTTP 演练。复用正式任务的传输路径，算题和复核都是测试替身。
//! 假中心收下附件只表示传输完成，不产生正式结论。

use super::*;
use crate::home_orders::choose;
use pmev_sandbox::windows_job::HomeUiSupport;

impl Inner {
    pub(crate) fn queue_orders(&mut self, orders: impl IntoIterator<Item = ClaimAssignment>) {
        self.advertise_capacity = true;
        self.jobs.extend(orders);
    }

    pub(crate) fn capacity_withdrawn(&self) -> bool {
        // 满槽时也会报零，必须等到空闲且已撤回接单能力。
        self.reports
            .last()
            .and_then(Option::as_ref)
            .is_some_and(|r| {
                r.active_slots == 0
                    && r.available_slots == 0
                    && r.capabilities.is_empty()
                    && r.capacity_reason == "no_capability"
            })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Case {
    Correct,
    MemoryRecovers,
    Wrong,
    BeforeClaim,
    DuringClaim,
    DuringPrepare,
    DuringStart,
    AfterSubmit,
}

struct OrderEngine<'a> {
    center: &'a Center,
    case: Case,
    capability: String,
    prepared: AtomicUsize,
    executed: AtomicUsize,
}

impl JobEngine for OrderEngine<'_> {
    type Prepared = LeaseRef;

    fn capabilities(&self) -> BTreeSet<String> {
        [self.capability.clone()].into()
    }

    fn toolchains(&self) -> BTreeSet<String> {
        [TOOLCHAIN.to_owned()].into()
    }

    fn ready_for_claim(&self) -> bool {
        // 用假中心实际收到请求的时点触发失效，心跳与领单可并发复查。
        match self.case {
            Case::Correct | Case::Wrong | Case::MemoryRecovers => true,
            // 第一次心跳后模拟恢复，已经失效的会话仍应锁停。
            Case::BeforeClaim => self.center.with(|s| !s.heartbeats.is_empty()),
            Case::DuringClaim => self.center.with(|s| s.claims.is_empty()),
            Case::DuringPrepare => self.prepared.load(Ordering::SeqCst) == 0,
            Case::DuringStart => self.center.with(|s| s.starts.is_empty()),
            Case::AfterSubmit => self.center.with(|s| s.submissions.is_empty()),
        }
    }

    fn prepare(&self, job: &ClaimAssignment, _: &JobControl) -> Result<LeaseRef, DeclineReason> {
        self.prepared.fetch_add(1, Ordering::SeqCst);
        Ok(job.lease.lease_ref())
    }

    fn execute(&self, lease: LeaseRef, job: &ClaimAssignment, control: &JobControl) -> Submission {
        self.executed.fetch_add(1, Ordering::SeqCst);
        assert_eq!(lease, job.lease.lease_ref());
        assert!(self.center.with(|s| s.starts.contains(&lease)));
        control.set_phase(ExecutionPhase::ElaboratingTarget);
        order_math::solve(job, self.case == Case::Wrong)
    }

    fn store(&self) -> Option<&LocalStore> {
        None
    }
}

fn exercise(case: Case) {
    let center = Center::new();
    let first = order_math::assignment(49);
    let next = order_math::assignment(99);
    let loses_support = !matches!(case, Case::Correct | Case::Wrong | Case::MemoryRecovers);
    let low_memory = case == Case::MemoryRecovers;
    let node = NodeProfile {
        memory_tier: MemoryTier::T1_16G,
        total_ram_mb: 8_192,
        sandbox_cap_ram_mb: 4_096,
        cpu_logical_cores: 6,
        ..profile()
    };
    let host = FakeHost {
        total_mb: AtomicU64::new(8_192),
        free_mb: AtomicU64::new(if low_memory { 384 } else { 4_096 }),
        ..FakeHost::default()
    };
    center.with(|s| {
        s.queue_orders([first.clone()]);
        if loses_support {
            s.jobs.push_back(next.clone());
        }
    });
    let (engine, reduced): (OrderEngine<'_>, bool) = choose(
        (),
        HomeUiSupport::ImeUnavailable,
        |_| panic!("unexpected full profile"),
        |_| {
            Ok(OrderEngine {
                center: &center,
                case,
                capability: first.execution_spec.capability.clone(),
                prepared: AtomicUsize::new(0),
                executed: AtomicUsize::new(0),
            })
        },
    )
    .unwrap();
    assert!(reduced);

    let shutdown = AtomicBool::new(false);
    let runner = Runner::new(
        center.client(),
        &engine,
        &host,
        node.clone(),
        quick(),
        &shutdown,
    );
    thread::scope(|scope| {
        scope.spawn(|| runner.run());
        let _stop = Done(&shutdown);
        if low_memory {
            center.wait("online but short of memory", |s| {
                s.reports.iter().flatten().any(|r| {
                    r.capacity_reason == "insufficient_memory"
                        && r.available_slots == 0
                        && r.capabilities == engine.capabilities()
                })
            });
            center.with(|s| {
                assert!(s.heartbeats.iter().all(|h| h.sandbox_slots_free == 0));
                assert!(s.claims.is_empty() && s.starts.is_empty());
                assert_eq!(s.jobs.front(), Some(&first));
            });
            host.free_mb.store(4_096, Ordering::SeqCst);
        }
        wait_until("order outcome and idle capacity", PATIENCE, || {
            center.with(|s| {
                let settled = case == Case::BeforeClaim
                    || !s.declines.is_empty()
                    || !s.submissions.is_empty();
                settled && (!loses_support || s.capacity_withdrawn())
            })
        });
    });

    let prepared = engine.prepared.load(Ordering::SeqCst);
    let executed = engine.executed.load(Ordering::SeqCst);
    center.with(|s| {
        if loses_support {
            assert_eq!(s.heartbeats.last().unwrap().sandbox_slots_free, 0);
            assert!(s.reports.iter().flatten().any(|r| {
                r.capacity_reason == "no_capability"
                    && r.active_slots == 0
                    && r.capabilities.is_empty()
            }));
            assert_eq!(s.jobs.back(), Some(&next));
            assert_eq!(s.claims.len(), usize::from(case != Case::BeforeClaim));
        }
        if case == Case::BeforeClaim {
            assert!(s.heartbeats.iter().all(|h| h.sandbox_slots_free == 0));
            assert_eq!(s.jobs.front(), Some(&first));
            assert_eq!((prepared, executed), (0, 0));
            assert!(s.starts.is_empty() && s.declines.is_empty() && s.submissions.is_empty());
            return;
        }
        let claim = &s.claims[0];
        assert_eq!(s.heartbeats[0].sandbox_slots_free, u16::from(!low_memory));
        assert_eq!(claim.memory_tier, node.memory_tier);
        assert!((first.execution_spec.memory_cap_mb..=4_096)
            .contains(&center_cap(&node, claim.free_ram_mb)));
        assert_eq!(claim.worker_id, s.heartbeats[0].worker_id);
        let mut expected = engine.capabilities();
        expected.insert(pmev_contract::edge_v2::LARGE_SOURCE_CAPABILITY.into());
        assert_eq!(claim.capabilities, expected);
        assert!(!claim.capabilities.contains(DRAFT_CAPABILITY));
        assert!(claim.toolchains.contains(TOOLCHAIN));
        if matches!(case, Case::DuringClaim | Case::DuringPrepare) {
            assert_eq!(prepared, usize::from(case == Case::DuringPrepare));
            assert_eq!(executed, 0);
            assert_eq!(s.declines, [DeclineReason::UnsupportedEnvironment]);
            assert!(s.starts.is_empty() && s.submissions.is_empty());
            return;
        }
        assert!(s.declines.is_empty());
        assert_eq!(s.starts, [first.lease.lease_ref()]);
        assert_eq!(prepared, 1);
        assert_eq!(s.submissions.len(), 1);
        let (body, meta) = &s.submissions[0];
        assert_eq!(meta.worker_id, claim.worker_id);
        assert_eq!(meta.lease, s.starts[0]);
        if case == Case::DuringStart {
            assert_eq!(executed, 0);
            assert!(matches!(
                &meta.result,
                EdgeResult::InfraFault(fault) if fault.failure_class == FailureClass::Environment
            ));
        } else {
            assert_eq!(executed, 1);
            assert!(matches!(&meta.result, EdgeResult::KproofUploaded(_)));
            assert_eq!(order_math::review(&first, meta, body), case != Case::Wrong);
        }
    });
}

#[test]
fn compatibility_order_passes_independent_simulated_review() {
    exercise(Case::Correct);
}

#[test]
fn eight_gib_waits_for_memory_then_claims_and_finishes_the_same_order() {
    exercise(Case::MemoryRecovers);
}

#[test]
fn compatibility_upload_of_wrong_answer_fails_simulated_review() {
    exercise(Case::Wrong);
}

#[test]
fn temporary_loss_before_claim_stays_closed_after_recovery() {
    exercise(Case::BeforeClaim);
}

#[test]
fn loss_during_claim_returns_the_lease_before_preparation() {
    exercise(Case::DuringClaim);
}

#[test]
fn loss_during_preparation_declines_before_start() {
    exercise(Case::DuringPrepare);
}

#[test]
fn loss_during_start_reports_environment_fault_without_execution() {
    exercise(Case::DuringStart);
}

#[test]
fn loss_after_submission_stops_the_next_claim() {
    exercise(Case::AfterSubmit);
}
