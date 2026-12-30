//! Track running proof jobs, handle disputes and enqueue ready modules.

use super::{DagDriver, DagDriverError, LOG_TARGET};

use pmev_contract::pm_v1::{FailureClass, InternalJobState, LeanPayload};
use pmev_scheduler::dag_l2::{
    module_payload, module_task_id, Module, Order, Plan, Progress, Role, MODULE_CAPABILITY,
};
use pmev_store::{
    JobRecord, JobSchedule, LeaseRecord, LeaseState, NewJob, StoreError, SubmitOutcome,
};
use std::sync::PoisonError;

impl DagDriver {
    pub(super) fn running_proof_ids(
        parent: &LeanPayload,
        plan: &Plan,
        progress: &Progress,
    ) -> Vec<String> {
        progress
            .running(plan)
            .into_iter()
            .filter(|name| plan.module(name).is_some_and(|m| m.role == Role::Proof))
            .filter_map(|name| progress.order(plan, name))
            .map(|order| module_task_id(parent, &order))
            .collect()
    }

    // Legacy drivers could record the first child in plan order, even if a
    // sibling started earlier. Include already sealed children still retained.
    pub(super) fn recover_start(
        &self,
        parent: &LeanPayload,
        plan: &Plan,
        progress: &mut Progress,
        revision: &mut u64,
    ) -> Result<(), DagDriverError> {
        let request_id = &parent.request.request_id;
        let lane = self.lane_id();
        let ids = if self.store.dag_generation(lane, request_id)?.is_some() {
            self.store.bound_dag_modules(lane, request_id)?
        } else {
            // Pre-upgrade dispatch bindings were only stored on disk.
            plan.modules()
                .filter(|m| m.role == Role::Proof)
                .filter_map(|m| progress.order(plan, &m.module_name))
                .map(|order| module_task_id(parent, &order))
                .collect()
        };
        let Some(start) = self.store.first_dag_start(lane, request_id, &ids)? else {
            return Ok(());
        };
        match progress.started_at_ms() {
            Some(previous) if previous <= start => return Ok(()),
            None => progress.start_clock(start),
            Some(_) => {
                // start_clock is first-write-wins. Repair only this field of
                // the old snapshot and revalidate all progress invariants.
                let mut snapshot = serde_json::to_value(&*progress)
                    .map_err(|e| DagDriverError::CorruptArtifact(e.to_string()))?;
                snapshot["started_at_ms"] = start.into();
                *progress = Progress::from_json(plan, &snapshot.to_string())
                    .map_err(|_| DagDriverError::Config("invalid corrected DAG clock"))?;
            }
        }
        *revision = self.save_progress(request_id, *revision, progress, self.now())?;
        Ok(())
    }

    pub(super) fn inspect_running_proofs(
        &self,
        request_id: &str,
        parent: &LeanPayload,
        plan: &Plan,
        progress: &mut Progress,
        revision: &mut u64,
    ) -> Result<(), DagDriverError> {
        let running: Vec<String> = progress
            .running(plan)
            .into_iter()
            .filter(|name| plan.module(name).is_some_and(|m| m.role == Role::Proof))
            .map(str::to_owned)
            .collect();

        for module_name in running {
            if progress.outcome(plan).is_some() {
                break;
            }
            let now = self.now();
            let Some(module) = plan.module(&module_name) else {
                continue;
            };
            let Some(order) = progress.order(plan, &module_name) else {
                continue;
            };
            let mod_req_id = module_task_id(parent, &order);
            let Some(mod_job) = self.store.job(&self.config.lane_id, &mod_req_id)? else {
                // Crash happened after `save_dag` marked `Building` but before `store.enqueue`.
                if !progress.ready(plan).is_empty() || progress.outcome(plan).is_none() {
                    self.persist_dispatch_bundle(request_id, plan, &module_name, &mod_req_id)?;
                    self.enqueue_proof_module(request_id, parent, plan, module, &order, now)?;
                }
                continue;
            };

            // A pre-upgrade Building snapshot may refer to a stale row or a
            // completely unrelated parent. Never inspect its leases as proof.
            if !self
                .store
                .owns_dag_module(self.lane_id(), request_id, &mod_req_id)?
            {
                let _ = progress.fail(
                    plan,
                    &module_name,
                    FailureClass::Environment,
                    "DAG module request ID conflicts with another job",
                );
                *revision = self.save_progress(request_id, *revision, progress, now)?;
                continue;
            }
            // The job may have started since the initial snapshot.
            if mod_job.first_started_at_ms.is_some_and(|start| {
                progress
                    .started_at_ms()
                    .is_none_or(|previous| start < previous)
            }) {
                self.recover_start(parent, plan, progress, revision)?;
            }
            let now = self.now();
            if self.check_and_expire_deadline(request_id, plan, progress, revision, now)? {
                break;
            }

            match mod_job.state {
                InternalJobState::Queued | InternalJobState::Leased => {}
                InternalJobState::Exhausted => {
                    let leases = self
                        .store
                        .lease_history(&self.config.lane_id, &mod_req_id)?;
                    let (class, detail) = classify_exhausted_module(&leases);
                    let _ = progress.fail(plan, &module_name, class, &detail);
                    *revision = self.save_progress(request_id, *revision, progress, now)?;
                    let _ =
                        self.store
                            .conclude_dag_module(&self.config.lane_id, &mod_req_id, now)?;
                }
                InternalJobState::AwaitingQuorum => {
                    // Per D28/D30, a quorum never settles a DAG proof module.
                    let _ = progress.fail(
                        plan,
                        &module_name,
                        FailureClass::ResourceLimit,
                        "quorum verification is not permitted for DAG modules",
                    );
                    *revision = self.save_progress(request_id, *revision, progress, now)?;
                    let _ =
                        self.store
                            .conclude_dag_module(&self.config.lane_id, &mod_req_id, now)?;
                }
                InternalJobState::Completed => {
                    tracing::error!(
                        target: LOG_TARGET,
                        lane = %self.config.lane_id,
                        request_id,
                        module = %module_name,
                        "unexpected completed state on internal lean4:dag-module job"
                    );
                    let _ = progress.fail(
                        plan,
                        &module_name,
                        FailureClass::Environment,
                        "internal module job settled unexpectedly",
                    );
                    *revision = self.save_progress(request_id, *revision, progress, now)?;
                }
                InternalJobState::VerifyingCentral => {
                    let leases = self
                        .store
                        .lease_history(&self.config.lane_id, &mod_req_id)?;
                    let Some(submitted_lease) = find_submitted_lease(&leases) else {
                        continue;
                    };
                    self.handle_submitted_proof(
                        request_id,
                        parent,
                        plan,
                        module,
                        &order,
                        &mod_req_id,
                        &mod_job,
                        submitted_lease,
                        progress,
                        revision,
                    )?;
                }
            }
        }
        Ok(())
    }

    pub(super) fn center_decides(&self, mod_job: &JobRecord, refused: [&str; 2]) -> bool {
        let Some(can_run) = &self.center_can_run else {
            return false;
        };
        if refused.into_iter().any(|m| {
            self.config
                .central_members
                .contains(&m.to_ascii_lowercase())
        }) {
            return false;
        }
        can_run(
            &mod_job.request.environment_id,
            mod_job.schedule.min_memory_tier,
        )
    }

    pub(super) fn clear_module_confirmations(&self, mod_req_id: &str) {
        self.confirmations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear(mod_req_id);
    }

    /// Requeues a disputed module certificate to another member per D40; settles the module
    /// failure in `Progress` only once `Store::dispute_evidence` returns `NeedsReceipt`
    /// (second distinct member disputed or attempts exhausted).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn dispute_module_or_fail(
        &self,
        request_id: &str,
        plan: &Plan,
        module_name: &str,
        mod_req_id: &str,
        lease_ref: &pmev_contract::edge_v2::LeaseRef,
        worker_id: &str,
        fault_class: FailureClass,
        detail: &str,
        progress: &mut Progress,
        revision: &mut u64,
    ) -> Result<(), DagDriverError> {
        let now = self.now();
        match self
            .store
            .dispute_evidence(lease_ref, worker_id, detail, now)
        {
            Ok(SubmitOutcome::NeedsReceipt { .. }) => {
                self.clear_module_confirmations(mod_req_id);
                let _ = progress.fail(plan, module_name, fault_class, detail);
                *revision = self.save_progress(request_id, *revision, progress, now)?;
                let _ = self
                    .store
                    .conclude_dag_module(&self.config.lane_id, mod_req_id, now)?;
                self.metrics.reviewed("unfinished");
                Ok(())
            }
            Ok(_) => {
                self.metrics.reviewed("unfinished");
                self.wake.notify_waiters();
                Ok(())
            }
            Err(StoreError::StaleLease(_)) => Ok(()),
            Err(err) => Err(err.into()),
        }
    }

    pub(super) fn dispatch_ready_proofs(
        &self,
        request_id: &str,
        parent: &LeanPayload,
        plan: &Plan,
        progress: &mut Progress,
        revision: &mut u64,
        now: u64,
    ) -> Result<(), DagDriverError> {
        let ready: Vec<String> = progress
            .ready(plan)
            .into_iter()
            .filter(|name| plan.module(name).is_some_and(|m| m.role == Role::Proof))
            .map(str::to_owned)
            .collect();

        for module_name in ready {
            if progress.outcome(plan).is_some() {
                break;
            }
            let Some(module) = plan.module(&module_name) else {
                continue;
            };
            let Some(order) = progress.order(plan, &module_name) else {
                continue;
            };
            // Persist `DispatchBundle` and mark `Building` in `Progress` BEFORE `store.enqueue`
            // so a crash at any point either resumes cleanly or replays idempotently.
            let mod_req_id = module_task_id(parent, &order);
            // fail() requires Building. Persist it only after binding succeeds,
            // or persist the terminal fault directly on an ID collision.
            if progress.start(plan, &module_name).is_err() {
                continue;
            }
            if let Err(err) =
                self.persist_dispatch_bundle(request_id, plan, &module_name, &mod_req_id)
            {
                if let DagDriverError::Store(ref cause) = err {
                    if !matches!(cause, StoreError::RequestConflict) {
                        return Err(err);
                    }
                }
                let _ = progress.fail(
                    plan,
                    &module_name,
                    FailureClass::Environment,
                    &format!("cannot prepare edge dependencies: {err}"),
                );
                *revision = self.save_progress(request_id, *revision, progress, now)?;
                continue;
            }
            *revision = self.save_progress(request_id, *revision, progress, now)?;
            self.enqueue_proof_module(request_id, parent, plan, module, &order, now)?;
        }
        Ok(())
    }

    fn enqueue_proof_module(
        &self,
        request_id: &str,
        parent: &LeanPayload,
        plan: &Plan,
        module: &Module,
        order: &Order,
        now: u64,
    ) -> Result<(), DagDriverError> {
        let raw_source =
            self.store
                .dag_source(&self.config.lane_id, request_id, &module.source_sha256)?;
        let Some(payload) = module_payload(plan, parent, order, &raw_source) else {
            return Err(DagDriverError::CorruptArtifact(format!(
                "cannot build module_payload for {}",
                module.module_name
            )));
        };
        debug_assert_eq!(payload.request.capability, MODULE_CAPABILITY);
        let new_job = NewJob {
            lane_id: self.config.lane_id.clone(),
            payload,
            request_envelope: None,
            schedule: JobSchedule::default(),
        };
        self.store.enqueue(new_job, now)?;
        self.wake.notify_waiters();
        Ok(())
    }
}

fn find_submitted_lease(leases: &[LeaseRecord]) -> Option<&LeaseRecord> {
    leases
        .iter()
        .rev()
        .find(|l| l.active && l.state == LeaseState::Submitted && l.reported_outcome.is_some())
}

fn classify_exhausted_module(leases: &[LeaseRecord]) -> (FailureClass, String) {
    if let Some(last) = leases.last() {
        if let Some(class) = last.reported_failure_class {
            let detail = last
                .reported_detail
                .clone()
                .unwrap_or_else(|| format!("module attempts exhausted ({class:?})"));
            return (class, detail);
        }
        if last.state == LeaseState::Expired {
            return (
                FailureClass::Timeout,
                "module execution attempts exhausted due to lease expiry".into(),
            );
        }
    }
    (
        FailureClass::Environment,
        "module execution attempts exhausted".into(),
    )
}
