//! Poll open DAGs, enforce deadlines and advance the definitions on each pass.

use super::files::sha256_hex;
use super::{CompileError, DagDriver, DagDriverError, DefinitionCompileRequest, LOG_TARGET};

use crate::http_util::{stopped, ApiError, BlockingGate};
use pmev_contract::pm_v1::{is_valid_sha256_hex, FailureClass, InternalJobState};
use pmev_scheduler::dag_l2::{Certificate, Plan, Progress, Role, DAG_CAPABILITY};
use pmev_store::StoreError;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, PoisonError};
use std::time::Duration;
use tokio::sync::watch;

impl DagDriver {
    /// Drives up to `config.max_open_dags_per_pass` open DAGs for the configured lane using
    /// a rotating pagination cursor so more than `max_open_dags_per_pass` open DAGs never
    /// suffer head-of-line starvation (Audit MEDIUM #11).
    /// Returns the number of open DAGs inspected during this pass.
    pub fn pass(&self) -> Result<usize, DagDriverError> {
        self.clean_retired_dags()?;
        let limit = self.config.max_open_dags_per_pass;
        let after = self
            .open_cursor
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let mut open = self
            .store
            .open_dags_after(&self.config.lane_id, after.as_deref(), limit)?;
        if open.is_empty() && after.is_some() {
            open = self
                .store
                .open_dags_after(&self.config.lane_id, None, limit)?;
        }
        let next_cursor = if open.len() == limit as usize {
            open.last().cloned()
        } else {
            None
        };
        *self
            .open_cursor
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = next_cursor;

        let count = open.len();
        for request_id in open {
            match self.drive_one(&request_id) {
                Ok(()) => {}
                // Concurrent writer won CAS or DAG already settled; reload on next pass.
                Err(DagDriverError::Store(
                    StoreError::RevisionConflict | StoreError::AlreadySettled,
                )) => {}
                // Stop immediately on database corruption (D33).
                Err(err @ DagDriverError::Store(StoreError::DatabaseCorrupt(_))) => {
                    return Err(err);
                }
                Err(err) => {
                    tracing::error!(
                        target: LOG_TARGET,
                        lane = %self.config.lane_id,
                        request_id = %request_id,
                        %err,
                        "error advancing open DAG"
                    );
                }
            }
        }
        Ok(count)
    }

    /// Runs [`Self::pass`] periodically on a blocking worker gate until `shutdown` fires.
    pub async fn run(self: Arc<Self>, mut shutdown: watch::Receiver<bool>) {
        let gate = BlockingGate::new(1, Duration::from_secs(5));
        let interval = self.config.poll_interval;
        loop {
            let driver = self.clone();
            let _: Result<_, ApiError> = gate
                .run(move || {
                    if let Err(err) = driver.pass() {
                        tracing::error!(target: LOG_TARGET, lane = %driver.config.lane_id, %err, "DAG driver pass failed");
                    }
                    Ok(())
                })
                .await;
            tokio::select! {
                () = stopped(&mut shutdown) => return,
                () = tokio::time::sleep(interval) => {}
            }
        }
    }

    fn drive_one(&self, request_id: &str) -> Result<(), DagDriverError> {
        let now = self.now();
        let Some(mut record) = self.store.dag(&self.config.lane_id, request_id)? else {
            return Ok(());
        };
        if matches!(
            record.state,
            InternalJobState::Completed | InternalJobState::Exhausted
        ) {
            return Ok(());
        }
        if record.payload.request.capability != DAG_CAPABILITY
            || record.payload.request.environment_id != self.config.environment_id
        {
            return Ok(());
        }

        // 1. Parse Plan & Progress; on corrupt stored state, settle cleanly as InfraFault/Environment.
        let plan = match Plan::parse_stored(&record.payload.source) {
            Ok(plan) => plan,
            Err(err) => {
                tracing::error!(
                    target: LOG_TARGET,
                    lane = %self.config.lane_id,
                    request_id,
                    %err,
                    "stored DAG manifest is unreadable"
                );
                return self.settle_corrupt(
                    &record.payload.request,
                    "stored DAG manifest is unreadable",
                    now,
                );
            }
        };
        let mut progress = match Progress::from_json(&plan, &record.progress) {
            Ok(progress) => progress,
            Err(err) => {
                tracing::error!(
                    target: LOG_TARGET,
                    lane = %self.config.lane_id,
                    request_id,
                    %err,
                    "stored DAG progress is corrupt"
                );
                return self.settle_corrupt(
                    &record.payload.request,
                    "stored DAG progress is corrupt",
                    now,
                );
            }
        };

        self.check_order_scope(&record.payload, record.revision, true)?;

        // If already decided before a crash, finish settlement immediately.
        if progress.outcome(&plan).is_some() {
            return self.finish_dag(request_id, &record.payload, &plan, &progress, now);
        }

        // 2. A worker can start and submit between passes. Recover the clock
        // before doing any more work, including starting a definition.
        self.recover_start(&record.payload, &plan, &mut progress, &mut record.revision)?;
        let now = self.now();
        if self.check_and_expire_deadline(
            request_id,
            &plan,
            &mut progress,
            &mut record.revision,
            now,
        )? {
            return self.finish_dag(request_id, &record.payload, &plan, &progress, now);
        }

        // 3. Process ready & previously interrupted `definitions` modules at the center.
        self.process_definitions(request_id, &plan, &mut progress, &mut record.revision)?;
        if progress.outcome(&plan).is_some() {
            return self.finish_dag(request_id, &record.payload, &plan, &progress, self.now());
        }

        // 4. Inspect running `proof` module jobs in `Store`.
        self.inspect_running_proofs(
            request_id,
            &record.payload,
            &plan,
            &mut progress,
            &mut record.revision,
        )?;
        if progress.outcome(&plan).is_some() {
            return self.finish_dag(request_id, &record.payload, &plan, &progress, self.now());
        }

        // Re-check deadline if a running proof module just started the D29 clock.
        let now = self.now();
        if self.check_and_expire_deadline(
            request_id,
            &plan,
            &mut progress,
            &mut record.revision,
            now,
        )? {
            return self.finish_dag(request_id, &record.payload, &plan, &progress, now);
        }

        // 5. Dispatch newly ready `proof` modules to edge workers.
        self.dispatch_ready_proofs(
            request_id,
            &record.payload,
            &plan,
            &mut progress,
            &mut record.revision,
            self.now(),
        )?;

        // 6. Final settlement check.
        if progress.outcome(&plan).is_some() {
            self.finish_dag(request_id, &record.payload, &plan, &progress, self.now())?;
        }
        Ok(())
    }

    pub(super) fn check_and_expire_deadline(
        &self,
        request_id: &str,
        plan: &Plan,
        progress: &mut Progress,
        revision: &mut u64,
        now: u64,
    ) -> Result<bool, DagDriverError> {
        let Some(started_at) = progress.started_at_ms() else {
            return Ok(false);
        };
        if now.saturating_sub(started_at) < self.config.deadline_ms {
            return Ok(false);
        }
        progress.expire(plan);
        *revision = self.save_progress(request_id, *revision, progress, now)?;
        Ok(true)
    }

    fn process_definitions(
        &self,
        request_id: &str,
        plan: &Plan,
        progress: &mut Progress,
        revision: &mut u64,
    ) -> Result<(), DagDriverError> {
        let max_steps = plan.modules().count();
        for _ in 0..max_steps {
            if progress.outcome(plan).is_some() {
                return Ok(());
            }
            let now = self.now();
            // Pick interrupted (Building) definitions first, then newly ready ones.
            let next_def: Option<String> = progress
                .running(plan)
                .into_iter()
                .chain(progress.ready(plan))
                .find(|name| {
                    plan.module(name)
                        .is_some_and(|m| m.role == Role::Definitions)
                })
                .map(str::to_owned);
            let Some(module_name) = next_def else {
                return Ok(());
            };
            let Some(module) = plan.module(&module_name) else {
                continue;
            };
            let Some(order) = progress.order(plan, &module_name) else {
                continue;
            };

            if progress.start(plan, &module_name).is_err() {
                continue;
            }
            progress.start_clock(now);
            let has_attempt = progress
                .begin_compile(plan, &module_name)
                .unwrap_or_default();
            if !has_attempt {
                let _ = progress.fail(
                    plan,
                    &module_name,
                    FailureClass::Environment,
                    "center definition compile attempts exhausted",
                );
                *revision = self.save_progress(request_id, *revision, progress, now)?;
                continue;
            }
            // Persist `Building` + incremented `central_attempts` BEFORE invoking the compiler
            // so a process crash during compilation is accounted for on restart.
            *revision = self.save_progress(request_id, *revision, progress, now)?;

            let raw_source =
                match self
                    .store
                    .dag_source(&self.config.lane_id, request_id, &module.source_sha256)
                {
                    Ok(src) => src,
                    Err(StoreError::DatabaseCorrupt(msg)) => {
                        return Err(DagDriverError::Store(StoreError::DatabaseCorrupt(msg)));
                    }
                    Err(err) => {
                        let _ = progress.fail(
                            plan,
                            &module_name,
                            FailureClass::Environment,
                            &format!("cannot load definitions source: {err}"),
                        );
                        *revision = self.save_progress(request_id, *revision, progress, now)?;
                        continue;
                    }
                };
            let Some(assembled_source) = plan.assemble(&module_name, &raw_source) else {
                let _ = progress.fail(
                    plan,
                    &module_name,
                    FailureClass::Environment,
                    "cannot assemble definitions source",
                );
                *revision = self.save_progress(request_id, *revision, progress, now)?;
                continue;
            };
            let upstream_olean_dirs = match self.upstream_olean_dirs(request_id, plan, &module_name)
            {
                Ok(dirs) => dirs,
                Err(err) => {
                    let _ = progress.fail(
                        plan,
                        &module_name,
                        FailureClass::Environment,
                        &format!("missing upstream artifacts: {err}"),
                    );
                    *revision = self.save_progress(request_id, *revision, progress, now)?;
                    continue;
                }
            };

            let compile_result = self.compiler.compile_definition(DefinitionCompileRequest {
                environment_id: self.config.environment_id.clone(),
                module_name: module_name.clone(),
                assembled_source,
                upstream_olean_dirs,
            });
            let after_compile = self.now();
            match compile_result {
                Ok(compiled) => {
                    let artifact_sha256 = sha256_hex(&compiled.raw_kproof_bytes);
                    if !is_valid_sha256_hex(&compiled.public_olean_blake3) {
                        let _ = progress.fail(
                            plan,
                            &module_name,
                            FailureClass::Environment,
                            "compiler returned invalid public_olean_blake3",
                        );
                        *revision =
                            self.save_progress(request_id, *revision, progress, after_compile)?;
                        continue;
                    }
                    self.persist_definition_artifact(
                        request_id,
                        &module_name,
                        &artifact_sha256,
                        &compiled,
                    )?;
                    let cert = Certificate {
                        module_name: module_name.clone(),
                        artifact_sha256,
                        dependencies: order.dependencies,
                        theorems: BTreeMap::new(),
                        axioms: BTreeSet::new(),
                        assumed: BTreeMap::new(),
                    };
                    if let Err(err) = progress.seal(plan, &cert) {
                        let _ = progress.fail(
                            plan,
                            &module_name,
                            FailureClass::Environment,
                            &format!("failed to seal definitions module: {err}"),
                        );
                    }
                    *revision =
                        self.save_progress(request_id, *revision, progress, after_compile)?;
                }
                Err(CompileError::SourceRejected(detail)) => {
                    let _ = progress.fail(plan, &module_name, FailureClass::ProofRejected, &detail);
                    *revision =
                        self.save_progress(request_id, *revision, progress, after_compile)?;
                }
                Err(CompileError::ResourceLimit(detail)) => {
                    let _ = progress.fail(plan, &module_name, FailureClass::ResourceLimit, &detail);
                    *revision =
                        self.save_progress(request_id, *revision, progress, after_compile)?;
                }
                Err(CompileError::Shutdown) => {
                    // Audit HIGH #6: stop cleanly without failing the DAG on graceful shutdown.
                    return Ok(());
                }
                Err(CompileError::Inconclusive(detail)) => {
                    // Audit HIGH #6: leave the module `Building` with the attempt already
                    // recorded by `begin_compile` so subsequent passes retry up to
                    // `MAX_CENTRAL_ATTEMPTS` before exhausting.
                    tracing::warn!(
                        target: LOG_TARGET,
                        lane = %self.config.lane_id,
                        request_id,
                        module = %module_name,
                        %detail,
                        "inconclusive definitions compilation; will retry on next pass"
                    );
                    return Ok(());
                }
            }
        }
        Ok(())
    }
}
