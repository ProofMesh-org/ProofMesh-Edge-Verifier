//! Prepare a claimed job for delivery or settle a permanent refusal.

use super::assign::{self, build_assignment_with_dependencies, Refusal};
use super::dispatch::Offer;
use super::{blocking, strategy_b, Edge, EdgeError, LOG_TARGET, TROUBLE_PAUSE_MS};
use crate::now_ms;
use pmev_cas::fetch_policy::ArtifactFetchPolicy;
use pmev_contract::edge_v2::EdgeMessage;
use pmev_contract::pm_v1::{sanitize_detail, FailureClass};
use pmev_store::{StoreError, WorkerProfile};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;

pub(super) enum Prepared {
    Ready(Vec<u8>, u64),
    /// The job can never be handed out.
    Refused(Refusal),
    /// It cannot be read right now.
    Trouble,
}

/// Reading this job failed in a way that may pass or that an operator can repair. A busy or stopped store
/// says nothing about the job, and a damaged database ends all work.
fn is_trouble(error: &StoreError) -> bool {
    matches!(
        error,
        StoreError::Io(_) | StoreError::Sqlite(_) | StoreError::BadRecord(_) | StoreError::Panicked
    )
}

impl Edge {
    pub(super) async fn prepare(
        self: &Arc<Self>,
        offer: &Offer,
        profile: WorkerProfile,
        memory_cap_mb: u32,
        restricted: bool,
    ) -> Result<Prepared, EdgeError> {
        let (edge, claimed) = (self.clone(), offer.claimed.clone());
        blocking(&self.reads, move || {
            let lease = &claimed.lease;
            let payload = edge
                .store
                .leased_payload(&lease.lease_ref(), &lease.worker_id, now_ms());
            let payload = match payload {
                // Gone or altered. No other node would fare better.
                Err(StoreError::Corrupt(_)) => {
                    tracing::error!(target: LOG_TARGET, "a stored payload cannot be used");
                    return Ok(Prepared::Refused(Refusal::Fault("payload_unusable".into())));
                }
                Err(error) if is_trouble(&error) => {
                    tracing::error!(target: LOG_TARGET, "a stored payload cannot be read");
                    return Ok(Prepared::Trouble);
                }
                payload => payload?,
            };
            let env_id = &claimed.job.request.environment_id;
            if restricted {
                // Check the actual payload before any download grant or
                // extension resolution. Only a center-authored probe may
                // omit the originating submitter.
                let probe = claimed.job.schedule.canary_kind.as_deref() == Some("formal_probe");
                // leased_payload deliberately erases this identity. Use
                // the job row captured by the fenced lease transaction.
                let submitter = claimed.job.submitter_member_id.as_deref();
                if claimed.job.lane_id != "L1"
                    || payload.request.capability != "lean4:l1"
                    || payload.request != claimed.job.request
                    || payload.allow_sorry || payload.target_module.is_some()
                    || !payload.required_modules.is_empty()
                    || !edge.lanes.iter().any(|l| l.id == "L1" && !l.private_packs && l.environment == *env_id)
                    || submitter.map_or(!probe, |id| id.is_empty() || id.eq_ignore_ascii_case(&profile.member_id))
                    || claimed.job.schedule.est_peak_ram_mb > memory_cap_mb
                {
                    return Err(EdgeError::busy(TROUBLE_PAUSE_MS / 1000));
                }
            }
            let assembled = match edge.config.environments.get(env_id) {
                Some(environment) => {
                    let dag = payload.request.capability == pmev_scheduler::dag_l2::MODULE_CAPABILITY;
                    let extra_plan = if dag {
                        let driver = edge.dag_driver.as_ref().and_then(|hook| hook.get());
                        let Some(driver) = driver else {
                            return Ok(Prepared::Trouble);
                        };
                        match assign::dag_dependencies(driver, &claimed, &payload, environment) {
                            Ok(deps) => Some(deps),
                            Err(crate::dag_driver::DagDriverError::Store(err)) if is_trouble(&err) => {
                                return Ok(Prepared::Trouble);
                            }
                            Err(_) => return Ok(Prepared::Refused(Refusal::Fault(
                                "dag_dispatch_unavailable".into(),
                            ))),
                        }
                    } else if payload.required_modules.is_empty() {
                        None
                    } else {
                        match edge.extensions.plan(
                            edge.packs.as_deref(), environment, &payload, lease, now_ms(),
                        ) {
                            Ok(Some(plan)) => Some(plan),
                            Err(()) => return Ok(Prepared::Trouble),
                            Ok(None) => {
                                let req = strategy_b::PlanRequest {
                                    store: &edge.store,
                                    environment_id: env_id,
                                    environment,
                                    extension_packs: &environment.extension_packs,
                                    required_modules: &payload.required_modules,
                                    pack_index: edge.packs.as_deref(),
                                    catalog: edge.module_catalog.as_deref(),
                                    policy: ArtifactFetchPolicy::default(),
                                    // D20 / D38 §2-3 / Audit HIGH #4: keep source-compile disabled
                                    // on live relocated packs until worker-side relocation + full D7
                                    // triad verification and fallback-to-pack download are wired.
                                    allow_source_compile: false,
                                };
                                match strategy_b::plan_dependencies(&req, |key| {
                                    edge.scheduler.worker_has_key(&lease.worker_id, key)
                                }) {
                                    Ok(plan) => Some(plan),
                                    Err(strategy_b::StrategyBError::DependencyUnavailable(_)) => {
                                        return Ok(Prepared::Refused(Refusal::Fault(
                                            "dependency_unavailable".into(),
                                        )));
                                    }
                                    Err(strategy_b::StrategyBError::ManifestsPending(_)) => {
                                        tracing::warn!(target: LOG_TARGET,
                                            environment = %env_id,
                                            "base pack manifests not yet loaded; postponing job with required_modules"
                                        );
                                        return Ok(Prepared::Trouble);
                                    }
                                    Err(strategy_b::StrategyBError::Store(_)) => {
                                        tracing::error!(target: LOG_TARGET, "strategy-b module lookup failed");
                                        return Ok(Prepared::Trouble);
                                    }
                                }
                            }
                        }
                    };
                    // A newly configured private pack might still be loading
                    // or undergoing trust-root rotation. Wait at the source
                    // instead of charging repeated download faults to workers.
                    if let Some(storage) = &edge.config.r2 {
                        let mut required = environment.base_packs.iter().chain(
                            extra_plan.iter().flat_map(|plan| plan.precompiled_modules.iter().map(|module| &module.pack))
                        );
                        if required.any(|pack| storage.is_private(pack)
                            && edge.packs.as_ref().and_then(|index| index.manifest(&pack.bao_root)).is_none())
                        {
                            return Err(EdgeError::busy(TROUBLE_PAUSE_MS / 1000));
                        }
                    }
                    let lane = &claimed.job.lane_id;
                    let handle = edge.handles.seal(lane, &lease.request_id, lease.epoch);
                    // The same input would panic for every node.
                    catch_unwind(AssertUnwindSafe(|| {
                        let mut assignment = build_assignment_with_dependencies(
                            &claimed,
                            handle,
                            &payload,
                            environment,
                            &profile,
                            memory_cap_mb,
                            extra_plan,
                        )?;
                        edge.p2p.enrich_dependency_plan(
                            &lease.worker_id,
                            &mut assignment.dependency_plan,
                            now_ms(),
                            |worker, key| edge.scheduler.worker_has_key(worker, key),
                        );
                        let grants = match &edge.config.r2 {
                            _ if restricted => 0,
                            None => 0,
                            Some(r2) => r2.grant(&mut assignment.dependency_plan)
                                .map_err(|_| Refusal::Fault("r2_pack_configuration".into()))?,
                        };
                        assignment
                            .encode()
                            .map(|bytes| (bytes, grants))
                            .map_err(|_| Refusal::Fault("assignment_not_encodable".into()))
                    }))
                    .unwrap_or_else(|_| Err(Refusal::Fault("assignment_failed".into())))
                }
                None => Err(Refusal::Fault("environment_not_configured".into())),
            };
            // A large closure can outlive the reservation during assembly.
            if payload.request.capability == pmev_scheduler::dag_l2::MODULE_CAPABILITY
                && assembled.is_ok()
            {
                edge.store.leased_payload(&lease.lease_ref(), &lease.worker_id, now_ms())?;
            }
            Ok(assembled.map_or_else(Prepared::Refused, |(bytes, count)| Prepared::Ready(bytes, count)))
        })
        .await
    }

    /// End a job that cannot be handed out.
    pub(super) async fn refuse(&self, offer: Offer, refusal: Refusal) -> Result<(), EdgeError> {
        let store = self.store.clone();
        let lease = offer.claimed.lease.clone();
        // Submitting would count as a result of the node, which has not seen the job.
        let refusal = match refusal {
            Refusal::Rejected(detail) if offer.claimed.job.schedule.canary_kind.is_some() => {
                Refusal::Fault(detail)
            }
            refusal => refusal,
        };
        tracing::warn!(target: LOG_TARGET, lane = %offer.claimed.job.lane_id, "a job was not offered and is settled");
        let settled = blocking(&self.writes, move || {
            let (reference, worker_id) = (lease.lease_ref(), lease.worker_id);
            let now = now_ms();
            Ok(match refusal {
                Refusal::Fault(detail) => store.abandon(
                    &reference,
                    &worker_id,
                    FailureClass::Environment,
                    &sanitize_detail(&detail).unwrap_or_default(),
                    now,
                )?,
                // The center itself found the violation, which is confirmation enough.
                Refusal::Rejected(detail) => {
                    let detail = sanitize_detail(&detail).unwrap_or_default();
                    store.reject(&reference, &worker_id, &detail, now)?
                }
            })
        })
        .await;
        let request_id = offer.claimed.job.request.request_id.clone();
        match settled {
            Ok(outcome) => {
                offer.keep();
                self.announce(&request_id, &outcome);
                Ok(())
            }
            Err(error) => {
                offer.postpone(TROUBLE_PAUSE_MS);
                Err(error)
            }
        }
    }
}
