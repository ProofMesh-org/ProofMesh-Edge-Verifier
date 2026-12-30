//! Submission checks, replay handling and result commitment for both transports.

use super::upload::Upload;
use super::vault::VaultHold;
use super::{blocking, message, sha256_hex, Caller, Edge, EdgeError, PendingSubmission, Shared};
use crate::now_ms;
use crate::scheduling::ResourceReportEffect;
use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::http::HeaderMap;
use axum::response::Response;
use pmev_arbiter::guard_v2::{guard, GuardInput};
use pmev_contract::edge_v2::{
    EdgeMessage, EdgeResult, LeaseRef, OomReport, SubmitResultRequest, SubmitResultResponse,
    EDGE_PROTOCOL_VERSION,
};
use pmev_contract::pm_v1::{sanitize_detail, FailureClass, LeanPayload, DRAFT_CAPABILITY};
use pmev_store::{ResourceDecision, StoreError, Submission, SubmitReply, WorkerReport};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

/// A formal failure counts when this many members report it.
const FAILURE_CONFIRMATIONS: u32 = 2;

/// Report for the store. `payload` is absent when only a recorded answer is wanted;
/// the report is not stored then. `resource` decides what follows a report of too
/// little memory.
fn worker_report(
    result: &EdgeResult,
    payload: Option<&LeanPayload>,
    resource: impl FnOnce(&OomReport) -> Result<WorkerReport, EdgeError>,
) -> Result<WorkerReport, EdgeError> {
    let clean = |text: &Option<String>| text.as_deref().and_then(sanitize_detail);
    Ok(match result {
        EdgeResult::Failed(r) => {
            // Positions refer to the assembled source; the submitter knows only his own.
            let guarded = payload.and_then(|p| guard(&GuardInput::from_payload(p)).ok());
            let text = match guarded {
                Some(guarded) => guarded.remap_diagnostic(&r.diagnostics),
                None => r.diagnostics.clone(),
            };
            WorkerReport::Failed {
                detail: sanitize_detail(&text).unwrap_or_else(|| "compilation failed".into()),
                confirmations: FAILURE_CONFIRMATIONS,
            }
        }
        EdgeResult::OomExceededTier(r) => resource(r)?,
        EdgeResult::InfraFault(r) => WorkerReport::InfraFault {
            failure_class: r.failure_class,
            detail: clean(&r.detail),
        },
        EdgeResult::DraftPassed(r) => WorkerReport::DraftPassed {
            detail: clean(&r.diagnostics),
        },
        EdgeResult::KproofUploaded(r) => WorkerReport::KproofUploaded {
            sha256: r.kproof_sha256.clone(),
            size_bytes: r.kproof_size_bytes,
        },
        // No job asks for it.
        EdgeResult::QuorumReceipt(_) => return Err(EdgeError::INVALID),
    })
}

pub(super) async fn submit_result(
    State(edge): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, EdgeError> {
    let caller = edge.admit(peer, &headers, Duration::ZERO).await?;
    let (meta, upload) = Upload::open(&headers, body, edge.config.upload_timeouts).await?;
    let (request, checked) = match edge.check_submission(&caller, &meta).await {
        Ok(checked) => checked,
        Err(error) => {
            upload.discard().await;
            return Err(error);
        }
    };
    let reply = match checked {
        Checked::Known(reply) => {
            upload.discard().await;
            reply
        }
        Checked::New(pending) => {
            let vault_hold = edge.receive_attachments(&caller, &request, upload).await?;
            edge.commit_submission(*pending, vault_hold).await?
        }
    };
    submit_response(reply)
}

pub(super) fn submit_response(reply: SubmitReply) -> Result<Response, EdgeError> {
    let disposition = reply.outcome.disposition();
    message(&SubmitResultResponse {
        protocol_version: EDGE_PROTOCOL_VERSION,
        disposition,
        retain_kproof_until_ms: None,
    })
}

pub(super) enum Checked {
    /// Recorded before; the answer is repeated.
    Known(SubmitReply),
    New(Box<PendingSubmission>),
}

impl Edge {
    /// One commit, replay and review path for both attachment transports.
    /// Computes side-effecting failure/resource reports only after attachments
    /// are received, commits `center_confirms` atomically with `store.submit`,
    /// applies scheduler budget/hold-back mutations only on a committed
    /// non-replayed submission, and deletes any newly stored unused Vault file
    /// if commit fails.
    pub(super) async fn commit_submission(
        self: &Arc<Self>,
        pending: PendingSubmission,
        vault_hold: Option<VaultHold>,
    ) -> Result<SubmitReply, EdgeError> {
        let shared = self.clone();
        let request_id = pending.lease.request_id.clone();
        let reply = blocking(&self.writes, move || {
            let cleanup = |hold: Option<VaultHold>| {
                if let Some(hold) = hold {
                    let sha256 = hold.into_sha256();
                    let _ = shared
                        .vault
                        .remove_if_unused(&sha256, || shared.store.certificate_is_needed(&sha256));
                }
            };
            let mut resource_effect: Option<ResourceReportEffect> = None;
            let report =
                match worker_report(&pending.message.result, Some(&pending.payload), |oom| {
                    let held = shared.store.find_lease(&pending.lease.lease_id)?;
                    let held = held.ok_or(EdgeError::STALE)?;
                    let (worker_report, effect) = shared.scheduler.prepare_resource_report(
                        &held,
                        &pending.message.worker_id,
                        pending.central,
                        oom,
                    )?;
                    resource_effect = Some(effect);
                    Ok(worker_report)
                }) {
                    Ok(report) => report,
                    Err(error) => {
                        cleanup(vault_hold);
                        return Err(error);
                    }
                };
            let confirm_failure_at_center =
                if matches!(report, WorkerReport::Failed { .. }) && !pending.central {
                    match shared.should_ask_center(&pending.lease) {
                        Ok(ask) => ask,
                        Err(error) => {
                            cleanup(vault_hold);
                            return Err(error);
                        }
                    }
                } else {
                    false
                };
            if !pending.central
                && matches!(
                    report,
                    WorkerReport::InfraFault {
                        failure_class: FailureClass::ResourceLimit,
                        ..
                    }
                )
            {
                let held = shared
                    .store
                    .find_lease(&pending.lease.lease_id)?
                    .ok_or(EdgeError::STALE)?;
                resource_effect = Some(shared.scheduler.prefer_center_once(&held));
            }
            let lease_id = pending.lease.lease_id.clone();
            let submission = Submission {
                lease: pending.lease,
                worker_id: pending.message.worker_id,
                digest: pending.digest,
                report,
            };
            match shared.store.submit_with_center_confirmation(
                submission,
                confirm_failure_at_center,
                now_ms(),
            ) {
                Ok(reply) => {
                    if !reply.replayed {
                        if let Some(effect) = resource_effect {
                            shared.scheduler.commit_resource_report(effect);
                        }
                    }
                    shared.chunks.forget(&lease_id);
                    drop(vault_hold);
                    Ok(reply)
                }
                Err(error) => {
                    cleanup(vault_hold);
                    Err(error.into())
                }
            }
        })
        .await?;
        if !reply.replayed {
            self.announce(&request_id, &reply.outcome);
            self.judge.notify_one();
        }
        Ok(reply)
    }

    /// Everything that can be decided before the attachments arrive, without
    /// mutating the store, vault, or scheduler. Unstarted (`Claimed`) leases are
    /// rejected immediately with `409 not_started`.
    pub(super) async fn check_submission(
        self: &Arc<Self>,
        caller: &Caller,
        meta: &[u8],
    ) -> Result<(SubmitResultRequest, Checked), EdgeError> {
        let request = SubmitResultRequest::decode(meta)?;
        if request.worker_id != caller.identity.worker_id {
            return Err(EdgeError::UNAUTHORIZED);
        }
        let trusted = caller.identity.trusted;
        let central = self.is_central(&caller.identity);
        let (edge, message) = (self.clone(), request.clone());
        let checked = blocking(&self.writes, move || {
            let lease = edge.resolve(&message.lease)?;
            let digest = sha256_hex(&message.encode()?);
            // Both calls use one time: a lease that is over for the first cannot be
            // alive for the second, which would record a result without attachments.
            let now = now_ms();
            match edge.store.started_payload(&lease, &message.worker_id, now) {
                Ok(payload) => {
                    let capability = &payload.request.capability;
                    if !message.result.fits_capability(capability)
                        || matches!(message.result, EdgeResult::QuorumReceipt(_))
                    {
                        return Err(EdgeError::INVALID);
                    }
                    if capability != DRAFT_CAPABILITY && !trusted {
                        return Err(EdgeError::UNAUTHORIZED);
                    }
                    edge.check_size(&message.result)?;
                    Ok(Checked::New(Box::new(PendingSubmission {
                        lease,
                        message,
                        digest,
                        payload,
                        central,
                    })))
                }
                Err(StoreError::StaleLease(_)) => {
                    let report = worker_report(&message.result, None, |_| {
                        // Only the digest of a repeated result is looked at.
                        Ok(WorkerReport::OomExceededTier {
                            detail: String::new(),
                            next: ResourceDecision::Finish,
                            exclude_member: false,
                            state: "none".into(),
                        })
                    })?;
                    let submission = Submission {
                        lease,
                        worker_id: message.worker_id,
                        digest,
                        report,
                    };
                    Ok(Checked::Known(edge.store.submit(submission, now)?))
                }
                Err(error) => Err(error.into()),
            }
        })
        .await?;
        Ok((request, checked))
    }

    pub(super) fn check_size(&self, result: &EdgeResult) -> Result<(), EdgeError> {
        match result {
            EdgeResult::KproofUploaded(report)
                if report.kproof_size_bytes > self.config.max_kproof_bytes =>
            {
                Err(EdgeError::TOO_LARGE)
            }
            _ => Ok(()),
        }
    }

    /// Two members may agree on the failure of a good proof. While a machine of the center
    /// can try it, only that one decides, see decision D41. Read-only check; the DB flag
    /// is applied atomically inside [`pmev_store::Store::submit_with_center_confirmation`].
    fn should_ask_center(&self, lease: &LeaseRef) -> Result<bool, EdgeError> {
        let held = self.store.find_lease(&lease.lease_id)?;
        let Some(held) = held.filter(|held| !held.canary) else {
            return Ok(false);
        };
        let Some(job) = self.store.job(&held.lane_id, &lease.request_id)? else {
            return Ok(false);
        };
        let environment = &job.request.environment_id;
        Ok(self
            .scheduler
            .center_can_run(environment, job.schedule.min_memory_tier))
    }
}
