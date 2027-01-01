use super::{header, CanaryStock, FormalLimit, Metrics, NODE_SEEN};
use std::fmt::Write;
use std::sync::atomic::Ordering;
use std::sync::PoisonError;

impl Metrics {
    /// Prometheus text format.
    pub fn render(&self, out: &mut String) {
        for (name, kind, help, value) in [
            (
                "pmev_edge_claims_queued_total",
                "counter",
                "Worker polls queued for dispatch.",
                self.edge_claims_queued.get(),
            ),
            (
                "pmev_idle_formal_leases_total",
                "counter",
                "Formal probation leases claimed without a business pick, including retries.",
                self.idle_formal_leases.get(),
            ),
            (
                "pmev_idle_formal_no_sample_total",
                "counter",
                "Eligible idle checks without a usable question, by lane attempt.",
                self.idle_formal_no_sample.get(),
            ),
            (
                "pmev_draft_probes_assigned_total",
                "counter",
                "Internal draft probes leased.",
                self.draft_probes_assigned.get(),
            ),
            (
                "pmev_draft_probes_promoted_total",
                "counter",
                "Workers admitted to ordinary drafts only.",
                self.draft_probes_promoted.get(),
            ),
            (
                "pmev_draft_probes_blocked_total",
                "counter",
                "Workers blocked from drafts after a confirmed false pass.",
                self.draft_probes_blocked.get(),
            ),
            (
                "pmev_draft_probes_deferred_total",
                "counter",
                "Draft probes not issued after an inconclusive central check.",
                self.draft_probes_deferred.get(),
            ),
            (
                "pmev_scheduler_backfill_dispatches_total",
                "counter",
                "Worker leases issued within a reserved start horizon.",
                self.scheduler_backfill_dispatches.get(),
            ),
            (
                "pmev_scheduler_backfill_reservations_total",
                "counter",
                "New worker reservations for a waiting job.",
                self.scheduler_backfill_reservations.get(),
            ),
            (
                "pmev_scheduler_best_fit_hits_total",
                "counter",
                "Non-canary leases issued on the exact minimum tier.",
                self.scheduler_best_fit_hits.get(),
            ),
            (
                "pmev_r2_packs_enabled",
                "gauge",
                "The center has private pack delivery enabled.",
                self.r2_packs_enabled.load(Ordering::Relaxed),
            ),
            (
                "pmev_r2_uploads_enabled",
                "gauge",
                "The center offers direct uploads for eligible KProofs.",
                self.r2_uploads_enabled.load(Ordering::Relaxed),
            ),
            (
                "pmev_r2_pack_grants_total",
                "counter",
                "Private pack grants issued on claims, not a download count.",
                self.r2_pack_grants.get(),
            ),
            (
                "pmev_r2_upload_tickets_total",
                "counter",
                "Signed certificate PUT tickets issued including retries.",
                self.r2_upload_tickets.get(),
            ),
            (
                "pmev_r2_uploads_staged_total",
                "counter",
                "R2 certificates recorded for review, not mathematical passes.",
                self.r2_uploads_staged.get(),
            ),
            (
                "pmev_r2_upload_bytes_total",
                "counter",
                "Encoded bytes in R2 certificates recorded for review.",
                self.r2_upload_bytes.get(),
            ),
            (
                "pmev_r2_upload_errors_total",
                "counter",
                "Failed requests to enabled R2 upload endpoints.",
                self.r2_upload_errors.get(),
            ),
        ] {
            header(out, name, kind, help);
            let _ = writeln!(out, "{name} {value}");
        }
        header(
            out,
            "pmev_http_requests_total",
            "counter",
            "Answered HTTP requests.",
        );
        let requests = self.requests.lock().unwrap_or_else(PoisonError::into_inner);
        for ((listener, endpoint, status), count) in requests.iter() {
            let _ = writeln!(
                out,
                "pmev_http_requests_total{{listener=\"{listener}\",endpoint=\"{endpoint}\",status=\"{status}\"}} {count}"
            );
        }
        drop(requests);
        header(
            out,
            "pmev_central_reviews_total",
            "counter",
            "Central reviews by result.",
        );
        let reviews = self.reviews.lock().unwrap_or_else(PoisonError::into_inner);
        for (result, count) in reviews.iter() {
            let _ = writeln!(
                out,
                "pmev_central_reviews_total{{result=\"{result}\"}} {count}"
            );
        }
        drop(reviews);
        let central = self.central.lock().unwrap_or_else(PoisonError::into_inner);
        header(
            out,
            "pmev_central_review_attached",
            "gauge",
            "0 means that proofs of the environment wait and none is signed as passed.",
        );
        for (environment, attached) in &central.0 {
            let _ = writeln!(
                out,
                "pmev_central_review_attached{{environment=\"{environment}\"}} {}",
                u8::from(*attached)
            );
        }
        header(
            out,
            "pmev_certificates_waiting",
            "gauge",
            "Delivered certificates without a verdict.",
        );
        let _ = writeln!(out, "pmev_certificates_waiting {}", central.1);
        drop(central);
        for (name, help, counter) in [
            (
                "pmev_kernel_disagreements_total",
                "Proofs that one kernel accepts and the other refuses. Look at each.",
                &self.kernel_disagreements,
            ),
            (
                "pmev_quarantine_callbacks_delivered_total",
                "Quarantine notices the Host confirmed.",
                &self.callback_delivered,
            ),
            (
                "pmev_quarantine_callbacks_demoted_zero_total",
                "Confirmed notices for which the Host demoted no token.",
                &self.callback_demoted_zero,
            ),
            (
                "pmev_quarantine_callbacks_failed_total",
                "Failed attempts to deliver a quarantine notice.",
                &self.callback_failed,
            ),
            (
                "pmev_leases_reaped_total",
                "Leases that ended because they expired.",
                &self.leases_reaped,
            ),
            (
                "pmev_canaries_caught_total",
                "Canaries correctly reported as failing.",
                &self.canaries_caught,
            ),
            (
                "pmev_canaries_false_pass_total",
                "Canaries reported as passing. Each quarantines a worker.",
                &self.canaries_false_pass,
            ),
            (
                "pmev_canaries_void_total",
                "Canary results dropped because the central environment changed.",
                &self.canaries_void,
            ),
        ] {
            header(out, name, "counter", help);
            let _ = writeln!(out, "{name} {}", counter.get());
        }
        let lanes = self
            .canary_lanes
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        header(
            out,
            "pmev_canary_checker_attached",
            "gauge",
            "0 means that nodes of the lane are not tested with canaries.",
        );
        for (lane, state) in lanes.iter() {
            let attached = u8::from(!matches!(
                state,
                CanaryStock::UnsupportedLane | CanaryStock::CheckerUnavailable
            ));
            let _ = writeln!(
                out,
                "pmev_canary_checker_attached{{lane=\"{lane}\"}} {attached}"
            );
        }
        header(
            out,
            "pmev_canaries_ready",
            "gauge",
            "Confirmed, unassigned formal canaries in stock. Draft traffic cannot seed this stock.",
        );
        for (lane, state) in lanes.iter() {
            let _ = writeln!(
                out,
                "pmev_canaries_ready{{lane=\"{lane}\"}} {}",
                state.ready()
            );
        }
        header(
            out,
            "pmev_canary_stock_status",
            "gauge",
            "Current formal canary inventory status. One reason per lane.",
        );
        for (lane, state) in lanes.iter() {
            let _ = writeln!(
                out,
                "pmev_canary_stock_status{{lane=\"{lane}\",reason=\"{}\"}} 1",
                state.reason()
            );
        }
        drop(lanes);
        header(
            out,
            "pmev_toolchain_nodes",
            "gauge",
            "Trusted nodes that offer the toolchain. At 0 its jobs find no node.",
        );
        let mut toolchains = self
            .toolchains
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for (name, nodes) in toolchains.iter_mut() {
            nodes.retain(|_, seen| seen.elapsed() < NODE_SEEN);
            let _ = writeln!(
                out,
                "pmev_toolchain_nodes{{toolchain=\"{name}\"}} {}",
                nodes.len()
            );
        }
        drop(toolchains);
        header(
            out,
            "pmev_central_members",
            "gauge",
            "Configured members whose nodes count as machines of the center.",
        );
        let _ = writeln!(out, "pmev_central_members {}", self.central_members.get());
        header(
            out,
            "pmev_members_without_formal_jobs",
            "gauge",
            "Members that get no formal jobs for a while, by reason.",
        );
        let mut limited = self
            .formal_limits
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        limited.retain(|_, seen| seen.elapsed() < NODE_SEEN);
        for reason in [FormalLimit::Certificates, FormalLimit::Faults] {
            let members = limited.keys().filter(|(of, _)| *of == reason).count();
            let _ = writeln!(
                out,
                "pmev_members_without_formal_jobs{{reason=\"{}\"}} {members}",
                reason.as_str()
            );
        }
        drop(limited);
        header(
            out,
            "pmev_trust_root_version",
            "gauge",
            "Active pack trust root version (0 when pack trust root is not configured).",
        );
        let _ = writeln!(
            out,
            "pmev_trust_root_version {}",
            self.trust_root_version.load(Ordering::Relaxed)
        );
        header(
            out,
            "pmev_outdated_trust_root_heartbeats_total",
            "counter",
            "Heartbeats from nodes holding a missing or outdated pack trust root version.",
        );
        let _ = writeln!(
            out,
            "pmev_outdated_trust_root_heartbeats_total {}",
            self.outdated_trust_root_heartbeats.get()
        );
        header(
            out,
            "pmev_outdated_trust_root_nodes",
            "gauge",
            "Recently seen nodes reporting a missing or outdated pack trust root version.",
        );
        let mut outdated = self
            .outdated_trust_root_nodes
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        outdated.retain(|_, seen| seen.elapsed() < NODE_SEEN);
        let _ = writeln!(out, "pmev_outdated_trust_root_nodes {}", outdated.len());
    }
}
