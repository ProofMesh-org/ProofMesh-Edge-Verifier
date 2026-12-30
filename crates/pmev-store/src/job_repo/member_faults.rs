//! Member fault accounting and dispatch throttling queries.

use super::{MemberFaultStatus, MemberFaults};
use crate::convert::{int, small};
use crate::db::Store;
use crate::error::Result;
use rusqlite::params;

impl Store {
    /// How reliable a member was across jobs since the given time. Canaries count like
    /// other jobs; drafts, lack of memory, trouble of the center, and honest wall-clock
    /// timeouts do not count against the member.
    ///
    /// **Security invariant (anti-timeout-spoofing D33 redline)**:
    /// An explicit `timeout` report (`lease_state = 'faulted'`) is exempted ONLY when ALL
    /// of the following hold:
    ///   1. `j.canary_kind IS NULL` (timing out on a canary is always blamed),
    ///   2. `(l.released_at_ms - l.started_at_ms) >= (j.timeout_secs * 900)` (at least 90%
    ///      of the wall-clock timeout actually elapsed; early/instant spoofs are blamed
    ///      immediately even while the job is still pending), AND
    ///   3. The job is either still awaiting center confirmation (`NOT IN ('completed',
    ///      'exhausted')`) or settled as a genuine confirmed `infra_fault/timeout`.
    ///
    /// If a malicious untrusted node lies and reports `timeout` on an easy job that the
    /// trusted center subsequently proves (`passed`) or refutes (`failed`), condition (3)
    /// becomes false and the lease IS charged as a fault, triggering D33 throttling.
    /// Silent/abandoned leases (`lease_state = 'expired'`) are always charged as faults.
    pub fn member_faults(&self, member_id: &str, since_ms: u64) -> Result<MemberFaults> {
        let since = int(since_ms)?;
        self.read(|conn| {
            let (runs, faults) = conn
                .prepare_cached(
                    "SELECT COUNT(*), COALESCE(SUM(
                        l.fault
                        AND l.reported_failure_class IS NOT 'resource_limit'
                        AND NOT (
                            l.lease_state = 'faulted'
                            AND l.reported_failure_class = 'timeout'
                            AND j.canary_kind IS NULL
                            AND l.released_at_ms IS NOT NULL
                            AND (l.released_at_ms - l.started_at_ms) >= (j.timeout_secs * 900)
                            AND (
                                j.state NOT IN ('completed', 'exhausted')
                                OR (j.outcome = 'infra_fault' AND j.failure_class = 'timeout')
                            )
                        )), 0)
                     FROM job_leases l JOIN jobs j USING (job_id)
                     WHERE l.member_id = ?1 COLLATE NOCASE AND l.started_at_ms >= ?2
                       AND l.ip_prefix_16 <> 'center'
                       AND j.capability <> 'lean4:l1-draft'",
                )?
                .query_row(params![member_id, since], |r| Ok((r.get(0)?, r.get(1)?)))?;
            let hoarded: i64 = conn
                .prepare_cached(
                    "SELECT COUNT(*) FROM job_leases l JOIN jobs j USING (job_id)
                     WHERE l.hoarded AND l.member_id = ?1 COLLATE NOCASE
                       AND l.released_at_ms >= ?2 AND j.capability <> 'lean4:l1-draft'",
                )?
                .query_row(params![member_id, since], |r| r.get(0))?;
            Ok(MemberFaults {
                runs: small(runs).saturating_add(small(hoarded)),
                faults: small(faults).saturating_add(small(hoarded)),
            })
        })
    }

    /// Fast D33 claim pre-check aligned with `idx_leases_member_faults` (migration v4):
    /// computes both countable faults and in-flight unconfirmed formal timeouts in a single
    /// partial-index query (zero full scan, zero `TEMP B-TREE`), skipping the 1-hour `runs`
    /// scan whenever `total_faults < min_faults`.
    ///
    /// **R1 Byzantine pending-timeout blackhole defense**:
    /// Returning `unconfirmed_timeouts` lets the edge claim gate pause an untrusted member
    /// once it accumulates `MAX_UNCONFIRMED_TIMEOUTS` (3) unconfirmed formal timeouts during
    /// a center backlog, bounding blackhole blast radius even if a malicious node sleeps the
    /// full wall-clock `timeout_secs` to bypass the 90% elapsed-time check.
    pub fn member_fault_status(
        &self,
        member_id: &str,
        since_ms: u64,
        min_faults: u32,
    ) -> Result<MemberFaultStatus> {
        let since = int(since_ms)?;
        self.read(|conn| {
            let (faults, unconfirmed): (i64, i64) = conn
                .prepare_cached(
                    "SELECT
                        COALESCE(SUM(NOT (
                            l.lease_state = 'faulted'
                            AND l.reported_failure_class = 'timeout'
                            AND j.canary_kind IS NULL
                            AND l.released_at_ms IS NOT NULL
                            AND (l.released_at_ms - l.started_at_ms) >= (j.timeout_secs * 900)
                            AND (
                                j.state NOT IN ('completed', 'exhausted')
                                OR (j.outcome = 'infra_fault' AND j.failure_class = 'timeout')
                            )
                        )), 0),
                        COALESCE(SUM(
                            l.lease_state = 'faulted'
                            AND l.reported_failure_class = 'timeout'
                            AND j.canary_kind IS NULL
                            AND l.released_at_ms IS NOT NULL
                            AND (l.released_at_ms - l.started_at_ms) >= (j.timeout_secs * 900)
                            AND j.state NOT IN ('completed', 'exhausted')
                        ), 0)
                     FROM job_leases l JOIN jobs j USING (job_id)
                     WHERE l.fault = 1
                       AND l.member_id = ?1 COLLATE NOCASE
                       AND l.started_at_ms >= ?2
                       AND l.reported_failure_class IS NOT 'resource_limit'
                       AND l.ip_prefix_16 <> 'center'
                       AND j.capability <> 'lean4:l1-draft'",
                )?
                .query_row(params![member_id, since], |r| Ok((r.get(0)?, r.get(1)?)))?;
            let hoarded: i64 = conn
                .prepare_cached(
                    "SELECT COUNT(*) FROM job_leases l JOIN jobs j USING (job_id)
                     WHERE l.hoarded AND l.member_id = ?1 COLLATE NOCASE
                       AND l.released_at_ms >= ?2 AND j.capability <> 'lean4:l1-draft'",
                )?
                .query_row(params![member_id, since], |r| r.get(0))?;
            let total_faults = small(faults).saturating_add(small(hoarded));
            let unconfirmed_timeouts = small(unconfirmed);
            if total_faults < min_faults {
                return Ok(MemberFaultStatus {
                    faults: None,
                    unconfirmed_timeouts,
                });
            }
            let runs: i64 = conn
                .prepare_cached(
                    "SELECT COUNT(*) FROM job_leases l JOIN jobs j USING (job_id)
                     WHERE l.member_id = ?1 COLLATE NOCASE AND l.started_at_ms >= ?2
                       AND l.ip_prefix_16 <> 'center'
                       AND j.capability <> 'lean4:l1-draft'",
                )?
                .query_row(params![member_id, since], |r| r.get(0))?;
            Ok(MemberFaultStatus {
                faults: Some(MemberFaults {
                    runs: small(runs).saturating_add(small(hoarded)),
                    faults: total_faults,
                }),
                unconfirmed_timeouts,
            })
        })
    }

    /// Backwards-compatible wrapper over [`Store::member_fault_status`].
    pub fn member_faults_if_at_least(
        &self,
        member_id: &str,
        since_ms: u64,
        min_faults: u32,
    ) -> Result<Option<MemberFaults>> {
        Ok(self
            .member_fault_status(member_id, since_ms, min_faults)?
            .faults)
    }
}
