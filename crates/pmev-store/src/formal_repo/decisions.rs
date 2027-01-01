//! Freeze before network I/O. A lost response or a crash must never let
//! another worker win an order the host might have already adjudicated.
use super::*;
use pmev_contract::edge_v2::LeaseRef;
use pmev_contract::pm_v1::{is_valid_sha256_hex, Outcome};

pub(crate) fn is_pilot(conn: &Connection, job_id: i64) -> Result<bool> {
    crate::admission::is_public_l1(conn, job_id)
}

pub(crate) fn frozen(conn: &Connection, held: &Held) -> Result<bool> {
    Ok(enabled(conn)?
        && conn
            .prepare_cached(
                "SELECT EXISTS(SELECT 1 FROM formal_decisions WHERE lease_id=?1 AND NOT denied)",
            )?
            .query_row([&held.lease.lease_id], |r| r.get(0))?)
}

pub(crate) fn ensure_unfrozen(conn: &Connection, held: &Held) -> Result<()> {
    if frozen(conn, held)? {
        return Err(StoreError::StaleLease("awaiting host adjudication"));
    }
    Ok(())
}

fn verify(conn: &Connection, held: &Held, digest: Option<&str>) -> Result<Option<FormalBinding>> {
    let grant = binding(conn, &held.lease.lease_id)?;
    let origin = match &grant {
        Some(f) => {
            !held.trusted
                && f.purpose == FormalPurpose::Work
                && held.worker_id == f.permit.worker_id
        }
        // A frozen pre-upgrade result can already have a host decision.
        // No newly presented result can turn a regular order into a rerun.
        None => held.trusted && (held.center_only || frozen(conn, held)?),
    };
    let correct = match digest {
        Some(hash) => is_valid_sha256_hex(hash) && held.reported_outcome == Some(Outcome::Passed),
        None => held.trusted && held.reported_outcome == Some(Outcome::Failed),
    };
    if !origin
        || !correct
        || !is_pilot(conn, held.job_id)?
        || !conn
            .prepare_cached("SELECT kproof_sha256 IS ?2 FROM job_leases WHERE lease_id=?1")?
            .query_row(params![held.lease.lease_id, digest], |r| {
                r.get::<_, bool>(0)
            })?
    {
        return Err(StoreError::VerdictNotPermitted("formal evidence mismatch"));
    }
    Ok(grant)
}

impl Store {
    /// Only live, frozen leases are visible. A null decision on a live row
    /// calls for retrying the same host request, outside the SQLite writer.
    pub fn formal_decision(&self, lease_id: &str) -> Result<Option<Option<String>>> {
        self.read(|conn| {
            if !enabled(conn)? {
                return Ok(None);
            }
            Ok(conn
                .prepare_cached(
                    "SELECT decision_id FROM formal_decisions JOIN job_leases USING(lease_id)
                 WHERE lease_id=?1 AND NOT denied AND released_at_ms IS NULL",
                )?
                .query_row([lease_id], |r| r.get(0))
                .optional()?)
        })
    }

    /// An explicit terminal host response closes the local order without
    /// a mathematical result, a receipt, an executing winner or a credit.
    pub fn retire_formal(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        digest: Option<&str>,
        now_ms: u64,
    ) -> Result<()> {
        use crate::job_repo::{release_lease, settle, Bar, Reported};
        use crate::LeaseState;
        use pmev_contract::pm_v1::{DraftResult, FailureClass, InternalJobState};
        let (lease, worker, digest) = (
            lease.clone(),
            worker_id.to_owned(),
            digest.map(str::to_owned),
        );
        let now = int(now_ms)?;
        self.write(Durability::Full, move |conn, ctx| {
            let held = Held::awaiting_verdict(conn, &lease, &worker)?;
            verify(conn, &held, digest.as_deref())?;
            if !frozen(conn, &held)?
                || conn.execute(
                    "UPDATE formal_decisions SET denied=1 WHERE lease_id=?1 AND digest IS ?2
                 AND decision_id IS NULL AND NOT denied",
                    params![lease.lease_id, digest],
                )? != 1
            {
                return Err(StoreError::RevisionConflict);
            }
            release_lease(
                conn,
                &held,
                LeaseState::Revoked,
                Bar::Nobody,
                &Reported::default(),
                now,
            )?;
            let result = DraftResult {
                outcome: Outcome::InfraFault,
                failure_class: Some(FailureClass::Environment),
                detail: Some("host_order_retired".into()),
                worker_id: worker,
            };
            settle(
                conn,
                ctx,
                &held,
                InternalJobState::Exhausted,
                &result,
                None,
                now,
            )
        })
    }

    pub fn is_pilot(&self, lease_id: &str) -> Result<bool> {
        self.read(|conn| {
            let held = Held::load(conn, lease_id)?.ok_or(StoreError::UnknownJob)?;
            is_pilot(conn, held.job_id)
        })
    }

    /// Persist the exact reviewed evidence. Re-checking a frozen lease does
    /// not consult current authority. The host may have locked it before
    /// a subsequent withdrawal, and its original answer is authoritative.
    pub fn freeze_formal(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        digest: Option<&str>,
    ) -> Result<Option<FormalBinding>> {
        let (lease, worker, digest) = (
            lease.clone(),
            worker_id.to_owned(),
            digest.map(str::to_owned),
        );
        self.write(Durability::Full, move |conn, _| {
            let held = Held::awaiting_verdict(conn, &lease, &worker)?;
            let grant = verify(conn, &held, digest.as_deref())?;
            if let Some(binding) = &grant {
                if !frozen(conn, &held)? {
                    claims::ensure_member_unblocked(conn, binding)?;
                }
            }
            ensure_storage(conn)?;
            conn.execute(
                "INSERT INTO formal_decisions(lease_id,digest) VALUES(?1,?2)
              ON CONFLICT(lease_id) DO NOTHING",
                params![lease.lease_id, digest],
            )?;
            let matches: bool = conn.query_row(
                "SELECT digest IS ?2 AND NOT denied FROM formal_decisions WHERE lease_id=?1",
                params![lease.lease_id, digest],
                |r| r.get(0),
            )?;
            if !matches {
                return Err(StoreError::RevisionConflict);
            }
            Ok(grant)
        })
    }

    /// Only an explicit, final host refusal is represented by None.
    /// Network errors leave the freeze untouched for a same-key retry.
    pub fn decide_formal(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        digest: Option<&str>,
        decision_id: Option<&str>,
        now_ms: u64,
    ) -> Result<()> {
        let (lease, worker, digest) = (
            lease.clone(),
            worker_id.to_owned(),
            digest.map(str::to_owned),
        );
        let id = decision_id.map(str::to_owned);
        let now = int(now_ms)?;
        self.write(Durability::Full, move |conn, _| {
            let held = Held::awaiting_verdict(conn, &lease, &worker)?;
            let grant = verify(conn, &held, digest.as_deref())?;
            if !frozen(conn, &held)? {
                return Err(StoreError::RevisionConflict);
            }
            // There is no alternate signer for a denied center result.
            if id.is_none() && grant.is_none() {
                return Err(StoreError::VerdictNotPermitted(
                    "host denied center verdict",
                ));
            }
            if let Some(id) = id.as_deref() {
                check(
                    pmev_contract::pm_v1::decision_detail(id, None).is_some(),
                    "invalid formal decision",
                )?;
            }
            let changed = conn.execute(
                "UPDATE formal_decisions SET decision_id=?3,denied=(?3 IS NULL)
                WHERE lease_id=?1 AND digest IS ?2 AND NOT denied
                AND (decision_id IS NULL OR decision_id=?3)",
                params![lease.lease_id, digest, id],
            )?;
            if changed != 1 {
                return Err(StoreError::RevisionConflict);
            }
            if id.is_none() {
                revoke_formal_lease(conn, &held, now)?;
            }
            Ok(())
        })
    }
}

// Runs inside the completion transaction, before the signing callback.
// A rollback (including a failed sidecar) rolls this credit back as well.
pub(crate) fn approve_certificate(
    conn: &Connection,
    held: &Held,
    digest: Option<&str>,
) -> Result<Option<String>> {
    if !is_pilot(conn, held.job_id)? {
        return Ok(None);
    }
    let grant = verify(conn, held, digest)?;
    if !frozen(conn, held)? {
        return Err(StoreError::VerdictNotPermitted("missing freeze"));
    }
    let id: Option<String> = conn.query_row(
        "SELECT decision_id FROM formal_decisions WHERE lease_id=?1 AND digest IS ?2 AND NOT denied",
        params![held.lease.lease_id, digest], |r| r.get(0))?;
    if id.is_none() {
        return Err(StoreError::VerdictNotPermitted("missing host decision"));
    }
    if grant.is_some() {
        let count = conn.execute(
            "UPDATE formal_progress SET approved=approved+1
             WHERE (permit_id,client_version)=(SELECT permit_id,client_version
                 FROM formal_leases WHERE lease_id=?1)",
            [&held.lease.lease_id],
        )?;
        if count != 1 {
            return Err(StoreError::RevisionConflict);
        }
    }
    Ok(id)
}
