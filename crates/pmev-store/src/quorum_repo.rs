//! State of the quorums that stand in when the center cannot check a certificate.
//!
//! The scheduler owns the state and its encoding. Here it is opaque, belongs to one
//! lease in `verifying_central`, and closes together with that lease. A quorum never
//! proves anything, see decision D28: `complete` accepts only `infra_fault` after it.
use crate::{
    convert::{check, int, uint},
    db::{Durability, Store},
    error::{Result, StoreError},
    job_repo::{check_lease, lease_from_row, Held, JobLease, LEASE_COLUMNS},
};
use pmev_contract::{edge_v2::LeaseRef, pm_v1::Outcome};
use rusqlite::{params, Connection, OptionalExtension, Row};
use std::collections::HashSet;

const MAX_STATE_BYTES: usize = 4 * 1024 * 1024;
const MAX_AUDITS: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredQuorum {
    pub lane_id: String,
    /// The lease whose certificate the center could not check. Not a voter's.
    pub lease: JobLease,
    /// Pass to [`Store::update_quorum`]. Starts at 1.
    pub revision: u64,
    pub state: Vec<u8>,
    /// False once the lease is over. The state can no longer change then.
    pub open: bool,
}

pub(crate) fn has_quorum(conn: &Connection, lease_id: &str) -> Result<bool> {
    Ok(conn
        .prepare_cached("SELECT EXISTS (SELECT 1 FROM quorums WHERE lease_id = ?1)")?
        .query_row([lease_id], |r| r.get(0))?)
}

fn check_state(state: &[u8]) -> Result<()> {
    check(
        (1..=MAX_STATE_BYTES).contains(&state.len()),
        "invalid quorum state size",
    )
}

fn stored_quorum(r: &Row<'_>) -> Result<StoredQuorum> {
    Ok(StoredQuorum {
        lease: lease_from_row(r)?,
        lane_id: r.get(7)?,
        revision: uint(r.get(8)?),
        state: r.get(9)?,
        open: r.get(10)?,
    })
}

fn select(filter: &str) -> String {
    format!(
        "SELECT {LEASE_COLUMNS}, j.lane_id, q.revision, q.state, l.released_at_ms IS NULL
         FROM quorums q JOIN job_leases l USING (lease_id) JOIN jobs j USING (job_id)
         WHERE {filter}"
    )
}

impl Store {
    /// Open a quorum on a lease in `verifying_central` whose certificate was uploaded.
    /// Call it only after the center itself ran out of memory or time on it; the store
    /// cannot check that. Returns false, and stores nothing, if the lease has a quorum
    /// already: go on with that one, because a second draw would let voters be picked.
    ///
    /// `worker_id` is the holder of the lease, here and in `update_quorum`.
    pub fn open_quorum(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        state: Vec<u8>,
        now_ms: u64,
    ) -> Result<bool> {
        check_lease(lease, worker_id)?;
        check_state(&state)?;
        let now = int(now_ms)?;
        let (lease, worker_id) = (lease.clone(), worker_id.to_owned());
        self.write(Durability::Full, move |conn, _| {
            let held = Held::awaiting_verdict(conn, &lease, &worker_id)?;
            if held.is_draft()
                || crate::formal_repo::is_pilot(conn, held.job_id)?
                || !held.escalation_allowed
                || held.reported_outcome != Some(Outcome::Passed)
            {
                return Err(StoreError::VerdictNotPermitted("job may not use a quorum"));
            }
            let added = conn
                .prepare_cached(
                    "INSERT INTO quorums (lease_id, revision, state, created_at_ms, updated_at_ms)
                     VALUES (?1, 1, ?2, ?3, ?3) ON CONFLICT (lease_id) DO NOTHING",
                )?
                .execute(params![lease.lease_id, state, now])?;
            Ok(added == 1)
        })
    }

    /// Replace the state read at `expected_revision` and count the audits it resolved,
    /// given as voter and result, in one synced transaction. Returns the new revision.
    /// `RevisionConflict` means somebody else was faster: read, apply the event and try
    /// again. Answer a voter only after this has succeeded.
    pub fn update_quorum(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        expected_revision: u64,
        state: Vec<u8>,
        audits: Vec<(String, bool)>,
        now_ms: u64,
    ) -> Result<u64> {
        check_lease(lease, worker_id)?;
        check_state(&state)?;
        let voters: HashSet<&str> = audits.iter().map(|(voter, _)| voter.as_str()).collect();
        check(
            audits.len() <= MAX_AUDITS && voters.len() == audits.len(),
            "invalid audits",
        )?;
        let (now, expected) = (int(now_ms)?, int(expected_revision)?);
        let (lease, worker_id) = (lease.clone(), worker_id.to_owned());
        self.write(Durability::Full, move |conn, _| {
            Held::awaiting_verdict(conn, &lease, &worker_id)?;
            let revision: Option<i64> = conn
                .prepare_cached(
                    "UPDATE quorums SET state = ?3, revision = revision + 1, updated_at_ms = ?4
                     WHERE lease_id = ?1 AND revision = ?2 RETURNING revision",
                )?
                .query_row(params![lease.lease_id, expected, state, now], |r| r.get(0))
                .optional()?;
            let revision = revision.ok_or(StoreError::RevisionConflict)?;
            for (voter, passed) in &audits {
                let known = conn
                    .prepare_cached(
                        "UPDATE workers SET spot_audit_passed = spot_audit_passed + ?2,
                                spot_audit_failed = spot_audit_failed + ?3 WHERE worker_id = ?1",
                    )?
                    .execute(params![voter, passed, !passed])?;
                if known == 0 {
                    return Err(StoreError::UnknownWorker);
                }
            }
            Ok(uint(revision))
        })
    }

    /// The quorum of a lease, also after it closed.
    pub fn quorum(&self, lease_id: &str) -> Result<Option<StoredQuorum>> {
        self.read(|conn| {
            let mut stmt = conn.prepare_cached(&select("q.lease_id = ?1"))?;
            let mut rows = stmt.query([lease_id])?;
            rows.next()?.map(stored_quorum).transpose()
        })
    }

    /// Quorums still running, oldest first. Resume these after a restart.
    pub fn open_quorums(&self, limit: u32) -> Result<Vec<StoredQuorum>> {
        self.read(|conn| {
            let mut stmt = conn.prepare_cached(&select(
                "l.released_at_ms IS NULL ORDER BY q.lease_id LIMIT ?1",
            ))?;
            let mut rows = stmt.query([limit])?;
            let mut out = Vec::new();
            while let Some(r) = rows.next()? {
                out.push(stored_quorum(r)?);
            }
            Ok(out)
        })
    }
}
