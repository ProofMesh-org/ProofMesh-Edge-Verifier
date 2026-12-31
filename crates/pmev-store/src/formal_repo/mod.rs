//! Optional formal execution. The host grants computation only. A separate,
//! durable host decision is required before the center may sign.
mod claims;
mod decisions;
mod progress;

#[cfg(test)]
pub(crate) mod tests;

use crate::convert::{check, int, parse_enum};
use crate::db::{Durability, Store};
use crate::job_repo::{revoke_formal_lease, Held};
use crate::{Result, StoreError};
use pmev_contract::pm_v1::{is_valid_identifier, is_valid_worker_id};
use rusqlite::{params, Connection, OptionalExtension, Row};
use serde::{Deserialize, Serialize};

pub(crate) use claims::{bind, can_claim, check_current, eligible, Reviewer};
pub(crate) use decisions::{approve_certificate, ensure_unfrozen, frozen, is_pilot};
pub use progress::FormalProgress;
pub(crate) use progress::{formal_caught, formal_probe_result};

#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct FormalPermit {
    pub permit_id: String,
    pub worker_id: String,
    pub member_id: String,
    pub generation: u64,
    pub scope: String,
    pub environment_id: String,
    pub expires_at_ms: u64,
}

impl FormalPermit {
    pub fn same_grant(&self, other: &Self) -> bool {
        self.worker_id == other.worker_id
            && self.member_id.eq_ignore_ascii_case(&other.member_id)
            && self.permit_id == other.permit_id
            && self.generation == other.generation
            && self.scope == other.scope
            && self.environment_id == other.environment_id
    }

    fn validate(&self) -> Result<()> {
        check(
            is_valid_worker_id(&self.worker_id)
                && is_valid_identifier(&self.environment_id)
                && !self.member_id.trim().is_empty()
                && (1..=256).contains(&self.permit_id.len())
                && (1..=256).contains(&self.scope.len())
                && int(self.generation)? > 0
                && int(self.expires_at_ms)? > 0,
            "invalid formal permit",
        )
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FormalPurpose {
    Probe,
    Audit,
    Work,
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct FormalBinding {
    pub permit: FormalPermit,
    pub purpose: FormalPurpose,
}

pub(crate) fn ensure_storage(conn: &Connection) -> Result<()> {
    if !enabled(conn)? {
        conn.execute_batch(include_str!("schema.sql"))?;
    }
    Ok(())
}

pub(crate) fn enabled(conn: &Connection) -> Result<bool> {
    // Unlike table_exists this observes a concurrent first enable after
    // a reader cached the old schema. Never treat a partial install as off.
    let state: (i64, Option<i64>) = conn
        .prepare_cached(
            "SELECT (SELECT COUNT(*) FROM sqlite_schema WHERE type='table'
         AND name IN ('formal_permits','formal_progress','formal_leases','formal_decisions')),
         (SELECT value FROM meta WHERE key='formal_extension_version')",
        )?
        .query_row([], |r| Ok((r.get(0)?, r.get(1)?)))?;
    match state {
        (0, None) => Ok(false),
        (4, Some(1)) => Ok(true),
        _ => Err(StoreError::DatabaseCorrupt(
            "invalid formal extension".into(),
        )),
    }
}

pub(crate) fn validate(conn: &Connection) -> Result<()> {
    let invalid: bool = conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM pragma_foreign_key_check WHERE \"table\" GLOB 'formal_*')
        OR EXISTS (SELECT 1 FROM formal_permits p JOIN workers w USING(worker_id)
            WHERE p.member_id <> w.member_id
            OR (NOT p.revoked AND EXISTS (SELECT 1 FROM formal_permits n
                WHERE n.worker_id=p.worker_id AND n.generation>p.generation)))
        OR EXISTS (SELECT 1 FROM formal_leases f JOIN formal_permits p USING(permit_id)
            JOIN job_leases l USING(lease_id) JOIN jobs j USING(job_id)
            WHERE l.worker_id<>p.worker_id OR p.member_id<>l.member_id OR l.trusted
                OR p.environment_id<>j.environment_id OR j.capability<>'lean4:l1'
                OR (f.purpose='work')<>(j.canary_kind IS NULL)
                OR (f.purpose='probe')<>(j.canary_kind IS 'formal_probe'))
        OR EXISTS (SELECT 1 FROM formal_decisions d JOIN job_leases l USING(lease_id)
            JOIN jobs j USING(job_id)
            WHERE d.digest IS NOT l.kproof_sha256 OR (NOT d.denied AND
                ((l.released_at_ms IS NULL AND j.state<>'verifying_central')
                 OR (l.released_at_ms IS NOT NULL AND
                    (j.winner_lease_id IS NOT d.lease_id OR d.decision_id IS NULL)))))",
        [],
        |r| r.get(0),
    )?;
    // Losing the public marker or a restricted binding could otherwise
    // turn a pending pilot lease into an ordinary signing path on restart.
    let missing: bool = if conn.table_exists(None, "admission_orders")? {
        conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM job_leases l
             LEFT JOIN formal_leases f USING(lease_id)
             LEFT JOIN formal_decisions d USING(lease_id)
             LEFT JOIN admission_orders a USING(job_id)
             WHERE l.released_at_ms IS NULL AND (
                ((f.purpose='work' OR d.lease_id IS NOT NULL) AND a.public_l1 IS NOT 1)
                OR (a.public_l1 AND NOT l.trusted AND f.lease_id IS NULL
                    AND l.reported_outcome IS NOT 'infra_fault')))",
            [],
            |r| r.get(0),
        )?
    } else {
        conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM formal_leases WHERE purpose='work')
            OR EXISTS(SELECT 1 FROM formal_decisions)",
            [],
            |r| r.get(0),
        )?
    };
    if invalid || missing {
        return Err(StoreError::DatabaseCorrupt("invalid formal records".into()));
    }
    Ok(())
}

fn permit_row(r: &Row<'_>) -> rusqlite::Result<FormalPermit> {
    Ok(FormalPermit {
        worker_id: r.get(0)?,
        generation: crate::convert::uint(r.get(1)?),
        permit_id: r.get(2)?,
        member_id: r.get(3)?,
        scope: r.get(4)?,
        environment_id: r.get(5)?,
        expires_at_ms: crate::convert::uint(r.get(6)?),
    })
}

pub(crate) fn current_permit(
    conn: &Connection,
    worker_id: &str,
    now: i64,
) -> Result<Option<FormalPermit>> {
    if !enabled(conn)? {
        return Ok(None);
    }
    Ok(conn
        .prepare_cached(
            "SELECT p.worker_id,generation,permit_id,p.member_id,scope,environment_id,expires_at_ms
        FROM formal_permits p JOIN workers w USING(worker_id)
        WHERE p.worker_id=?1 AND NOT revoked AND expires_at_ms>?2
          AND p.member_id=w.member_id AND w.trust_state<>'quarantined'",
        )?
        .query_row(params![worker_id, now], permit_row)
        .optional()?)
}

/// Read evidence for the current grant and registered client version in the
/// caller's transaction, so a withdrawal cannot race the progress lookup.
pub(crate) fn current_progress(
    conn: &Connection,
    worker_id: &str,
    now: i64,
) -> Result<Option<(FormalPermit, FormalProgress)>> {
    let Some(permit) = current_permit(conn, worker_id, now)? else {
        return Ok(None);
    };
    let progress = progress::read(conn, &permit)?;
    Ok(Some((permit, progress)))
}

pub(crate) fn binding(conn: &Connection, lease_id: &str) -> Result<Option<FormalBinding>> {
    if !enabled(conn)? {
        return Ok(None);
    }
    let row: Option<(FormalPermit, String)> = conn.prepare_cached(
        "SELECT worker_id,generation,permit_id,member_id,scope,environment_id,expires_at_ms,purpose
         FROM formal_leases JOIN formal_permits USING(permit_id) WHERE lease_id=?1")?
        .query_row([lease_id], |r| Ok((permit_row(r)?, r.get(7)?))).optional()?;
    row.map(|(permit, purpose)| {
        Ok(FormalBinding {
            permit,
            purpose: parse_enum(purpose)?,
        })
    })
    .transpose()
}

pub(crate) fn withdraw_worker(conn: &Connection, worker_id: &str) -> Result<()> {
    if enabled(conn)? {
        conn.execute(
            "UPDATE formal_permits SET revoked=1 WHERE worker_id=?1 AND revoked=0",
            [worker_id],
        )?;
    }
    Ok(())
}

fn withdraw_leases(conn: &Connection, worker_id: &str, now: i64) -> Result<()> {
    let ids = conn.prepare_cached(
        "SELECT l.lease_id FROM job_leases l JOIN formal_leases f USING(lease_id)
        JOIN formal_permits p USING(permit_id) WHERE l.worker_id=?1 AND p.revoked AND l.released_at_ms IS NULL")?
        .query_map([worker_id], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for id in ids {
        let held = Held::load(conn, &id)?.ok_or(StoreError::UnknownJob)?;
        revoke_formal_lease(conn, &held, now)?;
    }
    Ok(())
}

impl Store {
    pub fn formal_lease(&self, lease_id: &str) -> Result<Option<FormalBinding>> {
        self.read(|conn| binding(conn, lease_id))
    }

    pub fn formal_permit(&self, worker_id: &str, now_ms: u64) -> Result<Option<FormalPermit>> {
        self.read(|conn| current_permit(conn, worker_id, int(now_ms)?))
    }

    /// A delayed response cannot revive a withdrawn generation, replace the
    /// member behind a registered device, or roll a newer grant back.
    pub fn record_formal_permit(&self, permit: &FormalPermit, now_ms: u64) -> Result<bool> {
        self.update_formal_permit(permit, now_ms, false)
    }

    pub fn revoke_formal_permit(&self, permit: &FormalPermit, now_ms: u64) -> Result<()> {
        self.update_formal_permit(permit, now_ms, true).map(drop)
    }

    fn update_formal_permit(
        &self,
        permit: &FormalPermit,
        now_ms: u64,
        revoke: bool,
    ) -> Result<bool> {
        permit.validate()?;
        if !revoke && permit.expires_at_ms <= now_ms {
            return Ok(false);
        }
        let p = permit.clone();
        let now = int(now_ms)?;
        self.write(Durability::Full, move |conn, _| {
            let matches: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM workers
                WHERE worker_id=?1 AND member_id=?2 COLLATE NOCASE AND (?3 OR trust_state<>'quarantined'))",
                params![p.worker_id, p.member_id, revoke], |r| r.get(0))?;
            if !matches {
                return Ok(false);
            }
            ensure_storage(conn)?;
            let previous = conn.query_row(
                "SELECT worker_id,generation,permit_id,member_id,scope,environment_id,
                        expires_at_ms,revoked
                FROM formal_permits WHERE worker_id=?1 ORDER BY generation DESC LIMIT 1",
                [&p.worker_id], |r| Ok((permit_row(r)?, r.get::<_, bool>(7)?))).optional()?;
            if let Some((old, revoked)) = previous {
                if old.generation > p.generation {
                    return Ok(false);
                }
                if old.generation == p.generation {
                    if revoked || !old.same_grant(&p) {
                        return Ok(false);
                    }
                    if !revoke {
                        // Renewals after expiry receive a new generation. The host
                        // never extends an existing grant in place.
                        return Ok(old.expires_at_ms == p.expires_at_ms);
                    }
                    withdraw_worker(conn, &p.worker_id)?;
                    withdraw_leases(conn, &p.worker_id, now)?;
                    return Ok(false);
                }
            }
            withdraw_worker(conn, &p.worker_id)?;
            withdraw_leases(conn, &p.worker_id, now)?;
            conn.execute(
                "INSERT INTO formal_permits(worker_id,generation,permit_id,member_id,
                    scope,environment_id,expires_at_ms,revoked)
                VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
                params![p.worker_id, int(p.generation)?, p.permit_id, p.member_id,
                    p.scope, p.environment_id, int(p.expires_at_ms)?, revoke])?;
            Ok(!revoke)
        })
    }
}
