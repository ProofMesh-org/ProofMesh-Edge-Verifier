use super::*;

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
pub struct FormalProgress {
    pub positive: u32,
    pub negative: u32,
    pub failed: u32,
    pub caught: u32,
    pub approved: u32,
    pub audit_due: bool,
}

impl Default for FormalProgress {
    fn default() -> Self {
        Self {
            positive: 0,
            negative: 0,
            failed: 0,
            caught: 0,
            approved: 0,
            audit_due: true,
        }
    }
}

pub(super) fn read(conn: &Connection, p: &FormalPermit) -> Result<FormalProgress> {
    if !enabled(conn)? {
        return Ok(FormalProgress::default());
    }
    Ok(conn
        .prepare_cached(
            "SELECT positive,negative,failed,caught,approved,audit_due FROM formal_progress q
         JOIN formal_permits p USING(permit_id) JOIN workers w USING(worker_id)
         WHERE q.permit_id=?1 AND p.worker_id=?2 AND p.generation=?3 AND p.scope=?4
           AND p.member_id=?5 AND p.environment_id=?6 AND q.client_version=w.client_version",
        )?
        .query_row(
            params![
                p.permit_id,
                p.worker_id,
                int(p.generation)?,
                p.scope,
                p.member_id,
                p.environment_id
            ],
            |r| {
                Ok(FormalProgress {
                    positive: r.get(0)?,
                    negative: r.get(1)?,
                    failed: r.get(2)?,
                    caught: r.get(3)?,
                    approved: r.get(4)?,
                    audit_due: r.get(5)?,
                })
            },
        )
        .optional()?
        .unwrap_or_default())
}

pub(super) fn initialize(conn: &Connection, p: &FormalPermit) -> Result<()> {
    conn.prepare_cached(
        "INSERT INTO formal_progress(permit_id,client_version)
         SELECT ?1,client_version FROM workers WHERE worker_id=?2 AND length(client_version)>0
         ON CONFLICT DO NOTHING",
    )?
    .execute(params![p.permit_id, p.worker_id])?;
    Ok(())
}

impl Store {
    pub fn formal_progress(&self, permit: &FormalPermit) -> Result<FormalProgress> {
        self.read(|conn| read(conn, permit))
    }

    pub fn set_formal_audit_due(&self, permit: &FormalPermit, due: bool) -> Result<()> {
        let p = permit.clone();
        self.write(Durability::Full, move |conn, _| {
            if !current_permit(conn, &p.worker_id, 0)?.is_some_and(|old| old.same_grant(&p))
                || crate::DraftProgress::member_blocked(conn, &p.member_id)?
            {
                return Err(StoreError::RevisionConflict);
            }
            initialize(conn, &p)?;
            let changed = conn.execute(
                "UPDATE formal_progress SET audit_due=?3 WHERE permit_id=?1
              AND client_version=(SELECT client_version FROM workers WHERE worker_id=?2)",
                params![p.permit_id, p.worker_id, due],
            )?;
            check(changed == 1, "missing formal progress")
        })
    }
}

// Called in the judge's original transaction. Always credit the version
// recorded at claim, even if a new heartbeat changed the current version.
pub(crate) fn formal_probe_result(
    conn: &Connection,
    held: &Held,
    positive: bool,
    correct: bool,
) -> Result<()> {
    let changed = conn.prepare_cached(
        "UPDATE formal_progress SET positive=CASE WHEN NOT ?3 THEN 0 WHEN ?2 THEN 1 ELSE positive END,
            negative=CASE WHEN NOT ?3 THEN 0 WHEN NOT ?2 THEN 1 ELSE negative END,
            failed=failed+(NOT ?3)
         WHERE (permit_id,client_version)=(SELECT permit_id,client_version FROM formal_leases
            WHERE lease_id=?1 AND purpose='probe')")?
        .execute(params![held.lease.lease_id, positive, correct])?;
    check(changed == 1, "missing formal probe binding")
}

pub(crate) fn formal_caught(conn: &Connection, held: &Held) -> Result<()> {
    let changed = conn
        .prepare_cached(
            "UPDATE formal_progress SET caught=caught+1,audit_due=0
         WHERE (permit_id,client_version)=(SELECT permit_id,client_version FROM formal_leases
            WHERE lease_id=?1 AND purpose='audit')",
        )?
        .execute([&held.lease.lease_id])?;
    check(changed == 1, "missing formal audit binding")
}
