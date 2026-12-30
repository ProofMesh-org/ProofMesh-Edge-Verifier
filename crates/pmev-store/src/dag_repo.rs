//! Multi-module proofs. The center builds them: it hands the modules out as ordinary
//! jobs and keeps its progress here. The job row of the whole DAG is never dispatched.

mod artifacts;
mod modules;
mod progress;
mod settlement;

pub(crate) use artifacts::ensure_dag_storage;

use crate::{
    convert::parse_enum,
    error::{Result, StoreError},
    job_repo::NewJob,
};
use pmev_contract::pm_v1::{InternalJobState, LeanPayload};
use rusqlite::{Connection, OptionalExtension};

pub(crate) const DAG_CAPABILITY: &str = "lean4:dag-l2";
pub(crate) const DAG_MODULE_CAPABILITY: &str = "lean4:dag-module";

#[derive(Debug, Clone)]
pub struct NewDag {
    /// Its capability is `lean4:dag-l2` and its source the manifest.
    pub job: NewJob,
    /// Sources of the modules, in any order. Equal ones are stored once.
    pub sources: Vec<String>,
    pub progress: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagRecord {
    pub payload: LeanPayload,
    /// As last saved by the caller, who owns the encoding.
    pub progress: String,
    /// Pass to [`Store::save_dag`](crate::db::Store::save_dag). Starts at 1.
    pub revision: u64,
    pub state: InternalJobState,
}

/// Row ID and state of a DAG.
fn find_dag(conn: &Connection, lane_id: &str, request_id: &str) -> Result<(i64, InternalJobState)> {
    let found: Option<(i64, String)> = conn
        .prepare_cached(
            "SELECT job_id, state FROM dags JOIN jobs USING (job_id)
             WHERE lane_id = ?1 AND request_id = ?2",
        )?
        .query_row([lane_id, request_id], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    let (job_id, state) = found.ok_or(StoreError::UnknownJob)?;
    Ok((job_id, parse_enum(state)?))
}

fn unsettled(state: InternalJobState) -> Result<()> {
    match state {
        InternalJobState::Completed | InternalJobState::Exhausted => {
            Err(StoreError::AlreadySettled)
        }
        _ => Ok(()),
    }
}
