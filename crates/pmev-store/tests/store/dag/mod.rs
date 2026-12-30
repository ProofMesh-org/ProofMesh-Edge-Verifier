use crate::common::*;
use pmev_contract::pm_v1::{EnqueueStatus, FailureClass, InternalJobState, Outcome};
use pmev_store::*;

const DAG: &str = "lean4:dag-l2";

fn dag_job(id: &str) -> NewJob {
    let mut new = job(id, DAG);
    new.payload.target_module = Some("Main".into());
    new
}

fn dag(id: &str, sources: &[&str]) -> NewDag {
    NewDag {
        job: dag_job(id),
        sources: sources.iter().map(|s| (*s).to_owned()).collect(),
        progress: "start".into(),
    }
}

fn blobs(f: &Fixture) -> usize {
    std::fs::read_dir(f.dir.path().join("blobs/payloads"))
        .unwrap()
        .count()
}

// Keep the original dag::<test> paths in the test harness.
include!("lifecycle.rs");
include!("settlement.rs");
include!("modules.rs");
