use super::{DagDriver, DagDriverError, DEFAULT_MAX_OPEN_DAGS_PER_PASS, LOG_TARGET};
use crate::now_ms;
use pmev_scheduler::dag_l2::{ManifestError, Plan, Progress, DAG_CAPABILITY};
use pmev_store::{Store, StoreError};
use std::collections::BTreeMap;

impl DagDriver {
    /// Check every unfinished order before serving claims. In particular an environment
    /// change on restart must not leave earlier orders silently skipped by `drive_one`.
    pub fn check_recovery(&self) -> Result<(), DagDriverError> {
        self.clean_retired_dags()?;
        self.clean_legacy_orphans()?;
        Self::recover_lane(&self.store, self.lane_id(), Some(self))
    }

    /// The member certificate quota is shared by all lanes. Repair submissions
    /// even if their original listener is no longer configured. The active
    /// driver performs the same scan with additional scope and source checks.
    pub(crate) fn recover_disabled_lanes(
        store: &Store,
        active: Option<&str>,
    ) -> Result<(), DagDriverError> {
        for lane in store.submitted_dag_lanes()? {
            if Some(lane.as_str()) == active {
                continue;
            }
            match Self::recover_lane(store, &lane, None) {
                // A disabled lane can contain an older manifest we cannot
                // interpret. Without a complete scan no lease is safe to revoke.
                Err(DagDriverError::Config(_) | DagDriverError::Store(StoreError::Corrupt(_))) => {
                    tracing::warn!(target: LOG_TARGET, %lane, "cannot identify all live DAG orders; preserving submissions");
                }
                result => result?,
            }
        }
        Ok(())
    }

    fn recover_lane(
        store: &Store,
        lane: &str,
        driver: Option<&Self>,
    ) -> Result<(), DagDriverError> {
        // Retire nothing until every page has been checked. A disabled lane
        // needs no toolchain, signer, or matching environment to protect work.
        let mut over_budget = Vec::new();
        let mut stranded = store.submitted_dag_modules(lane)?;
        let limit = driver.map_or(DEFAULT_MAX_OPEN_DAGS_PER_PASS, |d| {
            d.config.max_open_dags_per_pass
        });
        let mut cursor = None;
        loop {
            let page = store.open_dags_after(lane, cursor.as_deref(), limit)?;
            for request_id in &page {
                let dag = store
                    .dag(lane, request_id)?
                    .ok_or(DagDriverError::Config("cannot reload unfinished DAG"))?;
                let plan = Plan::parse_stored(&dag.payload.source)
                    .map_err(|_| DagDriverError::Config("invalid pending DAG manifest"))?;
                let progress = Progress::from_json(&plan, &dag.progress)
                    .map_err(|_| DagDriverError::Config("invalid pending DAG progress"))?;
                if let Some(driver) = driver {
                    if driver.validate_pending(&dag, &plan)? && progress.outcome(&plan).is_none() {
                        over_budget.push(dag.payload.request.clone());
                    }
                }
                if !stranded.is_empty() && progress.outcome(&plan).is_none() {
                    for id in Self::running_proof_ids(&dag.payload, &plan, &progress) {
                        // Pre-upgrade disabled lanes may have no binding tables.
                        // For an active driver, also fence by generation.
                        if driver.is_none() || store.owns_dag_module(lane, request_id, &id)? {
                            stranded.remove(&id);
                        }
                    }
                }
            }
            if page.len() < limit as usize {
                break;
            }
            cursor = page.into_iter().last();
        }
        // Only after the complete scan. Never compile oversized definitions
        // or replace an outcome already persisted by the previous binary.
        if let Some(driver) = driver {
            for request in over_budget {
                driver.settle_corrupt(
                    &request,
                    "definitions_budget_exceeded on upgrade",
                    driver.now(),
                )?;
            }
        }
        for module in stranded {
            store.conclude_dag_module(lane, &module, driver.map_or_else(now_ms, Self::now))?;
        }
        Ok(())
    }

    /// Returns whether a validated historical order must stop before compilation.
    fn validate_pending(
        &self,
        dag: &pmev_store::DagRecord,
        plan: &Plan,
    ) -> Result<bool, DagDriverError> {
        let request = &dag.payload.request;
        if request.capability != DAG_CAPABILITY || request.environment_id != self.environment_id() {
            return Err(DagDriverError::Config(
                "unfinished DAG has a different scope",
            ));
        }
        self.check_order_scope(&dag.payload, dag.revision, false)?;
        if request.content_sha256 != plan.manifest_sha256() {
            return Err(DagDriverError::Config("pending DAG digest mismatch"));
        }
        let mut sources = BTreeMap::new();
        for module in plan.modules() {
            let digest = &module.source_sha256;
            if let std::collections::btree_map::Entry::Vacant(entry) = sources.entry(digest.clone())
            {
                let raw = self
                    .store
                    .dag_source(self.lane_id(), &request.request_id, digest)?;
                entry.insert(raw);
            }
        }
        let exceeded = match plan.check_stored_sources(&sources) {
            Ok(()) => false,
            Err(ManifestError::DefinitionsBudgetExceeded) => true,
            Err(_) => return Err(DagDriverError::Config("invalid pending DAG sources")),
        };
        crate::dag_api::mode_m::check(plan, &sources)
            .map_err(|_| DagDriverError::Config("pending DAG violates current module policy"))?;
        Ok(exceeded)
    }
}
