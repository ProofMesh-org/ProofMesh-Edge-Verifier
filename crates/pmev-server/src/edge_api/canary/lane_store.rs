use super::{now_ms, parse, CanaryRecord, LaneCanaries, StoreError, LOG_TARGET};
use pmev_arbiter::guard_v2::{guard, GuardInput};
use pmev_contract::pm_v1::LeanPayload;
use pmev_scheduler::stealth_canary::CanaryStore;
use pmev_store::{JobSchedule, NewCanary, NewJob, StoredCanary};

impl LaneCanaries<'_> {
    /// A record that cannot be read is of no use to anyone.
    fn read(&self, stored: StoredCanary) -> Result<Option<CanaryRecord>, StoreError> {
        let record = parse(&stored.record);
        if record.is_none() {
            tracing::error!(
                target: LOG_TARGET,
                lane = self.lane_id,
                "a stored canary is unreadable and withdrawn"
            );
            self.store.conclude_canary(&stored.canary_id, now_ms())?;
        }
        Ok(record)
    }

    pub(super) fn stock_formal(
        &self,
        record: &CanaryRecord,
        replace: Option<&str>,
    ) -> Result<bool, StoreError> {
        // Limits must be those of the original, or they would give the canary away.
        let Some(origin) = self.store.job(self.lane_id, &record.origin_request_id)? else {
            return Ok(false);
        };
        let task = record.task.clone();
        let payload = LeanPayload {
            request: task.request,
            source: task.source,
            signatures: task.signatures,
            allowed_imports: task.allowed_imports,
            required_modules: task.required_modules,
            target_module: task.target_module,
            allow_sorry: task.allow_sorry,
            // Retain the exclusion after the original job is pruned. As with real
            // jobs, leased_payload strips this field before anything reaches a node.
            submitter_member_id: record.origin_submitter.clone(),
        };
        // A job the guard refuses never reaches a node.
        if guard(&GuardInput::from_payload(&payload)).is_err() {
            return Ok(false);
        }
        let text = serde_json::to_string(record)
            .map_err(|_| StoreError::Invalid("canary is not serializable"))?;
        let new = NewCanary {
            canary_id: record.canary_id.clone(),
            record: text,
            job: NewJob {
                lane_id: self.lane_id.to_owned(),
                payload,
                request_envelope: None,
                schedule: JobSchedule {
                    canary_kind: Some(record.mutation_kind.as_str().to_owned()),
                    ..origin.schedule
                },
            },
        };
        self.store
            .stock_formal_canary(new, &record.origin_request_id, replace, now_ms())
    }
}

impl CanaryStore for LaneCanaries<'_> {
    type Error = StoreError;

    fn insert(&mut self, record: &CanaryRecord) -> Result<bool, StoreError> {
        self.stock_formal(record, None)
    }

    fn ready(
        &mut self,
        capability: &str,
        environment_id: &str,
        limit: usize,
    ) -> Result<Vec<CanaryRecord>, StoreError> {
        let limit = u32::try_from(limit).unwrap_or(u32::MAX);
        let stored = self
            .store
            .ready_canaries(self.lane_id, capability, environment_id, limit)?;
        let mut out = Vec::with_capacity(stored.len());
        for canary in stored {
            out.extend(self.read(canary)?);
        }
        Ok(out)
    }

    fn claim(
        &mut self,
        canary_id: &str,
        worker_id: &str,
        _member_id: &str,
        now_ms: u64,
    ) -> Result<bool, StoreError> {
        let assigned = self.store.assign_formal_canary_if_fits(
            canary_id,
            worker_id,
            self.memory_cap_mb,
            now_ms,
        )?;
        self.assigned |= assigned;
        Ok(assigned)
    }

    fn outstanding(
        &mut self,
        worker_id: &str,
        capability: &str,
        environment_id: &str,
    ) -> Result<Option<CanaryRecord>, StoreError> {
        let lane = self.lane_id;
        match self
            .store
            .outstanding_canary(worker_id, lane, capability, environment_id)?
        {
            Some(canary) => self.read(canary),
            None => Ok(None),
        }
    }

    fn conclude(&mut self, canary_id: &str) -> Result<(), StoreError> {
        self.store.conclude_canary(canary_id, now_ms()).map(drop)
    }

    fn member_saw_work(
        &mut self,
        member_id: &str,
        project_id: &str,
        work_id: &str,
    ) -> Result<bool, StoreError> {
        self.store.member_saw_work(member_id, project_id, work_id)
    }
}
