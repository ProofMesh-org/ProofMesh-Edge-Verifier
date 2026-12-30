use super::{
    lock, now_ms, CanaryDesk, CanaryStock, CheckerSlot, Lane, LaneCanaries, OsRandom, RandomSource,
    Store, StoreError, TrustedChecker, LOG_TARGET, MAX_AGE_MS,
};
use pmev_contract::pm_v1::LeanPayload;
use pmev_scheduler::stealth_canary::{
    forge, CanaryStore, CheckVerdict, ConfirmedCanary, EdgeTask, ForgeError, TaskSnapshot,
};
use std::sync::Arc;

/// Unused canaries kept per lane.
const STOCK: usize = 16;
/// Forged in one round, so that a lane does not starve the others.
const FORGED_PER_ROUND: usize = 4;
const VARIANTS_PER_ORIGIN: usize = 8;
const ORIGINS: u32 = 64;

impl CanaryDesk {
    pub(super) fn restock_all(&self) {
        let snapshot: Vec<(String, CheckerSlot)> = lock(&self.entries)
            .iter()
            .map(|(environment, entry)| (environment.clone(), entry.slot.clone()))
            .collect();
        for (environment, slot) in &snapshot {
            let fingerprint = lock(slot).environment_fingerprint();
            let mut entries = lock(&self.entries);
            if let Some(current) = entries.get_mut(environment) {
                if Arc::ptr_eq(&current.slot, slot) {
                    current.fingerprint = fingerprint;
                }
            }
        }
        for lane in self.lanes.iter().filter(|lane| lane.supports_canaries) {
            let Some(slot) = lock(&self.entries)
                .get(&lane.environment)
                .map(|entry| entry.slot.clone())
            else {
                continue;
            };
            let mut checker = lock(&slot);
            let status = self.restock(lane, checker.as_mut()).unwrap_or_else(|_| {
                tracing::warn!(target: LOG_TARGET, lane = %lane.id, "cannot refill the canary stock");
                CanaryStock::StoreError
            });
            // A replacement checker must validate this inventory against its own
            // fingerprint before "ready" is published again.
            let entries = lock(&self.entries);
            if entries
                .get(&lane.environment)
                .is_some_and(|entry| Arc::ptr_eq(&entry.slot, &slot))
            {
                self.metrics.canary_stock(&lane.id, status);
            }
        }
    }

    /// Only formal, signed passes in the same scope can seed inventory. A healthy
    /// lane handling drafts alone will therefore report `no_formal_origins`.
    fn restock(
        &self,
        lane: &Lane,
        checker: &mut dyn TrustedChecker,
    ) -> Result<CanaryStock, StoreError> {
        let mut canaries = LaneCanaries {
            store: &self.store,
            lane_id: &lane.id,
            memory_cap_mb: u32::MAX,
            assigned: false,
        };
        let fingerprint = checker.environment_fingerprint();
        let mut ready = 0;
        for record in canaries.ready(&lane.capability, &lane.environment, 4 * STOCK)? {
            let id = record.canary_id.clone();
            let fresh = record.environment_fingerprint == fingerprint
                && now_ms().saturating_sub(record.confirmed_at_ms) <= MAX_AGE_MS;
            if fresh && ConfirmedCanary::from_record(record).is_some() {
                ready += 1;
            } else {
                canaries.conclude(&id)?;
            }
        }
        if ready >= STOCK {
            return Ok(CanaryStock::Ready(ready as u64));
        }
        let (mut origins, unreadable) = self.store.canary_origin_batch(
            &lane.id,
            &lane.capability,
            &lane.environment,
            ORIGINS,
        )?;
        let mut empty = if !origins.is_empty() {
            CanaryStock::IneligibleOrigins
        } else if unreadable > 0 {
            CanaryStock::StoreError
        } else {
            CanaryStock::NoFormalOrigins
        };
        // Nodes get no jobs with project modules yet.
        origins.retain(|origin| origin.required_modules.is_empty());
        let mut random = OsRandom::default();
        let mut checked = 0;
        while checked < FORGED_PER_ROUND && ready < STOCK && !origins.is_empty() {
            let index = (random.next_u64() % origins.len() as u64) as usize;
            let origin = snapshot(origins.swap_remove(index));
            let mut fresh = FreshVariantChecker {
                checker,
                store: &self.store,
                original: &origin.task.request.content_sha256,
                ran: false,
                duplicate: false,
                error: None,
            };
            let forged = forge(
                &origin,
                &mut fresh,
                &mut random,
                now_ms(),
                VARIANTS_PER_ORIGIN,
            );
            // Structurally unsuitable origins do not use up the kernel-run budget.
            checked += usize::from(fresh.ran);
            if let Some(error) = fresh.error {
                return Err(error);
            }
            if random.broken {
                tracing::error!(target: LOG_TARGET, "the system has no random numbers; no canaries are forged");
                empty = CanaryStock::RandomUnavailable;
                break;
            }
            match forged {
                Ok(canary) if canaries.insert(canary.record())? => ready += 1,
                Ok(_) => empty = CanaryStock::DuplicateOrRejected,
                Err(ForgeError::NoneConfirmed { .. }) if fresh.duplicate => {
                    empty = CanaryStock::DuplicateOrRejected;
                }
                Err(ForgeError::NoneConfirmed { .. })
                    if empty != CanaryStock::DuplicateOrRejected =>
                {
                    empty = CanaryStock::MutationUnconfirmed;
                }
                Err(ForgeError::BaselineNotAccepted) if empty == CanaryStock::IneligibleOrigins => {
                    empty = CanaryStock::BaselineUnconfirmed;
                }
                Err(error) => {
                    tracing::debug!(target: LOG_TARGET, %error, "no canary from this job")
                }
            }
        }
        Ok(if ready > 0 {
            CanaryStock::Ready(ready as u64)
        } else {
            empty
        })
    }
}

/// Give `forge` a chance to try another mutation when a one-use digest already
/// exists. Only the central checker can accept the baseline or reject a variant.
struct FreshVariantChecker<'a> {
    checker: &'a mut dyn TrustedChecker,
    store: &'a Store,
    original: &'a str,
    ran: bool,
    duplicate: bool,
    error: Option<StoreError>,
}

impl TrustedChecker for FreshVariantChecker<'_> {
    fn environment_fingerprint(&self) -> String {
        self.checker.environment_fingerprint()
    }

    fn check(&mut self, task: &EdgeTask) -> CheckVerdict {
        if self.error.is_some() {
            return CheckVerdict::Inconclusive;
        }
        if task.request.content_sha256 != self.original {
            match self
                .store
                .canary_content_in_use(&task.request.content_sha256)
            {
                Ok(true) => {
                    self.duplicate = true;
                    return CheckVerdict::Inconclusive;
                }
                Ok(false) => {}
                Err(error) => {
                    self.error = Some(error);
                    return CheckVerdict::Inconclusive;
                }
            }
        }
        self.ran = true;
        self.checker.check(task)
    }
}

fn snapshot(payload: LeanPayload) -> TaskSnapshot {
    TaskSnapshot {
        task: EdgeTask {
            request: payload.request,
            source: payload.source,
            signatures: payload.signatures,
            allowed_imports: payload.allowed_imports,
            required_modules: payload.required_modules,
            target_module: payload.target_module,
            allow_sorry: payload.allow_sorry,
        },
        submitter_member_id: payload.submitter_member_id,
    }
}
