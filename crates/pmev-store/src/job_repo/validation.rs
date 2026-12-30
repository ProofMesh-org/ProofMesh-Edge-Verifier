//! Shared bounds and lease identity checks.

use super::MAX_TTL_MS;
use crate::convert::check;
use crate::error::Result;
use pmev_contract::edge_v2::LeaseRef;
use pmev_contract::pm_v1::{
    is_valid_identifier, is_valid_lease_id, is_valid_worker_id, FailureClass, MAX_DETAIL_LEN,
};

pub(super) fn check_ttl(ttl_ms: u64) -> Result<()> {
    check((1..=MAX_TTL_MS).contains(&ttl_ms), "ttl out of range")
}

pub(super) fn check_detail(detail: Option<&str>) -> Result<()> {
    check(
        detail.is_none_or(|d| d.len() <= MAX_DETAIL_LEN),
        "detail too long",
    )
}

/// `LeaseRef::validate` does not fit here: it wants the opaque handle given to workers,
/// while the store works with the real request ID.
pub(crate) fn check_lease(lease: &LeaseRef, worker_id: &str) -> Result<()> {
    check(
        is_valid_lease_id(&lease.lease_id)
            && is_valid_identifier(&lease.request_id)
            && lease.epoch >= 1
            && lease.attempt >= 1,
        "invalid lease",
    )?;
    check(is_valid_worker_id(worker_id), "invalid worker_id")
}

pub(super) fn is_infra(class: FailureClass) -> bool {
    class != FailureClass::ProofRejected
}
