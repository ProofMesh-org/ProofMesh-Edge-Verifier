use crate::common::*;
use pmev_contract::{
    pm_v1::{JobState, Outcome, Receipt},
    tier::MemoryTier,
};
use pmev_store::*;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Barrier,
};

// Keep the original fencing::<test> paths in the test harness.
include!("leases.rs");
include!("submissions.rs");
include!("deadlines.rs");
