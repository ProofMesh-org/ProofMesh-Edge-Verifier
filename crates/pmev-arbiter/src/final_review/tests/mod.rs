mod home_orders;
mod mathlib;
mod real_kernels;

use std::collections::BTreeSet;
use std::num::NonZeroU32;
use std::sync::mpsc::channel;
use std::time::Duration;

use pmev_contract::pm_v1::format_lease_id;
use sha2::{Digest, Sha256};

use super::*;
use crate::kernel_pool::{BaseInventory, BaseRoot, KernelConfig, PoolLimits};
use crate::official_replay::ReplayConfig;
use crate::receipt_signer::ReceiptKey;
use crate::statement_lock::Frozen;
use crate::test_support::{eventually, limits, sign_tree, FakeKernel, TOOLCHAIN};

// Keep the original final_review::tests::* names for --exact filters.
include!("fixtures.rs");
include!("verdicts.rs");
include!("statements.rs");
include!("restricted.rs");
include!("samples.rs");
include!("service.rs");
include!("kernel_modes.rs");
