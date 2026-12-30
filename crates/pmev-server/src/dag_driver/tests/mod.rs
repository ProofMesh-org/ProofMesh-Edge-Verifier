//! Keep test entry points here so their fully qualified names remain stable.

mod closure;
mod sandbox;

use super::compiler::{KPROOF_OUT, OLEAN_OUT};
use super::files::sha256_hex;
use super::review::CLOSURE_LIMIT_DETAIL;
use super::*;
use closure::*;
use sandbox::*;

use crate::metrics::Metrics;
use crate::statement_compiler::CompilerLimits;
use pmev_arbiter::kernel_pool::{KernelFailureKind, Staging};
use pmev_contract::pm_v1::is_valid_sha256_hex;
use pmev_sandbox::limits::MIB;
use pmev_sandbox::outcome::{Captured, ExecReport, KillReason, Termination};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

include!("review.rs");
include!("compilation.rs");
