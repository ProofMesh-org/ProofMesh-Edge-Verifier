use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom, Write};
use std::sync::atomic::AtomicBool;

use tempfile::tempdir;

use super::frame::{build_pmpl_header, encode_group_envelope};
use super::index::GroupLoc;
use super::read::decompress_zstd_bounded;
use super::*;
use crate::inflight_gate::InflightRawGate;
use crate::local_store::LocalStore;
use crate::oleanz::tests::make_synthetic_olean;
use crate::oleanz::TransformMode;

// Keep the original tests:: paths for fully qualified test filters.
include!("round_trip.rs");
include!("recovery.rs");
include!("integrity.rs");
