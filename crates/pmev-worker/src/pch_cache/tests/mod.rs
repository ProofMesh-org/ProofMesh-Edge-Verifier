use std::ffi::OsString;

#[cfg(windows)]
use super::files::remove_cached_file;
use super::*;
use pmev_sandbox::outcome::{Captured, KillReason};
use std::time::Duration;

fn ok_report(outputs: Vec<PathBuf>) -> ExecReport {
    ExecReport {
        termination: Termination::Exited(0),
        stdout: Captured::default(),
        stderr: Captured::default(),
        outputs,
        wall_time: Duration::from_millis(10),
        memory_limit_bytes: GIB,
        peak_memory_bytes: 0,
        process_limit_hits: 0,
        scratch_exhausted: false,
    }
}

// Keep the original tests:: paths for test filters and --list.
include!("key.rs");
include!("cache.rs");
include!("imports.rs");
