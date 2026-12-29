//! Runs untrusted `lean` programs inside an operating system sandbox.

pub mod limits;
#[cfg(target_os = "linux")]
pub mod linux_cgroup;
#[cfg(target_os = "linux")]
pub mod linux_ns;
pub mod outcome;
#[cfg(windows)]
pub mod windows_diagnostic;
#[cfg(windows)]
pub mod windows_job;
pub mod workspace_asm;
