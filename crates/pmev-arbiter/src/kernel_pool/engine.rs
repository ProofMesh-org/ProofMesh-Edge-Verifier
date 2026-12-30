use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use super::{
    clean_command, hash_file, sieve, BaseError, BaseInventory, Engine, Fault, KernelFailure,
    KernelFailureKind, LineProcess, Sieve, Watch, MAX_PROGRAM_BYTES,
};
use crate::guard_v2::ALLOWED_AXIOMS;

impl Sieve {
    fn base_command(&self, modules: &[String]) -> Command {
        let mut command = clean_command(&self.config.program);
        for module in modules {
            command.arg("--olean").arg(module);
        }
        command
            .arg("--lean-path")
            .arg(self.base.lean_path(";"))
            .arg("--allowed-axioms")
            .arg(ALLOWED_AXIOMS.join(","))
            // Without it a base that redefines Nat.add is believed (upstream 65fef71 made
            // the check the default later).
            .arg("--verify-builtins")
            .arg("-j")
            .arg(self.config.threads.to_string());
        // `clean_command` clears the parent environment, so `sieve` does not inherit systemd's
        // `MALLOC_ARENA_MAX`. On many-core Linux hosts, cap glibc arenas and disable dynamic
        // mmap-threshold inflation (which otherwise auto-scales to 32 MiB and traps freed heavy
        // proof buffers in thread arenas) so >= 512 KiB transient allocations `munmap` on drop.
        #[cfg(target_os = "linux")]
        command
            .env("MALLOC_ARENA_MAX", "2")
            .env("MALLOC_MMAP_THRESHOLD_", "524288");
        command
    }

    pub(super) fn oneshot_command(
        &self,
        file: &Path,
        roots: &[String],
        modules: &[String],
    ) -> Command {
        let mut command = self.base_command(modules);
        command.arg("--kproof").arg(file).arg("--json");
        for root in roots {
            command.arg("--check-axioms-of").arg(root);
        }
        command
    }
}

impl Engine for Sieve {
    fn prepare(&self, stop: &AtomicBool) -> Result<(), Fault> {
        verify_program(&self.config.program, &self.config.program_sha256)?;
        self.base.verify(stop).map_err(|err| match err {
            BaseError::Stopped => Fault::Stopped,
            other => Fault::Io(other.to_string()),
        })
    }

    fn command(&self) -> Command {
        let mut command = self.base_command(&self.config.preload);
        command
            .arg("--serve-kproof")
            .arg("--kproof-root")
            .arg(self.staging.dir());
        command
    }

    /// The daemon reads its input only once the base is loaded, so the first answer to a
    /// ping means ready.
    fn await_ready(
        &self,
        process: &mut LineProcess,
        timeout: Duration,
        watch: Watch<'_>,
    ) -> Result<(), Fault> {
        self.ping(process, timeout, watch)
    }

    fn ping(
        &self,
        process: &mut LineProcess,
        timeout: Duration,
        watch: Watch<'_>,
    ) -> Result<(), Fault> {
        let id = format!("ping-{}", self.ping.fetch_add(1, Ordering::Relaxed));
        let line = process.exchange(&sieve::ping_request(&id), timeout, watch)?;
        sieve::read_ping(&line, &id)
    }
}

pub(crate) fn verify_program(path: &Path, expected: &str) -> Result<(), Fault> {
    let actual = hash_file(path, MAX_PROGRAM_BYTES)
        .map_err(|err| Fault::Io(format!("cannot read {}: {err}", path.display())))?;
    if actual != expected {
        return Err(Fault::Io(format!(
            "{} is not the pinned build",
            path.display()
        )));
    }
    Ok(())
}

/// Names go on a command line and into JSON; the kernels look them up verbatim.
pub(crate) fn check_roots(roots: &[String]) -> Result<(), KernelFailure> {
    let usable = |root: &String| {
        !root.is_empty()
            && !root.starts_with('-')
            && root.trim() == root
            && !root.chars().any(char::is_control)
    };
    if roots.is_empty() || !roots.iter().all(usable) {
        return Err(KernelFailure::new(
            KernelFailureKind::NotChecked,
            "the target constants cannot be named to the kernel",
        ));
    }
    Ok(())
}

/// By Lean convention `Mathlib` imports all of `Mathlib.*`.
pub(crate) fn extra_modules(
    preload: &[String],
    base: &BaseInventory,
    imports: &[String],
) -> Vec<String> {
    let covered = |module: &str| {
        preload.iter().any(|loaded| {
            module
                .strip_prefix(loaded.as_str())
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
        })
    };
    imports
        .iter()
        .filter(|module| !covered(module) && base.contains(module))
        .cloned()
        .collect()
}
