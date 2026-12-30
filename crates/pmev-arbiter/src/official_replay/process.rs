use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};

use serde_json::json;

use super::protocol::{read_reply, Reply};
use super::Replay;
use crate::kernel_pool::{
    clean_command, extra_modules, verify_program, BaseError, Fault, LineProcess, StagedProof, Watch,
};

impl Replay {
    pub(super) fn command_for(&self, modules: &[String]) -> Command {
        let mut command = clean_command(&self.config.program);
        let separator = if cfg!(windows) { ";" } else { ":" };
        command
            .args(modules)
            // Compiled Lean otherwise carries on with a made-up value after a panic.
            .env("LEAN_ABORT_ON_PANIC", "1")
            // Return freed mimalloc segments to the OS via decommit/MADV_DONTNEED with a 200 ms
            // grace window: avoids mid-request page-fault churn seen at `delay=0` on P50 (~400-500 KiB)
            // proofs while bounding retained USS across `.dedicated` thread rotations (Wave 2 sweep).
            .env("MIMALLOC_PURGE_DELAY", "200")
            .env("MIMALLOC_PURGE_DECOMMITS", "1")
            .env("LEAN_SYSROOT", &self.config.toolchain)
            .env("LEAN_PATH", self.base.lean_path(separator));
        command
    }

    pub(super) fn replay(
        &self,
        process: &mut LineProcess,
        proof: &StagedProof,
        roots: &[String],
        watch: Watch<'_>,
    ) -> Result<Reply, Fault> {
        let id = self.id("replay");
        let Some(path) = proof.path().to_str() else {
            return Err(Fault::Io("the staging path is not UTF-8".into()));
        };
        let request = json!({"id": id, "kproof": path, "roots": roots}).to_string();
        let timeout = self.config.limits.check_timeout;
        read_reply(&process.exchange(&request, timeout, watch)?, &id)
    }

    pub(super) fn id(&self, what: &str) -> String {
        format!("{what}-{}", self.next_id.fetch_add(1, Ordering::Relaxed))
    }

    pub(super) fn verify_files(&self, stop: &AtomicBool) -> Result<(), Fault> {
        verify_program(&self.config.program, &self.config.program_sha256)?;
        self.base.verify(stop).map_err(|err| match err {
            BaseError::Stopped => Fault::Stopped,
            other => Fault::Io(other.to_string()),
        })
    }

    /// Sends all samples, before the process sees anything else.
    pub(super) fn prove(&self, process: &mut LineProcess, watch: Watch<'_>) -> Result<(), Fault> {
        let mut misjudged = Vec::new();
        for sample in &self.samples {
            let right = match self.replay(process, &sample.proof, &sample.root, watch)? {
                Reply::Accepted => sample.accepted,
                Reply::Rejected(_) => !sample.accepted,
                // A tool that cannot read files must not look strict.
                Reply::Error(_) => false,
            };
            if !right {
                misjudged.push(sample.name);
            }
        }
        if misjudged.is_empty() {
            return Ok(());
        }
        let names = misjudged.join(", ");
        Err(Fault::Protocol(format!(
            "the replay tool misjudged {names}"
        )))
    }

    pub(super) fn extra_modules(&self, imports: &[String]) -> Vec<String> {
        extra_modules(&self.config.preload, &self.base, imports)
    }
}
