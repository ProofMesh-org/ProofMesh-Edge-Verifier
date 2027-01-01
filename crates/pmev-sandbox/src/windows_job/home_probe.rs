//! Compare UI restrictions on separate empty jobs. No handle leaves a probe.

use super::*;
use windows_sys::Win32::Foundation::ERROR_INVALID_PARAMETER;

#[cfg(test)]
mod tests;

/// An observation from this check only. Ordinary jobs always require full protection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HomeUiSupport {
    /// The complete job configuration passed, including readback.
    Full,
    /// The other eight restrictions passed and Windows rejected IME in isolation.
    ImeUnavailable,
}

impl Sandbox {
    /// Checks empty jobs without starting a process or changing the sandbox.
    /// This cannot establish whether a toolchain can run in an AppContainer.
    pub fn probe_home_job(&self) -> Result<HomeUiSupport> {
        classify(|request| Job::probe_ui(self.processors, request))
    }
}

fn ui_set_rejected(error: &SandboxError) -> bool {
    matches!(
        error,
        SandboxError::Io { context: "job_ui_set", source }
            if source.raw_os_error() == Some(ERROR_INVALID_PARAMETER as i32)
    )
}

fn classify(mut probe: impl FnMut(UiRequest) -> Result<()>) -> Result<HomeUiSupport> {
    let full_error = match probe(UiRequest::Full) {
        Ok(()) => return Ok(HomeUiSupport::Full),
        Err(error) if ui_set_rejected(&error) && known_ui_binding() => error,
        Err(error) => return Err(error),
    };

    probe(UiRequest::Base)?;
    match probe(UiRequest::ImeOnly) {
        // Both subsets work. The original combination failure remains unexplained.
        Ok(()) => return Err(full_error),
        Err(error) if ui_set_rejected(&error) => {}
        Err(error) => return Err(error),
    }

    // A transient failure must never select a reduced profile.
    match probe(UiRequest::Full) {
        Ok(()) => Ok(HomeUiSupport::Full),
        Err(error) if ui_set_rejected(&error) => Ok(HomeUiSupport::ImeUnavailable),
        Err(error) => Err(error),
    }
}
