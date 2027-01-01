//! Process-local session for a home worker that explicitly accepted missing IME isolation.

use super::*;

/// Only the opted-in home worker may open this session. Share one instance across
/// its claim and execution threads so that a failed check stops all new work.
pub struct HomeOrderSandbox {
    sandbox: Sandbox,
    revoked: AtomicBool,
}

impl HomeOrderSandbox {
    /// Require a fresh observation even if the caller just probed the host.
    pub fn begin(sandbox: Sandbox) -> Result<Self> {
        let session = Self {
            sandbox,
            revoked: AtomicBool::new(false),
        };
        session.recheck()?;
        Ok(session)
    }

    /// Revalidate before claiming. A changed or uncertain result ends this session.
    pub fn recheck(&self) -> Result<()> {
        check_session(&self.revoked, legacy_client::ensure_legacy_client, || {
            require_network_filtering()?;
            self.sandbox.probe_home_job()
        })
    }

    /// A previous claim check never authorizes execution on its own.
    pub fn run(&self, spec: &ExecSpec, limits: &Limits, cancel: &AtomicBool) -> Result<ExecReport> {
        self.recheck()?;
        run_if_active(&self.revoked, || {
            self.sandbox
                .run_for_profile(spec, limits, cancel, RunMode::HomeOrder)
        })
    }
}

fn active(revoked: &AtomicBool) -> Result<()> {
    if revoked.load(Ordering::SeqCst) {
        return Err(SandboxError::unsupported(
            "home_orders",
            "home order session ended; restart the worker",
        ));
    }
    Ok(())
}

fn check_session(
    revoked: &AtomicBool,
    client: impl FnOnce() -> Result<()>,
    probe: impl FnOnce() -> Result<HomeUiSupport>,
) -> Result<()> {
    active(revoked)?;
    let error = match client().and_then(|()| probe()) {
        // A concurrent probe may have failed while this one was running.
        Ok(HomeUiSupport::ImeUnavailable) => return active(revoked),
        Ok(HomeUiSupport::Full) => SandboxError::unsupported(
            "job_ui_verify",
            "full job UI protection is available; restart the worker",
        ),
        Err(error) => error,
    };
    revoked.store(true, Ordering::SeqCst);
    Err(error)
}

fn run_if_active<T>(revoked: &AtomicBool, run: impl FnOnce() -> Result<T>) -> Result<T> {
    active(revoked)?;
    run().inspect_err(|error| {
        // The real job or its access checks may fail after a successful empty probe.
        // A refused memory reservation is normal backpressure before job creation.
        if !matches!(error, SandboxError::InsufficientMemory { .. }) {
            revoked.store(true, Ordering::SeqCst);
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eligible(revoked: &AtomicBool) -> Result<()> {
        check_session(revoked, || Ok(()), || Ok(HomeUiSupport::ImeUnavailable))
    }

    fn assert_stopped(revoked: &AtomicBool) {
        assert!(eligible(revoked).is_err());
        let stopped = check_session(
            revoked,
            || panic!("client queried"),
            || panic!("job probed"),
        );
        assert!(stopped.is_err());
        assert!(run_if_active::<()>(revoked, || panic!("command started")).is_err());
    }

    #[test]
    fn client_refusal_precedes_the_job_probe() {
        let revoked = AtomicBool::new(false);
        let result = check_session(
            &revoked,
            || Err(SandboxError::unsupported("legacy_client", "ineligible")),
            || panic!("job probed on an ineligible host"),
        );
        assert!(matches!(
            result,
            Err(SandboxError::Unsupported {
                capability: "legacy_client",
                ..
            })
        ));
        assert_stopped(&revoked);
    }

    #[test]
    fn full_or_uncertain_support_permanently_stops_this_session() {
        for observation in [
            Ok(HomeUiSupport::Full),
            Err(SandboxError::unsupported("job_cpu_verify", "mismatch")),
            Err(SandboxError::io("job_ui_set")(
                io::ErrorKind::PermissionDenied.into(),
            )),
        ] {
            let revoked = AtomicBool::new(false);
            eligible(&revoked).unwrap();
            assert!(check_session(&revoked, || Ok(()), || observation).is_err());
            assert_stopped(&revoked);
        }
    }

    #[test]
    fn stale_success_cannot_reverse_an_overlapping_refusal() {
        let revoked = AtomicBool::new(false);
        let slow_probe = || {
            thread::scope(|scope| {
                scope.spawn(|| {
                    let full = check_session(&revoked, || Ok(()), || Ok(HomeUiSupport::Full));
                    assert!(full.is_err());
                });
            });
            Ok(HomeUiSupport::ImeUnavailable)
        };
        let result = check_session(&revoked, || Ok(()), slow_probe);
        assert!(result.is_err());
        assert_stopped(&revoked);
    }

    #[test]
    fn actual_job_or_access_failure_also_stops_new_work() {
        for error in [
            SandboxError::unsupported("legacy_client", "changed"),
            SandboxError::unsupported("job_ui_verify", "mismatch"),
            SandboxError::invalid("directory is not readable"),
            SandboxError::io("job_create")(io::ErrorKind::PermissionDenied.into()),
        ] {
            let revoked = AtomicBool::new(false);
            eligible(&revoked).unwrap();
            assert!(run_if_active::<()>(&revoked, || Err(error)).is_err());
            assert_stopped(&revoked);
        }
    }

    #[test]
    fn memory_refusal_is_preserved_and_can_be_retried_after_rechecking() {
        let revoked = AtomicBool::new(false);
        eligible(&revoked).unwrap();
        let result = run_if_active::<()>(&revoked, || {
            Err(SandboxError::InsufficientMemory {
                allowed_bytes: 0,
                required_bytes: 1,
            })
        });
        assert!(matches!(
            result,
            Err(SandboxError::InsufficientMemory { .. })
        ));
        eligible(&revoked).unwrap();
        assert_eq!(run_if_active(&revoked, || Ok(42)).unwrap(), 42);
    }
}
