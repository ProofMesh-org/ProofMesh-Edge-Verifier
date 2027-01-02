//! Only the two built-in requests from the worker's offline Lean check.

use super::*;
use crate::limits::MIB;
use crate::windows_diagnostic;

// Keep this independent of the worker. A change to its benchmark requires a fresh review here.
const SOURCE: &str =
    "import Lean\nexample : (List.range 2000).foldl (· + ·) 0 = 1999000 := by decide +kernel\n";
const STARTUP_SUM: &str =
    "import Init\nexample : (List.range 2000).foldl (· + ·) 0 = 1999000 := by decide +kernel\n";

impl Sandbox {
    /// The opt-in foreground worker must not run with an elevated process token.
    /// The offline check remains usable from a non-interactive diagnostic session.
    pub fn require_ordinary_process() -> Result<()> {
        use windows_sys::Win32::Security::{TokenElevation, TOKEN_ELEVATION};
        let fail = SandboxError::io("query foreground process elevation");
        // SAFETY: The pseudo handle is only borrowed to query our own process token.
        let token = process_token(unsafe { GetCurrentProcess() }, TOKEN_QUERY).map_err(fail)?;
        let mut info = TOKEN_ELEVATION::default();
        let size = size_of::<TOKEN_ELEVATION>() as u32;
        let mut returned = 0;
        // SAFETY: The class and size match the live, writable output structure.
        check(unsafe {
            GetTokenInformation(
                raw(&token),
                TokenElevation,
                (&mut info as *mut TOKEN_ELEVATION).cast(),
                size,
                &mut returned,
            )
        })
        .map_err(SandboxError::io("inspect foreground process elevation"))?;
        if returned != size || info.TokenIsElevated != 0 {
            return Err(SandboxError::invalid(
                "ordinary foreground process required",
            ));
        }
        Ok(())
    }

    /// Run a version check or the single-threaded built-in sum after explicit local consent.
    /// Running without the IME restriction also requires a supported legacy Windows client.
    /// The caller must supply a trusted, dedicated Lean installation and check the 4.36.0
    /// version response before requesting the sum. Directory permissions cannot prove provenance.
    pub fn run_home_lean(
        &self,
        spec: &ExecSpec,
        limits: &Limits,
        cancel: &AtomicBool,
        expected: HomeUiSupport,
    ) -> Result<ExecReport> {
        validate_fixed(spec, &base_environment(&spec.scratch)?, expected)?;
        validate_limits(spec, limits)?;
        require_local_access(spec)?;
        let mode = confirm_mode(expected, self.probe_home_job()?)?;
        self.run_for_profile(spec, limits, cancel, mode)
    }

    /// Check the pre-existing path-specific grant without changing it. This is not a
    /// trust or identity check. The grant is checked again before each invocation.
    pub fn check_home_lean_access(root: &Path) -> Result<()> {
        local_dir_key(root)?;
        windows_diagnostic::open_local(&root.join("bin/lean.exe"))
            .map_err(SandboxError::io("inspect local Lean installation"))?;
        Self::check_existing_grant(root)
    }

    /// Require the exact existing directory grant. Do not install or expand an ACL.
    pub fn check_existing_grant(root: &Path) -> Result<()> {
        local_dir_key(root)?;
        let sid = path_capability(root)?;
        let path = verbatim(root).map_err(SandboxError::io("resolve Lean directory"))?;
        let acl = NamedSecurity::read(&path, DACL_SECURITY_INFORMATION)
            .map_err(SandboxError::io("inspect Lean directory permissions"))?;
        if acl.dacl.is_null() || !acl.allows(&sid, READ_EXECUTE, SUB_CONTAINERS_AND_OBJECTS_INHERIT)
        {
            return Err(SandboxError::invalid(
                "Lean directory is not pre-authorized",
            ));
        }
        Ok(())
    }
}

fn confirm_mode(expected: HomeUiSupport, current: HomeUiSupport) -> Result<RunMode> {
    if current != expected {
        return Err(SandboxError::unsupported(
            "job_ui_verify",
            "job UI support changed during the offline check",
        ));
    }
    Ok(RunMode::Offline(current))
}

fn validate_fixed(
    spec: &ExecSpec,
    env: &BTreeMap<OsString, OsString>,
    expected: HomeUiSupport,
) -> Result<()> {
    spec.validate()?;
    let [root] = spec.read_only.as_slice() else {
        return Err(SandboxError::invalid("expected one Lean installation"));
    };
    let installation = local_dir_key(root)?;
    let scratch = local_dir_key(&spec.scratch)?;
    if installation.starts_with(&scratch)
        || scratch.starts_with(&installation)
        || spec.program.as_os_str() != root.join("bin").join("lean.exe").as_os_str()
        || !spec.outputs.is_empty()
        || &spec.env != env
    {
        return Err(SandboxError::invalid("unexpected offline Lean environment"));
    }
    let allowed = match spec.args.as_slice() {
        [version] => version == "--version" && spec.stdin.is_empty(),
        [jobs, count, input] => {
            jobs == "-j"
                && count == "1"
                && input == "--stdin"
                && (spec.stdin == SOURCE.as_bytes()
                    || (expected == HomeUiSupport::Full && spec.stdin == STARTUP_SUM.as_bytes()))
        }
        _ => false,
    };
    if !allowed {
        return Err(SandboxError::invalid("unexpected offline Lean request"));
    }
    Ok(())
}

// Compare directory components case-insensitively, including when only the drive case differs.
// The actual volume, device names and reparse points are checked by windows_diagnostic below.
fn local_dir_key(path: &Path) -> Result<PathBuf> {
    let invalid = || SandboxError::invalid("expected an unambiguous local directory");
    let text = path.to_str().ok_or_else(invalid)?;
    let [letter, b':', b'\\' | b'/', ..] = text.as_bytes() else {
        return Err(invalid());
    };
    if !letter.is_ascii_alphabetic()
        || text[3..].split(['\\', '/']).any(|part| {
            part.is_empty()
                || part.ends_with(['.', ' '])
                || part.contains([':', '"', '<', '>', '|', '*', '?'])
                || part.chars().any(char::is_control)
        })
    {
        return Err(invalid());
    }
    Ok(PathBuf::from(text.to_uppercase()))
}

fn validate_limits(spec: &ExecSpec, limits: &Limits) -> Result<()> {
    let memory_mib = if spec.stdin.is_empty() { 1024 } else { 4096 };
    let mut fixed = Limits::new(memory_mib * MIB, Duration::from_secs(60));
    fixed.max_file_bytes = 64 * MIB;
    fixed.watchdog.pressure = None;
    if limits != &fixed {
        return Err(SandboxError::invalid("unexpected offline Lean limits"));
    }
    Ok(())
}

fn require_local_access(spec: &ExecSpec) -> Result<()> {
    Sandbox::check_home_lean_access(&spec.read_only[0])?;
    windows_diagnostic::available_bytes(&spec.scratch)
        .map_err(SandboxError::io("inspect local scratch"))?;
    Ok(())
}

#[cfg(test)]
mod tests;
