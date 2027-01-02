//! Windows sandbox: a job object for resources, an AppContainer for access.
//!
//! The child gets a restricted copy of the caller's token inside an AppContainer with a
//! random identity. It holds no network capability, so the Windows Filtering Platform drops
//! its traffic, loopback included. It can open only files whose access list names the
//! container, one of its private capabilities, or all application packages (system files).
//! No firewall rule, container profile or other system setting is created.
//!
//! What a job object cannot do on Windows:
//! - The memory ceiling covers committed memory. File-backed read-only pages of mapped
//!   libraries are reclaimable cache and are not counted.
//! - There is no kernel limit on file size. Scratch is measured at every watchdog interval,
//!   so a run can overshoot by what it writes in one interval before it is killed.

use std::collections::{BTreeMap, HashSet};
use std::ffi::{c_void, OsStr, OsString};
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::io::{self, Read, Write};
use std::mem::{size_of, size_of_val, zeroed};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Win32::Foundation::{
    LocalFree, SetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE,
    WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    GetNamedSecurityInfoW, SetEntriesInAclW, SetNamedSecurityInfoW, EXPLICIT_ACCESS_W,
    GRANT_ACCESS, SDDL_REVISION_1, SE_FILE_OBJECT, TRUSTEE_IS_SID, TRUSTEE_W,
};
use windows_sys::Win32::Security::Isolation::DeriveAppContainerSidFromAppContainerName;
use windows_sys::Win32::Security::{
    AccessCheck, CreateRestrictedToken, CreateWellKnownSid, DeriveCapabilitySidsFromName,
    DuplicateTokenEx, EqualSid, FreeSid, GetAce, GetLengthSid, GetSecurityDescriptorDacl,
    GetSecurityDescriptorOwner, GetTokenInformation, SecurityIdentification, TokenAppContainerSid,
    TokenCapabilities, TokenImpersonation, TokenIsAppContainer, TokenUser,
    WinBuiltinAdministratorsSid, ACCESS_ALLOWED_ACE, ACL, DACL_SECURITY_INFORMATION,
    DISABLE_MAX_PRIVILEGE, GENERIC_MAPPING, GROUP_SECURITY_INFORMATION, LABEL_SECURITY_INFORMATION,
    OBJECT_INHERIT_ACE, OWNER_SECURITY_INFORMATION, PRIVILEGE_SET,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
    SID_AND_ATTRIBUTES, SUB_CONTAINERS_AND_OBJECTS_INHERIT, TOKEN_ALL_ACCESS, TOKEN_ASSIGN_PRIMARY,
    TOKEN_DUPLICATE, TOKEN_GROUPS, TOKEN_INFORMATION_CLASS, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, CreateFileW, FindClose, FindFirstStreamW, FindNextStreamW,
    FindStreamInfoStandard, GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, CREATE_NEW,
    FILE_ALL_ACCESS, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_EXECUTE,
    FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_READ_DATA, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, OPEN_EXISTING, WIN32_FIND_STREAM_DATA,
};
use windows_sys::Win32::System::JobObjects::{
    CreateJobObjectW, IsProcessInJob, JobObjectAssociateCompletionPortInformation,
    JobObjectBasicAccountingInformation, JobObjectBasicUIRestrictions,
    JobObjectExtendedLimitInformation, JobObjectGroupInformationEx, QueryInformationJobObject,
    SetInformationJobObject, TerminateJobObject, JOBOBJECTINFOCLASS,
    JOBOBJECT_ASSOCIATE_COMPLETION_PORT, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
    JOBOBJECT_BASIC_UI_RESTRICTIONS, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION,
    JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOB_OBJECT_LIMIT_PRIORITY_CLASS,
};
use windows_sys::Win32::System::Pipes::{CreatePipe, PeekNamedPipe};
use windows_sys::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_HANDLE,
    SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
    SERVICE_STATUS_PROCESS,
};
use windows_sys::Win32::System::SystemInformation::{
    GetSystemWindowsDirectoryW, GetTickCount, GlobalMemoryStatusEx, GROUP_AFFINITY, MEMORYSTATUSEX,
};
use windows_sys::Win32::System::SystemServices::{
    ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE, JOB_OBJECT_MSG_ACTIVE_PROCESS_LIMIT,
    JOB_OBJECT_MSG_JOB_MEMORY_LIMIT, JOB_OBJECT_UILIMIT_ALL, JOB_OBJECT_UILIMIT_IME,
    MAXIMUM_ALLOWED, SE_GROUP_ENABLED,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessAsUserW, DeleteProcThreadAttributeList, GetCurrentProcess, GetExitCodeProcess,
    GetProcessAffinityMask, GetProcessGroupAffinity, InitializeProcThreadAttributeList,
    OpenProcessToken, ResumeThread, UpdateProcThreadAttribute, WaitForSingleObject,
    CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, EXTENDED_STARTUPINFO_PRESENT,
    LPPROC_THREAD_ATTRIBUTE_LIST, NORMAL_PRIORITY_CLASS, PROCESS_INFORMATION,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_JOB_LIST, STARTF_USESTDHANDLES,
    STARTUPINFOEXW,
};
use windows_sys::Win32::System::IO::{
    CancelSynchronousIo, CreateIoCompletionPort, GetQueuedCompletionStatus,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};

mod cpu_list;
mod home_lean;
mod home_orders;
mod home_probe;
#[cfg(test)]
mod job_checks;
mod legacy_client;

use self::cpu_list::host_processors;
use crate::limits::{process_memory_budget, ExecSpec, HostMemory, Limits, Watchdog};
use crate::outcome::{Captured, ExecReport, KillReason, SandboxError, Termination};
pub use home_orders::HomeOrderSandbox;
pub use home_probe::HomeUiSupport;

#[link(name = "ntdll")]
extern "system" {
    // Present since Windows 8. Not in the public headers.
    fn NtCreateLowBoxToken(
        token: *mut HANDLE,
        existing: HANDLE,
        access: u32,
        attributes: *const OBJECT_ATTRIBUTES,
        package: PSID,
        capability_count: u32,
        capabilities: *const SID_AND_ATTRIBUTES,
        handle_count: u32,
        handles: *const HANDLE,
    ) -> i32;
}

type Result<T> = std::result::Result<T, SandboxError>;

/// A program must bring every library it needs that Windows itself does not ship. For example
/// `vcruntime140.dll` in System32 may be closed to AppContainers, and the process then ends
/// with STATUS_ACCESS_DENIED before it runs.
const READ_EXECUTE: u32 = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
/// Any right that could change a file, its attributes, its name or its permissions.
/// `FILE_GENERIC_WRITE` without the read-control and synchronize bits it shares with reads,
/// plus DELETE, WRITE_DAC, WRITE_OWNER and FILE_DELETE_CHILD.
const ANY_WRITE: u32 = (FILE_GENERIC_WRITE & !FILE_GENERIC_READ) | 0x000D_0040;
const CAS_CAPABILITY: &str = "pmev.sandbox.cas.read";
const MAX_COMMAND_LINE_UTF16: usize = 32_767;
const MAX_SCRATCH_ENTRIES: usize = 100_000;
const TICK: Duration = Duration::from_millis(50);
const TEARDOWN: Duration = Duration::from_secs(10);

/// Share of the fastest processors that a sandbox uses unless told otherwise.
const DEFAULT_CPU_PERCENT: u32 = 50;

// Both kinds of worker jobs need the shared cache. Offline checks never do.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RunMode {
    Ordinary,
    HomeOrder,
    Offline(HomeUiSupport),
}

impl RunMode {
    fn request(self, ensure_legacy_client: impl FnOnce() -> Result<()>) -> Result<UiRequest> {
        match self {
            Self::Ordinary | Self::Offline(HomeUiSupport::Full) => Ok(UiRequest::Full),
            Self::HomeOrder | Self::Offline(HomeUiSupport::ImeUnavailable) => {
                ensure_legacy_client()?;
                Ok(UiRequest::Base)
            }
        }
    }

    fn needs_cache(self) -> bool {
        matches!(self, Self::Ordinary | Self::HomeOrder)
    }

    fn check_input(self, delivered: bool) -> Result<()> {
        if !delivered && matches!(self, Self::Offline(_)) {
            return Err(SandboxError::invalid("incomplete offline Lean input"));
        }
        Ok(())
    }
}

/// Job object plus AppContainer executor.
#[derive(Debug)]
pub struct Sandbox {
    processors: ProcessorSet,
}

impl Sandbox {
    /// Checks network filtering and selects half of the fastest processors.
    /// Call [`Self::probe_job`] separately to check job configuration without a child.
    pub fn new() -> Result<Self> {
        Self::with_cpu_percent(DEFAULT_CPU_PERCENT)
    }

    /// Confines programs to `percent` (1 to 100) of the processors in the fastest class, and at
    /// least one. The others, including all efficiency cores, stay free for the user.
    /// Beyond 64 processors, only one processor group is used and the share is taken of that.
    ///
    /// All sandboxes with the same share use the same processors. Job object weights and rate
    /// caps are not used: measured on a hybrid CPU, they left the wake-up latency of other
    /// programs about as high as no limit did.
    pub fn with_cpu_percent(percent: u32) -> Result<Self> {
        if !(1..=100).contains(&percent) {
            return Err(SandboxError::invalid("cpu percent must be from 1 to 100"));
        }
        require_network_filtering()?;
        let processors = select_processors(&host_processors()?, &allowed_processors()?, percent)
            .ok_or_else(|| {
                SandboxError::unsupported("cpu_affinity", "no usable processor found")
            })?;
        Ok(Self { processors })
    }

    /// Configures and drops an empty job using the toolchain probe's nominal ceilings.
    /// No child, file permissions or memory lease are involved. This cannot check process
    /// creation, AppContainer isolation or the availability of any toolchain.
    pub fn probe_job(&self) -> Result<()> {
        Job::sample(self.processors).map(drop)
    }

    /// Runs one command and waits for its whole process tree to end.
    ///
    /// Every `read_only` path must have been made readable with [`grant_read_only`], or be
    /// a directory created by `JobWorkspace`, or be a system directory. `scratch` gets a new
    /// access list and afterwards holds nothing but the requested outputs.
    pub fn run(&self, spec: &ExecSpec, limits: &Limits, cancel: &AtomicBool) -> Result<ExecReport> {
        self.run_for_profile(spec, limits, cancel, RunMode::Ordinary)
    }

    // home_lean and home_orders recheck UI support before requesting a reduced profile.
    fn run_for_profile(
        &self,
        spec: &ExecSpec,
        limits: &Limits,
        cancel: &AtomicBool,
        mode: RunMode,
    ) -> Result<ExecReport> {
        spec.validate()?;
        limits.validate()?;
        if limits.watchdog.pressure.is_some() {
            return Err(SandboxError::unsupported(
                "memory_pressure",
                "Windows has no stall metric; set the pressure limit to None",
            ));
        }
        // `swap_bytes` is an upper bound and none is granted here: the job limit already covers
        // all committed memory, wherever Windows keeps it.
        // The services can be stopped at any time, so this is checked for every run.
        require_network_filtering()?;
        if !has_exe_extension(&spec.program) {
            // CreateProcess hands other extensions to cmd.exe, which has different quoting.
            return Err(SandboxError::invalid("program must be an .exe file"));
        }
        let scratch = verbatim(&spec.scratch).map_err(SandboxError::io("resolve scratch"))?;
        require_empty_dir(&scratch)?;
        let mut command_line = command_line(&spec.program, &spec.args)?;
        let environment = environment_block(&spec.env)?;
        let memory_lease =
            process_memory_budget().try_reserve(host_memory()?, limits.memory_bytes)?;
        let ceiling = job_memory(memory_lease.bytes())?;

        // Empty jobs can probe any mask. Every reduced execution also needs a legacy client.
        let request = mode.request(legacy_client::ensure_legacy_client)?;
        let container = Container::new(&spec.read_only, mode)?;
        let job = Job::configured(ceiling, limits.max_processes, self.processors, request)?;
        let memory = ceiling as u64;
        container
            .open_scratch(&scratch)
            .map_err(SandboxError::io("set scratch permissions"))?;

        let pipes = |stage| pipe().map_err(SandboxError::io(stage));
        let (stdin_read, stdin_write) = pipes("create stdin pipe")?;
        let (stdout_read, stdout_write) = pipes("create stdout pipe")?;
        let (stderr_read, stderr_write) = pipes("create stderr pipe")?;

        let started = Instant::now();
        let child = spawn(
            &spec.program,
            &mut command_line,
            &environment,
            &spec.scratch,
            &container,
            &job,
            [&stdin_read, &stdout_write, &stderr_write],
        )?;
        drop((stdin_read, stdout_write, stderr_write));
        // The child is suspended. An error here drops the job, which kills it.
        verify_isolation(&child, &job, &container, self.processors, spec, mode)?;

        let stdout = drain(stdout_read, limits.max_stream_bytes);
        let stderr = drain(stderr_read, limits.max_stream_bytes);
        let stdin = feed(stdin_write, spec.stdin.clone());
        // SAFETY: the thread handle is owned by `child`.
        if unsafe { ResumeThread(raw(&child.thread)) } == u32::MAX {
            return Err(last_error("resume sandboxed process"));
        }

        let mut run = Supervisor {
            job: &job,
            limits,
            scratch: &scratch,
            memory_hit: false,
            process_limit_hits: 0,
            scratch_exhausted: false,
            unreadable: HashSet::new(),
        };
        let killed = run.wait(&child, started, cancel)?;
        let wall_time = started.elapsed();
        job.terminate_and_wait()?;
        let delivered = finish(stdin)?;
        let (stdout, stderr) = (finish(stdout)?, finish(stderr)?);
        let exit_code = child.exit_code()?;
        run.drain_messages();
        let mut reason = killed.or(run.memory_hit.then_some(KillReason::MemoryLimit));
        // A program can write a lot and exit between two samples.
        if run.scratch_over_limit(true) {
            reason = reason.or(Some(KillReason::FileSizeLimit));
        }
        let (process_limit_hits, scratch_exhausted) =
            (run.process_limit_hits, run.scratch_exhausted);

        let outputs = keep_outputs(&scratch, &spec.outputs, &container)
            .map_err(SandboxError::io("clean scratch"))?;
        mode.check_input(delivered)?;
        Ok(ExecReport {
            termination: match reason {
                Some(reason) => Termination::Killed(reason),
                // NTSTATUS crash codes keep their usual negative form.
                None => Termination::Exited(exit_code as i32),
            },
            stdout,
            stderr,
            outputs,
            wall_time,
            memory_limit_bytes: memory,
            // The kernel adds requests that it refused, so the raw value can pass the limit.
            peak_memory_bytes: job
                .peak_memory()
                .map_err(SandboxError::io("query job"))?
                .min(memory),
            process_limit_hits,
            scratch_exhausted,
        })
    }
}

/// Variables most Windows programs need. Contains nothing about the user.
pub fn base_environment(scratch: &Path) -> Result<BTreeMap<OsString, OsString>> {
    let mut buffer = [0u16; 260];
    // SAFETY: the buffer length is passed in elements.
    let len = unsafe { GetSystemWindowsDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) };
    let windows = match buffer.get(..len as usize) {
        Some(path) if !path.is_empty() => OsString::from_wide(path),
        _ => return Err(last_error("locate Windows directory")),
    };
    Ok(BTreeMap::from([
        ("SystemRoot".into(), windows),
        ("TEMP".into(), scratch.into()),
        ("TMP".into(), scratch.into()),
    ]))
}

/// Lets sandboxes that list exactly this directory in `ExecSpec::read_only` read and run it.
///
/// Adds one inheritable entry to the access list of an existing tree, such as a toolchain
/// owned by the worker. Repeating it is cheap. Do not use it on a `JobWorkspace`: the entry
/// would be propagated through the hard links to the CAS.
pub fn grant_read_only(root: &Path) -> Result<()> {
    let sid = path_capability(root)?;
    grant(root, &sid, SUB_CONTAINERS_AND_OBJECTS_INHERIT)
}

/// Lets every sandbox read files of the CAS, but not list its directories.
///
/// Objects must be created inside `root` to inherit the entry. An object moved in from
/// elsewhere stays unreadable for the sandbox.
pub fn grant_cas_read(root: &Path) -> Result<()> {
    let sid = capability_sid(CAS_CAPABILITY).map_err(SandboxError::io("derive capability"))?;
    grant(root, &sid, OBJECT_INHERIT_ACE)
}

// ---------------------------------------------------------------------------------------
// Supervision

struct Supervisor<'a> {
    job: &'a Job,
    limits: &'a Limits,
    scratch: &'a Path,
    memory_hit: bool,
    process_limit_hits: u64,
    scratch_exhausted: bool,
    /// Scratch directories that could not be listed in the previous sample.
    unreadable: HashSet<PathBuf>,
}

impl Supervisor<'_> {
    /// Returns when the main process ended or has to be killed.
    fn wait(
        &mut self,
        child: &Child,
        started: Instant,
        cancel: &AtomicBool,
    ) -> Result<Option<KillReason>> {
        let mut watchdog = Watchdog::new(self.limits.watchdog.clone());
        let mut next_sample = Duration::ZERO;
        loop {
            let elapsed = started.elapsed();
            if elapsed >= self.limits.wall_time {
                return Ok(Some(KillReason::WallTimeout));
            }
            if cancel.load(Ordering::Relaxed) {
                return Ok(Some(KillReason::Cancelled));
            }
            if elapsed >= next_sample {
                next_sample = elapsed + self.limits.watchdog.interval;
                let used = self
                    .job
                    .current_memory()
                    .map_err(SandboxError::io("query job memory"))?;
                if let Some(reason) = watchdog.observe(elapsed, used, None) {
                    return Ok(Some(reason));
                }
                if self.scratch_over_limit(false) {
                    return Ok(Some(KillReason::FileSizeLimit));
                }
            }
            let wait = TICK
                .min(next_sample.saturating_sub(elapsed))
                .min(self.limits.wall_time.saturating_sub(elapsed));
            if let Some(message) = self.job.message(wait) {
                self.note(message);
            }
            if self.memory_hit {
                return Ok(Some(KillReason::MemoryLimit));
            }
            if child.has_exited() {
                return Ok(None);
            }
        }
    }

    fn note(&mut self, message: u32) {
        match message {
            JOB_OBJECT_MSG_JOB_MEMORY_LIMIT => self.memory_hit = true,
            JOB_OBJECT_MSG_ACTIVE_PROCESS_LIMIT => self.process_limit_hits += 1,
            _ => {}
        }
    }

    fn drain_messages(&mut self) {
        while let Some(message) = self.job.message(Duration::ZERO) {
            self.note(message);
        }
    }

    /// Measures scratch. `last` means the job is gone and nothing can change any more.
    fn scratch_over_limit(&mut self, last: bool) -> bool {
        let usage = measure(self.scratch);
        // Deleting a directory makes it unreadable for a moment. Staying unreadable means
        // the program is hiding data from this check.
        let hidden = if last {
            !usage.unreadable.is_empty()
        } else {
            usage.unreadable.iter().any(|p| self.unreadable.contains(p))
        };
        self.unreadable = usage.unreadable;
        self.scratch_exhausted |= usage.total > self.limits.scratch_bytes
            || usage.entries > MAX_SCRATCH_ENTRIES
            || hidden;
        self.scratch_exhausted || usage.largest > self.limits.max_file_bytes
    }
}

#[derive(Default)]
struct Usage {
    total: u64,
    largest: u64,
    entries: usize,
    unreadable: HashSet<PathBuf>,
}

/// `root` must be a verbatim path: the program can create names that Win32 would rewrite.
fn measure(root: &Path) -> Usage {
    let mut usage = Usage::default();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        // Directories can carry named streams as well.
        usage.add_streams(&dir);
        let listing = match fs::read_dir(&dir) {
            Ok(listing) => listing,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => {
                usage.unreadable.insert(dir);
                continue;
            }
        };
        for entry in listing.flatten() {
            usage.entries += 1;
            if usage.entries > MAX_SCRATCH_ENTRIES {
                return usage;
            }
            let Ok(meta) = entry.metadata() else { continue };
            if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                continue;
            }
            if meta.is_dir() {
                pending.push(entry.path());
            } else {
                usage.add_streams(&entry.path());
            }
        }
    }
    usage
}

impl Usage {
    /// Counts all data streams. Directory listings show neither named streams nor the
    /// current size of a file that is still open.
    fn add_streams(&mut self, path: &Path) {
        let name = wide(path.as_os_str());
        // SAFETY: plain output structure, valid when zeroed.
        let mut data: WIN32_FIND_STREAM_DATA = unsafe { zeroed() };
        let out: *mut WIN32_FIND_STREAM_DATA = &mut data;
        // SAFETY: `name` is NUL-terminated and `out` matches the requested info level.
        let find =
            unsafe { FindFirstStreamW(name.as_ptr(), FindStreamInfoStandard, out.cast(), 0) };
        if find == INVALID_HANDLE_VALUE {
            return;
        }
        loop {
            let size = u64::try_from(data.StreamSize).unwrap_or(0);
            self.total = self.total.saturating_add(size);
            self.largest = self.largest.max(size);
            self.entries += 1;
            // SAFETY: the handle is open and the buffer has the same type as before.
            if self.entries > MAX_SCRATCH_ENTRIES
                || unsafe { FindNextStreamW(find, (&raw mut data).cast()) } == 0
            {
                break;
            }
        }
        // SAFETY: opened above, closed once.
        unsafe { FindClose(find) };
    }
}

/// Deletes everything except the requested regular files and returns those that exist.
fn keep_outputs(
    scratch: &Path,
    wanted: &[PathBuf],
    container: &Container,
) -> io::Result<Vec<PathBuf>> {
    // Rebuilt from its components, so that `/` and `\` compare equal.
    let fold = |path: &Path| {
        let path: PathBuf = path.components().collect();
        path.to_string_lossy().to_lowercase()
    };
    let files: HashSet<String> = wanted.iter().map(|p| fold(p)).collect();
    let dirs: HashSet<String> = wanted
        .iter()
        .flat_map(|p| p.ancestors().skip(1))
        .map(fold)
        .collect();
    let mut pending = vec![PathBuf::new()];
    while let Some(relative) = pending.pop() {
        for entry in fs::read_dir(scratch.join(&relative))? {
            let entry = entry?;
            let relative = relative.join(entry.file_name());
            let meta = entry.metadata()?;
            let real = meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0;
            if real && meta.is_dir() && dirs.contains(&fold(&relative)) {
                pending.push(relative);
            } else if !(real && meta.is_file() && files.contains(&fold(&relative))) {
                remove_untrusted(&entry.path(), &meta, container)?;
            }
        }
    }
    let mut kept = Vec::new();
    for path in wanted {
        match file_identity(&scratch.join(path)) {
            // More than one name would leave the content reachable from somewhere else.
            Ok(id) if id.is_plain_file && id.links == 1 => kept.push(path.clone()),
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(kept)
}

fn remove_untrusted(path: &Path, meta: &fs::Metadata, container: &Container) -> io::Result<()> {
    let is_dir = meta.is_dir();
    // `is_dir` is false for a junction, which still has to be removed as a directory.
    let is_dir_link = !is_dir && meta.file_attributes() & FILE_ATTRIBUTE_DIRECTORY != 0;
    let remove = |path: &Path| {
        if is_dir {
            fs::remove_dir_all(path)
        } else if is_dir_link {
            fs::remove_dir(path)
        } else {
            fs::remove_file(path)
        }
    };
    if remove(path).is_ok() {
        return Ok(());
    }
    // The program may have created directories that shut out the host user. As the owner the
    // user can still replace the access list, which is then inherited by what is inside.
    if is_dir {
        let mut pending = vec![path.to_path_buf()];
        while let Some(dir) = pending.pop() {
            container.host_only(&dir)?;
            for entry in fs::read_dir(&dir)? {
                let entry = entry?;
                let meta = entry.metadata()?;
                if meta.is_dir() && meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0 {
                    pending.push(entry.path());
                }
            }
        }
    }
    remove(path)
}

// ---------------------------------------------------------------------------------------
// Pipes

/// Reads to the end so the child never blocks, keeping only the first `limit` bytes.
fn drain(pipe: OwnedHandle, limit: usize) -> JoinHandle<Captured> {
    thread::spawn(move || {
        let mut pipe = fs::File::from(pipe);
        let mut captured = Captured::default();
        let mut chunk = vec![0u8; 64 * 1024];
        loop {
            let n = match pipe.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                // Cancelled by `finish`, which must not lose what is still in the pipe.
                Err(_) if has_data(&pipe) => continue,
                Err(_) => break,
            };
            let room = limit.saturating_sub(captured.bytes.len()).min(n);
            captured.bytes.extend_from_slice(&chunk[..room]);
            captured.truncated |= room < n;
        }
        captured
    })
}

fn has_data(pipe: &fs::File) -> bool {
    let mut available = 0;
    // SAFETY: the handle is open and only the byte count is requested.
    let ok = unsafe {
        PeekNamedPipe(
            pipe.as_raw_handle(),
            null_mut(),
            0,
            null_mut(),
            &mut available,
            null_mut(),
        )
    };
    ok != 0 && available > 0
}

fn feed(pipe: OwnedHandle, bytes: Vec<u8>) -> JoinHandle<bool> {
    // Ends with an error when the child closes its end or dies.
    thread::spawn(move || fs::File::from(pipe).write_all(&bytes).is_ok())
}

/// Ends a pipe thread once every process of the job is dead.
///
/// The end of the pipe is not enough: a program started elsewhere in this process while the
/// child was being created may have inherited the other end and can hold it for hours.
fn finish<T>(thread: JoinHandle<T>) -> Result<T> {
    while !thread.is_finished() {
        // Has no effect when the thread is not blocked, hence the loop.
        // SAFETY: the thread handle is open.
        unsafe { CancelSynchronousIo(thread.as_raw_handle()) };
        thread::sleep(Duration::from_millis(1));
    }
    thread
        .join()
        .map_err(|_| SandboxError::io("read pipe")(io::Error::other("pipe thread panicked")))
}

/// Returns the read end and the write end, neither of them inheritable.
fn pipe() -> io::Result<(OwnedHandle, OwnedHandle)> {
    let (mut read, mut write) = (null_mut(), null_mut());
    // SAFETY: both out pointers are valid.
    check(unsafe { CreatePipe(&mut read, &mut write, null(), 0) })?;
    // SAFETY: fresh handles, owned from here on.
    Ok(unsafe {
        (
            OwnedHandle::from_raw_handle(read),
            OwnedHandle::from_raw_handle(write),
        )
    })
}

// ---------------------------------------------------------------------------------------
// Processors

/// Some processors of one group. Windows numbers processors in groups of at most 64.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ProcessorSet {
    group: u16,
    mask: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Processor {
    group: u16,
    number: u8,
    /// A higher class is faster. All are equal unless the CPU is a hybrid.
    class: u8,
}

impl ProcessorSet {
    fn contains(self, processor: Processor) -> bool {
        self.group == processor.group
            && 1usize
                .checked_shl(processor.number.into())
                .is_some_and(|bit| self.mask & bit != 0)
    }
}

/// Processor groups of a process.
fn groups_of(process: HANDLE) -> io::Result<Vec<u16>> {
    let mut groups = vec![0u16; 64];
    let mut count = groups.len() as u16;
    // SAFETY: `count` is the capacity of the array.
    check(unsafe { GetProcessGroupAffinity(process, &mut count, groups.as_mut_ptr()) })?;
    groups.truncate(count.into());
    Ok(groups)
}

/// Affinity mask of a process within its group.
fn mask_of(process: HANDLE) -> io::Result<usize> {
    let (mut own, mut system) = (0usize, 0usize);
    // SAFETY: both pointers refer to live integers.
    check(unsafe { GetProcessAffinityMask(process, &mut own, &mut system) })?;
    Ok(own)
}

/// Processors this process may use itself, for example because an outer job confines it.
fn allowed_processors() -> Result<Vec<ProcessorSet>> {
    let own = || {
        // SAFETY: returns a pseudo handle.
        let process = unsafe { GetCurrentProcess() };
        Ok(match groups_of(process)?.as_slice() {
            [group] => vec![ProcessorSet {
                group: *group,
                mask: mask_of(process)?,
            }],
            // A mask describes only one group, so a process in several has no usable mask.
            groups => groups
                .iter()
                .map(|group| ProcessorSet {
                    group: *group,
                    mask: usize::MAX,
                })
                .collect(),
        })
    };
    own().map_err(SandboxError::io("query processor affinity"))
}

/// The first `percent` of the allowed processors in the fastest class, and at least one, all
/// from the group that has most of them. Threads of one core have neighbouring numbers, so
/// whole cores stay free.
fn select_processors(
    all: &[Processor],
    allowed: &[ProcessorSet],
    percent: u32,
) -> Option<ProcessorSet> {
    let mut usable: Vec<Processor> = all
        .iter()
        .copied()
        .filter(|p| allowed.iter().any(|set| set.contains(*p)))
        .collect();
    let fastest = usable.iter().map(|p| p.class).max()?;
    usable.retain(|p| p.class == fastest);
    usable.sort_unstable();
    usable.dedup();
    let size = |group: u16| usable.iter().filter(|p| p.group == group).count();
    // On a tie the last group, because older programs of the user start in the first.
    let group = usable.iter().map(|p| p.group).max_by_key(|g| size(*g))?;
    let count = (size(group) * percent as usize / 100).max(1);
    let mask = usable
        .iter()
        .filter(|p| p.group == group)
        .take(count)
        .fold(0, |mask, p| mask | 1 << p.number);
    Some(ProcessorSet { group, mask })
}

// ---------------------------------------------------------------------------------------
// Job object

struct Job {
    handle: OwnedHandle,
    port: OwnedHandle,
}

/// Information class 28, `JobObjectMemoryUsageInformation`. Missing from the public metadata.
const JOB_MEMORY_USAGE: JOBOBJECTINFOCLASS = 28;

#[repr(C)]
#[derive(Clone, Copy)]
struct JobMemoryUsage {
    current: u64,
    peak: u64,
}

fn job_memory(bytes: u64) -> Result<usize> {
    use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};

    // SAFETY: plain output structure, valid when zeroed.
    let mut info: SYSTEM_INFO = unsafe { zeroed() };
    // SAFETY: GetSystemInfo writes one SYSTEM_INFO and retains no pointer.
    unsafe { GetSystemInfo(&mut info) };
    aligned_job_memory(bytes, info.dwPageSize)
}

fn aligned_job_memory(bytes: u64, page: u32) -> Result<usize> {
    use crate::limits::MIN_MEMORY_BYTES;

    let invalid = |detail| SandboxError::unsupported("job_limits_verify", detail);
    let bytes = usize::try_from(bytes).map_err(|_| invalid("job memory exceeds SIZE_T"))?;
    let page = page as usize;
    if page <= 1 || !page.is_power_of_two() {
        return Err(invalid("invalid system page size"));
    }
    // Keep the full lease reserved. Only the job ceiling rounds down to whole pages.
    let aligned = bytes - bytes % page;
    if (aligned as u64) < MIN_MEMORY_BYTES {
        return Err(invalid("aligned job memory is below the minimum"));
    }
    Ok(aligned)
}

const JOB_LIMIT_FLAGS: u32 = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    | JOB_OBJECT_LIMIT_JOB_MEMORY
    | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
    | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
    | JOB_OBJECT_LIMIT_PRIORITY_CLASS;

// Keep all nine original UI restrictions, including IME, across binding changes.
const _: () = assert!(JOB_OBJECT_UILIMIT_ALL & 0x1ff == 0x1ff);

fn valid_job_limits(
    info: &JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    memory: usize,
    processes: u32,
) -> bool {
    use windows_sys::Win32::System::JobObjects::JOB_OBJECT_LIMIT_AFFINITY;

    let basic = &info.BasicLimitInformation;
    // Only ordinary affinity may be added by the group setting. Check it separately
    // through JobObjectGroupInformationEx. Reject subset affinity and both breakaway flags.
    basic.LimitFlags & !JOB_OBJECT_LIMIT_AFFINITY == JOB_LIMIT_FLAGS
        && basic.ActiveProcessLimit == processes
        && basic.PriorityClass == NORMAL_PRIORITY_CLASS
        && info.JobMemoryLimit == memory
}

fn valid_job_ui(mask: u32) -> bool {
    mask & JOB_OBJECT_UILIMIT_ALL == JOB_OBJECT_UILIMIT_ALL
}

// A new binding must be reviewed before attributing a failure to IME alone.
fn known_ui_binding() -> bool {
    JOB_OBJECT_UILIMIT_ALL == 0x1ff && JOB_OBJECT_UILIMIT_IME == 0x100
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UiRequest {
    Full,
    Base,
    ImeOnly,
}

impl UiRequest {
    fn mask(self) -> Result<u32> {
        match self {
            Self::Full => Ok(JOB_OBJECT_UILIMIT_ALL),
            Self::Base if known_ui_binding() => {
                Ok(JOB_OBJECT_UILIMIT_ALL & !JOB_OBJECT_UILIMIT_IME)
            }
            Self::ImeOnly if known_ui_binding() => Ok(JOB_OBJECT_UILIMIT_IME),
            _ => Err(SandboxError::unsupported(
                "job_ui_verify",
                "unrecognized job UI restriction binding",
            )),
        }
    }

    fn accepts(self, actual: u32) -> bool {
        match self {
            Self::Full => valid_job_ui(actual),
            // Extra bits would contradict the attempt to isolate the missing restriction.
            Self::Base | Self::ImeOnly => self.mask().is_ok_and(|expected| actual == expected),
        }
    }
}

fn valid_job_cpu(cpu: &GROUP_AFFINITY, processors: ProcessorSet) -> bool {
    cpu.Mask != 0 && cpu.Group == processors.group && cpu.Mask == processors.mask
}

fn validate_job_query<T>(
    query: io::Result<(T, u32)>,
    stage: &'static str,
    verify: &'static str,
    valid: impl FnOnce(&T) -> bool,
) -> Result<()> {
    let (value, written) = query.map_err(SandboxError::io(stage))?;
    if written == 0 || written as usize != size_of::<T>() || !valid(&value) {
        return Err(SandboxError::unsupported(
            verify,
            "job setting readback did not match the request",
        ));
    }
    Ok(())
}

impl Job {
    fn sample(processors: ProcessorSet) -> Result<Self> {
        Self::sample_for(processors, UiRequest::Full)
    }

    fn probe_ui(processors: ProcessorSet, request: UiRequest) -> Result<()> {
        Self::sample_for(processors, request).map(drop)
    }

    fn sample_for(processors: ProcessorSet, request: UiRequest) -> Result<Self> {
        Self::configured(job_memory(crate::limits::GIB)?, 256, processors, request)
    }

    fn configured(
        memory: usize,
        max_processes: u32,
        processors: ProcessorSet,
        request: UiRequest,
    ) -> Result<Self> {
        let ui_mask = request.mask()?;
        // SAFETY: null arguments request an unnamed job with a non-inheritable handle.
        let handle = own(unsafe { CreateJobObjectW(null(), null()) })
            .map_err(SandboxError::io("job_create"))?;
        // SAFETY: these sentinel values create a fresh port without associating a file.
        let port = own(unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, null_mut(), 0, 1) })
            .map_err(SandboxError::io("job_port_create"))?;
        let job = Self { handle, port };

        // SAFETY: plain data, valid when zeroed.
        let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
        limits.BasicLimitInformation.LimitFlags = JOB_LIMIT_FLAGS;
        limits.BasicLimitInformation.ActiveProcessLimit = max_processes;
        // Pin the priority so that the program cannot raise it. On hybrid CPUs, below-normal
        // processes can starve for tens of seconds when the efficiency cores are saturated.
        limits.BasicLimitInformation.PriorityClass = NORMAL_PRIORITY_CLASS;
        limits.JobMemoryLimit = memory;
        job.set(JobObjectExtendedLimitInformation, &limits)
            .map_err(SandboxError::io("job_limits_set"))?;
        job.set(
            JobObjectBasicUIRestrictions,
            &JOBOBJECT_BASIC_UI_RESTRICTIONS {
                UIRestrictionsClass: ui_mask,
            },
        )
        .map_err(SandboxError::io("job_ui_set"))?;
        job.set(
            JobObjectAssociateCompletionPortInformation,
            &JOBOBJECT_ASSOCIATE_COMPLETION_PORT {
                CompletionKey: null_mut(),
                CompletionPort: raw(&job.port),
            },
        )
        .map_err(SandboxError::io("job_port_associate"))?;
        job.set(
            JobObjectGroupInformationEx,
            &GROUP_AFFINITY {
                Mask: processors.mask,
                Group: processors.group,
                Reserved: [0; 3],
            },
        )
        .map_err(SandboxError::io("job_cpu_set"))?;

        // Check the final state after setting affinity, which can also affect the limit flags.
        // The completion port association is set-only.
        validate_job_query(
            job.read_job_setting::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>(
                JobObjectExtendedLimitInformation,
            ),
            "job_limits_query",
            "job_limits_verify",
            |info| valid_job_limits(info, memory, max_processes),
        )?;
        validate_job_query(
            job.read_job_setting::<JOBOBJECT_BASIC_UI_RESTRICTIONS>(JobObjectBasicUIRestrictions),
            "job_ui_query",
            "job_ui_verify",
            |ui| request.accepts(ui.UIRestrictionsClass),
        )?;
        validate_job_query(
            job.read_job_setting::<GROUP_AFFINITY>(JobObjectGroupInformationEx),
            "job_cpu_query",
            "job_cpu_verify",
            |cpu| valid_job_cpu(cpu, processors),
        )?;
        Ok(job)
    }

    fn set<T>(&self, class: JOBOBJECTINFOCLASS, value: &T) -> io::Result<()> {
        // SAFETY: every caller pairs the class with its documented structure.
        check(unsafe {
            SetInformationJobObject(
                raw(&self.handle),
                class,
                (&raw const *value).cast(),
                size_of::<T>() as u32,
            )
        })
    }

    fn read_job_setting<T: Copy>(&self, class: JOBOBJECTINFOCLASS) -> io::Result<(T, u32)> {
        let mut written = 0;
        let value = self.query_sized(class, Some(&mut written))?;
        Ok((value, written))
    }

    fn query<T: Copy>(&self, class: JOBOBJECTINFOCLASS) -> io::Result<T> {
        self.query_sized(class, None)
    }

    /// `T` must be the plain-data structure documented for `class`.
    fn query_sized<T: Copy>(
        &self,
        class: JOBOBJECTINFOCLASS,
        written: Option<&mut u32>,
    ) -> io::Result<T> {
        // SAFETY: only used with plain integer structures, which are valid when zeroed.
        let mut value: T = unsafe { zeroed() };
        // SAFETY: the buffer is exactly as large as announced. The optional length
        // points to a separate live integer for the entire call.
        check(unsafe {
            QueryInformationJobObject(
                raw(&self.handle),
                class,
                (&raw mut value).cast(),
                size_of::<T>() as u32,
                written.map_or(null_mut(), std::ptr::from_mut),
            )
        })?;
        Ok(value)
    }

    fn current_memory(&self) -> io::Result<u64> {
        Ok(self.query::<JobMemoryUsage>(JOB_MEMORY_USAGE)?.current)
    }

    fn peak_memory(&self) -> io::Result<u64> {
        let info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION =
            self.query(JobObjectExtendedLimitInformation)?;
        Ok(info.PeakJobMemoryUsed as u64)
    }

    /// Next notification, if one arrives in time.
    fn message(&self, wait: Duration) -> Option<u32> {
        let millis = u32::try_from(wait.as_millis()).unwrap_or(u32::MAX - 1);
        let (mut message, mut key, mut overlapped) = (0u32, 0usize, null_mut());
        // SAFETY: valid out pointers. For job messages `overlapped` is a process id and is
        // never dereferenced.
        let ok = unsafe {
            GetQueuedCompletionStatus(
                raw(&self.port),
                &mut message,
                &mut key,
                &mut overlapped,
                millis,
            )
        };
        (ok != 0).then_some(message)
    }

    fn terminate_and_wait(&self) -> Result<()> {
        // SAFETY: valid job handle.
        check(unsafe { TerminateJobObject(raw(&self.handle), 1) })
            .map_err(SandboxError::io("terminate job"))?;
        let deadline = Instant::now() + TEARDOWN;
        loop {
            let info: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = self
                .query(JobObjectBasicAccountingInformation)
                .map_err(SandboxError::io("query job"))?;
            if info.ActiveProcesses == 0 {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(SandboxError::Io {
                    context: "terminate job",
                    source: io::ErrorKind::TimedOut.into(),
                });
            }
            thread::sleep(Duration::from_millis(2));
        }
    }
}

// ---------------------------------------------------------------------------------------
// Process creation

struct Child {
    process: OwnedHandle,
    thread: OwnedHandle,
}

impl Child {
    fn has_exited(&self) -> bool {
        // SAFETY: valid process handle.
        unsafe { WaitForSingleObject(raw(&self.process), 0) == WAIT_OBJECT_0 }
    }

    fn exit_code(&self) -> Result<u32> {
        // The job is already empty; this only covers the moment until the handle signals.
        // SAFETY: valid process handle.
        unsafe { WaitForSingleObject(raw(&self.process), TEARDOWN.as_millis() as u32) };
        let mut code = 0;
        // SAFETY: valid handle and out pointer.
        check(unsafe { GetExitCodeProcess(raw(&self.process), &mut code) })
            .map_err(SandboxError::io("read exit code"))?;
        Ok(code)
    }
}

/// Creates the process suspended, already inside the job and the container.
fn spawn(
    program: &Path,
    command_line: &mut [u16],
    environment: &[u16],
    directory: &Path,
    container: &Container,
    job: &Job,
    stdio: [&OwnedHandle; 3],
) -> Result<Child> {
    let token = container.token()?;
    let program = wide(program.as_os_str());
    let directory = wide(directory.as_os_str());
    let handles = stdio.map(raw);
    let jobs = [raw(&job.handle)];
    let mut attributes =
        AttributeList::new(2).map_err(SandboxError::io("prepare process attributes"))?;
    // SAFETY: `handles` and `jobs` outlive the attribute list.
    unsafe {
        attributes
            .set(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &handles)
            .and_then(|()| attributes.set(PROC_THREAD_ATTRIBUTE_JOB_LIST, &jobs))
            .map_err(SandboxError::io("prepare process attributes"))?;
    }

    // SAFETY: plain data, valid when zeroed.
    let mut startup: STARTUPINFOEXW = unsafe { zeroed() };
    startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    [
        startup.StartupInfo.hStdInput,
        startup.StartupInfo.hStdOutput,
        startup.StartupInfo.hStdError,
    ] = handles;
    startup.lpAttributeList = attributes.as_ptr();
    // SAFETY: plain data, valid when zeroed.
    let mut info: PROCESS_INFORMATION = unsafe { zeroed() };

    // The three handles are inheritable only while the process is created, so programs
    // started elsewhere in this process are unlikely to pick them up.
    static SPAWN: Mutex<()> = Mutex::new(());
    let guard = SPAWN.lock().unwrap_or_else(PoisonError::into_inner);
    let inheritable = |on: bool| {
        handles.iter().try_for_each(|handle| {
            let value = if on { HANDLE_FLAG_INHERIT } else { 0 };
            // SAFETY: the handles are owned by the caller and open.
            check(unsafe { SetHandleInformation(*handle, HANDLE_FLAG_INHERIT, value) })
        })
    };
    let created = inheritable(true).and_then(|()| {
        // SAFETY: strings are NUL-terminated, the environment ends with two NULs, the command
        // line is writable, and all structures live until the call returns.
        check(unsafe {
            CreateProcessAsUserW(
                raw(&token),
                program.as_ptr(),
                command_line.as_mut_ptr(),
                null(),
                null(),
                1,
                EXTENDED_STARTUPINFO_PRESENT
                    | CREATE_SUSPENDED
                    | CREATE_UNICODE_ENVIRONMENT
                    | CREATE_NO_WINDOW,
                environment.as_ptr().cast(),
                directory.as_ptr(),
                &startup.StartupInfo,
                &mut info,
            )
        })
    });
    let reset = inheritable(false);
    drop(guard);
    created
        .and(reset)
        .map_err(SandboxError::io("create sandboxed process"))?;
    // SAFETY: fresh handles, owned from here on.
    Ok(unsafe {
        Child {
            process: OwnedHandle::from_raw_handle(info.hProcess),
            thread: OwnedHandle::from_raw_handle(info.hThread),
        }
    })
}

struct AttributeList(Vec<usize>);

impl AttributeList {
    fn new(count: u32) -> io::Result<Self> {
        let mut size = 0;
        // SAFETY: the first call only reports the size. The second gets a buffer that large.
        unsafe {
            InitializeProcThreadAttributeList(null_mut(), count, 0, &mut size);
            let mut buffer = vec![0usize; size.div_ceil(size_of::<usize>())];
            check(InitializeProcThreadAttributeList(
                buffer.as_mut_ptr().cast(),
                count,
                0,
                &mut size,
            ))?;
            Ok(Self(buffer))
        }
    }

    fn as_ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.0.as_mut_ptr().cast()
    }

    /// # Safety
    /// `value` must be what `attribute` expects and must outlive this list.
    unsafe fn set<T>(&mut self, attribute: u32, value: &T) -> io::Result<()> {
        // SAFETY: the list is initialised; the rest is the caller's promise.
        check(unsafe {
            UpdateProcThreadAttribute(
                self.as_ptr(),
                0,
                attribute as usize,
                (&raw const *value).cast(),
                size_of_val(value),
                null_mut(),
                null(),
            )
        })
    }
}

impl Drop for AttributeList {
    fn drop(&mut self) {
        // SAFETY: initialised in `new`, deleted once.
        unsafe { DeleteProcThreadAttributeList(self.as_ptr()) }
    }
}

/// The caller's token without privileges and without administrator rights.
fn restricted_token() -> io::Result<OwnedHandle> {
    let own_token = process_token(
        // SAFETY: pseudo handle, always valid.
        unsafe { GetCurrentProcess() },
        TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY,
    )?;
    let mut buffer = [0u32; 17];
    let mut size = size_of_val(&buffer) as u32;
    // SAFETY: the buffer holds SECURITY_MAX_SID_SIZE (68) bytes.
    check(unsafe {
        CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            null_mut(),
            buffer.as_mut_ptr().cast(),
            &mut size,
        )
    })?;
    let disable = SID_AND_ATTRIBUTES {
        Sid: buffer.as_mut_ptr().cast(),
        Attributes: 0,
    };
    let mut token = null_mut();
    // SAFETY: one SID to disable, no other lists, valid out pointer.
    check(unsafe {
        CreateRestrictedToken(
            raw(&own_token),
            DISABLE_MAX_PRIVILEGE,
            1,
            &disable,
            0,
            null(),
            0,
            null(),
            &mut token,
        )
    })?;
    own(token)
}

/// Checks the suspended child instead of trusting the creation flags.
fn verify_isolation(
    child: &Child,
    job: &Job,
    container: &Container,
    processors: ProcessorSet,
    spec: &ExecSpec,
    mode: RunMode,
) -> Result<()> {
    let token = process_token(raw(&child.process), TOKEN_QUERY | TOKEN_DUPLICATE)
        .map_err(SandboxError::io("open sandboxed token"))?;
    let mut in_job = 0;
    // SAFETY: valid handles and out pointer.
    check(unsafe { IsProcessInJob(raw(&child.process), raw(&job.handle), &mut in_job) })
        .map_err(SandboxError::io("query job membership"))?;
    if in_job == 0 {
        return Err(SandboxError::unsupported(
            "job_object",
            "the process was not placed in the job",
        ));
    }
    let process = raw(&child.process);
    let actual = groups_of(process)
        .and_then(|groups| Ok((groups, mask_of(process)?)))
        .map_err(SandboxError::io("query sandboxed affinity"))?;
    if actual != (vec![processors.group], processors.mask) {
        return Err(SandboxError::unsupported(
            "cpu_affinity",
            format!("asked for {processors:x?}, the process got {actual:x?}"),
        ));
    }
    if !container
        .matches(&token)
        .map_err(SandboxError::io("inspect sandboxed token"))?
    {
        return Err(SandboxError::unsupported(
            "app_container",
            "the process does not have the requested container identity",
        ));
    }

    let mut identity = null_mut();
    // SAFETY: valid token and out pointer.
    check(unsafe {
        DuplicateTokenEx(
            raw(&token),
            TOKEN_QUERY,
            null(),
            SecurityIdentification,
            TokenImpersonation,
            &mut identity,
        )
    })
    .map_err(SandboxError::io("duplicate sandboxed token"))?;
    let identity = own(identity).map_err(SandboxError::io("duplicate sandboxed token"))?;
    let access = |path: &Path| {
        effective_access(path, &identity).map_err(SandboxError::io("check sandbox access"))
    };
    for path in &spec.read_only {
        let granted = access(path)?;
        if granted & FILE_READ_DATA == 0 {
            return Err(SandboxError::invalid(
                "a read-only path is not readable for the sandbox; grant_read_only it first",
            ));
        }
        if granted & ANY_WRITE != 0 {
            return Err(SandboxError::unsupported(
                "read_only_path",
                "the access list of a read-only path lets every AppContainer change it",
            ));
        }
    }
    let home = std::env::var_os("USERPROFILE");
    if matches!(mode, RunMode::Offline(_)) {
        // Do not query a remote profile ACL. Retain the suspended-child access check below.
        let path = home
            .as_deref()
            .ok_or_else(|| SandboxError::invalid("missing user profile"))?;
        crate::windows_diagnostic::available_bytes(Path::new(path))
            .map_err(SandboxError::io("inspect local user profile"))?;
    }
    if let Some(home) = home {
        if access(Path::new(&home))? & FILE_READ_DATA != 0 {
            return Err(SandboxError::unsupported(
                "user_directory",
                "the user profile is readable for every AppContainer",
            ));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------
// Container identity and access lists

struct Container {
    sid: Sid,
    capabilities: Vec<Sid>,
    user: String,
}

impl Container {
    fn new(read_only: &[PathBuf], mode: RunMode) -> Result<Self> {
        let identity = SandboxError::io("derive container identity");
        let name = format!("pmev.sandbox.{:016x}{:016x}", random_u64(), random_u64());
        let sid = app_container_sid(&name).map_err(identity)?;
        let mut capabilities = Vec::new();
        if mode.needs_cache() {
            capabilities.push(
                capability_sid(CAS_CAPABILITY).map_err(SandboxError::io("derive capability"))?,
            );
        }
        for path in read_only {
            capabilities.push(path_capability(path)?);
        }
        let user = current_user_sid().map_err(SandboxError::io("read user identity"))?;
        Ok(Self {
            sid,
            capabilities,
            user,
        })
    }

    /// A restricted token inside the container.
    ///
    /// The documented way, `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES`, fails unless a
    /// container profile was registered first. A profile leaves registry keys and a writable
    /// directory behind, so the token is made with the system call beneath that interface.
    fn token(&self) -> Result<OwnedHandle> {
        let restricted = restricted_token().map_err(SandboxError::io("create restricted token"))?;
        let capabilities: Vec<SID_AND_ATTRIBUTES> = self
            .capabilities
            .iter()
            .map(|sid| SID_AND_ATTRIBUTES {
                Sid: sid.as_psid(),
                Attributes: SE_GROUP_ENABLED as u32,
            })
            .collect();
        // SAFETY: plain data, valid when zeroed.
        let mut attributes: OBJECT_ATTRIBUTES = unsafe { zeroed() };
        attributes.Length = size_of::<OBJECT_ATTRIBUTES>() as u32;
        let mut token = null_mut();
        // SAFETY: valid token, identifiers and out pointer; no handles are passed.
        let status = unsafe {
            NtCreateLowBoxToken(
                &mut token,
                raw(&restricted),
                TOKEN_ALL_ACCESS,
                &attributes,
                self.sid.as_psid(),
                capabilities.len() as u32,
                capabilities.as_ptr(),
                0,
                null(),
            )
        };
        if status < 0 {
            return Err(SandboxError::unsupported(
                "app_container",
                format!("cannot create a container token: NTSTATUS {status:#010x}"),
            ));
        }
        own(token).map_err(SandboxError::io("create container token"))
    }

    /// Makes an empty directory writable for this container only.
    fn open_scratch(&self, path: &Path) -> io::Result<()> {
        let sid = self.sid.to_text()?;
        // Read, write and execute here; also delete for what is created inside. Never the
        // right to change permissions.
        let sddl = format!(
            "{}(A;;0x1201bf;;;{sid})(A;OICIIO;0x1301bf;;;{sid})",
            host_sddl(&self.user)
        );
        SecurityDescriptor::parse(&sddl)?.apply(path)
    }

    fn host_only(&self, path: &Path) -> io::Result<()> {
        SecurityDescriptor::parse(&host_sddl(&self.user))?.apply(path)
    }

    fn matches(&self, token: &OwnedHandle) -> io::Result<bool> {
        let is_container = token_information(token, TokenIsAppContainer)?;
        let sid = token_information(token, TokenAppContainerSid)?;
        let groups = token_information(token, TokenCapabilities)?;
        // SAFETY: each buffer was filled by the system with the structure of its class, and
        // the embedded pointers refer to the same buffer.
        unsafe {
            let same = |a: PSID, b: PSID| !a.is_null() && !b.is_null() && EqualSid(a, b) != 0;
            let groups = &*groups.as_ptr().cast::<TOKEN_GROUPS>();
            let granted =
                std::slice::from_raw_parts(groups.Groups.as_ptr(), groups.GroupCount as usize);
            Ok(is_container[0] as u32 != 0
                && same(*sid.as_ptr().cast::<PSID>(), self.sid.as_psid())
                && granted.iter().all(|group| {
                    self.capabilities
                        .iter()
                        .any(|own| same(group.Sid, own.as_psid()))
                }))
        }
    }
}

/// Protected access list for the host user, the system and administrators.
fn host_sddl(user: &str) -> String {
    format!("D:P(A;OICI;FA;;;{user})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
}

/// Creates a directory that does not inherit permissions. With `readable`, sandboxes that
/// list exactly this path as read-only may read it.
pub(crate) fn create_protected_dir(path: &Path, readable: bool) -> io::Result<()> {
    let mut sddl = host_sddl(&current_user_sid()?);
    if readable {
        let sid = path_capability(path).map_err(io::Error::other)?.to_text()?;
        sddl.push_str(&format!("(A;OICI;{READ_EXECUTE:#x};;;{sid})"));
    }
    let descriptor = SecurityDescriptor::parse(&sddl)?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0 .0,
        bInheritHandle: 0,
    };
    let name = wide(verbatim(path)?.as_os_str());
    // SAFETY: NUL-terminated name; the descriptor lives until the call returns.
    check(unsafe { CreateDirectoryW(name.as_ptr(), &attributes) })
}

fn grant(root: &Path, sid: &Sid, inheritance: u32) -> Result<()> {
    let root = verbatim(root).map_err(SandboxError::io("resolve directory"))?;
    let meta = fs::symlink_metadata(&root).map_err(SandboxError::io("inspect directory"))?;
    let is_link = meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0;
    if is_link || !meta.is_dir() || root.parent().is_none() {
        return Err(SandboxError::invalid(
            "permissions can only be granted on a real directory below a volume root",
        ));
    }
    grant_unchecked(&root, sid, inheritance).map_err(SandboxError::io("grant read access"))
}

fn grant_unchecked(root: &Path, sid: &Sid, inheritance: u32) -> io::Result<()> {
    let current = NamedSecurity::read(root, DACL_SECURITY_INFORMATION)?;
    if current.dacl.is_null() {
        return Err(io::Error::other("directory has no access list"));
    }
    if current.allows(sid, READ_EXECUTE, inheritance) {
        return Ok(());
    }
    let entry = EXPLICIT_ACCESS_W {
        grfAccessPermissions: READ_EXECUTE,
        grfAccessMode: GRANT_ACCESS,
        grfInheritance: inheritance,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: null_mut(),
            MultipleTrusteeOperation: 0,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: 0,
            ptstrName: sid.as_psid().cast(),
        },
    };
    let mut merged: *mut ACL = null_mut();
    // SAFETY: one entry, a valid old list, and a valid out pointer.
    check_code(unsafe { SetEntriesInAclW(1, &entry, current.dacl, &mut merged) })?;
    let merged = LocalMemory(merged.cast());
    set_dacl(root, merged.0.cast(), DACL_SECURITY_INFORMATION)
}

fn set_dacl(path: &Path, dacl: *const ACL, information: u32) -> io::Result<()> {
    let name = wide(path.as_os_str());
    // SAFETY: NUL-terminated name and a valid access list. Only the list is changed.
    check_code(unsafe {
        SetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            information,
            null_mut(),
            null_mut(),
            dacl,
            null(),
        )
    })
}

/// The rights `identity` would get on `path`, as decided by the kernel.
fn effective_access(path: &Path, identity: &OwnedHandle) -> io::Result<u32> {
    let security = NamedSecurity::read(
        &verbatim(path)?,
        OWNER_SECURITY_INFORMATION
            | GROUP_SECURITY_INFORMATION
            | DACL_SECURITY_INFORMATION
            | LABEL_SECURITY_INFORMATION,
    )?;
    let mapping = GENERIC_MAPPING {
        GenericRead: FILE_GENERIC_READ,
        GenericWrite: FILE_GENERIC_WRITE,
        GenericExecute: FILE_GENERIC_EXECUTE,
        GenericAll: FILE_ALL_ACCESS,
    };
    // SAFETY: plain data, valid when zeroed.
    let mut privileges: PRIVILEGE_SET = unsafe { zeroed() };
    let mut size = size_of::<PRIVILEGE_SET>() as u32;
    let (mut granted, mut allowed) = (0, 0);
    // SAFETY: valid descriptor, impersonation token and out pointers.
    check(unsafe {
        AccessCheck(
            security.descriptor.0,
            raw(identity),
            MAXIMUM_ALLOWED,
            &mapping,
            &mut privileges,
            &mut size,
            &mut granted,
            &mut allowed,
        )
    })?;
    Ok(if allowed != 0 { granted } else { 0 })
}

/// Memory from `LocalAlloc`.
struct LocalMemory(*mut c_void);

impl Drop for LocalMemory {
    fn drop(&mut self) {
        // SAFETY: allocated by the system for the caller, freed once. Null is allowed.
        unsafe { LocalFree(self.0) };
    }
}

struct NamedSecurity {
    descriptor: LocalMemory,
    /// Points into `descriptor`.
    dacl: *mut ACL,
}

impl NamedSecurity {
    fn read(path: &Path, information: u32) -> io::Result<Self> {
        let name = wide(path.as_os_str());
        let (mut dacl, mut descriptor): (*mut ACL, PSECURITY_DESCRIPTOR) = (null_mut(), null_mut());
        // SAFETY: NUL-terminated name and valid out pointers.
        check_code(unsafe {
            GetNamedSecurityInfoW(
                name.as_ptr(),
                SE_FILE_OBJECT,
                information,
                null_mut(),
                null_mut(),
                &mut dacl,
                null_mut(),
                &mut descriptor,
            )
        })?;
        Ok(Self {
            descriptor: LocalMemory(descriptor),
            dacl,
        })
    }

    /// Whether one allow entry already covers the mask with the same inheritance.
    fn allows(&self, sid: &Sid, mask: u32, inheritance: u32) -> bool {
        // SAFETY: `dacl` is a valid list inside `descriptor`; `GetAce` bounds the index and
        // the SID is read only for the entry type that has it at this offset.
        unsafe {
            (0..u32::from((*self.dacl).AceCount)).any(|index| {
                let mut entry = null_mut();
                if GetAce(self.dacl, index, &mut entry) == 0 {
                    return false;
                }
                let entry = entry.cast::<ACCESS_ALLOWED_ACE>();
                let header = (*entry).Header;
                u32::from(header.AceType) == ACCESS_ALLOWED_ACE_TYPE
                    && u32::from(header.AceFlags) & 0xf == inheritance
                    && (*entry).Mask & mask == mask
                    && EqualSid((&raw mut (*entry).SidStart).cast(), sid.as_psid()) != 0
            })
        }
    }
}

struct SecurityDescriptor(LocalMemory);

impl SecurityDescriptor {
    fn parse(sddl: &str) -> io::Result<Self> {
        let text = wide(OsStr::new(sddl));
        let mut descriptor = null_mut();
        // SAFETY: NUL-terminated text and a valid out pointer.
        check(unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                null_mut(),
            )
        })?;
        Ok(Self(LocalMemory(descriptor)))
    }

    /// Replaces the access list of `path` and stops inheritance from its parent.
    fn apply(&self, path: &Path) -> io::Result<()> {
        let (mut present, mut defaulted, mut dacl) = (0, 0, null_mut());
        // SAFETY: valid descriptor and out pointers.
        check(unsafe {
            GetSecurityDescriptorDacl(self.0 .0, &mut present, &mut dacl, &mut defaulted)
        })?;
        if present == 0 || dacl.is_null() {
            return Err(io::Error::other("descriptor has no access list"));
        }
        set_dacl(
            path,
            dacl,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        )
    }
}

/// Owned, aligned copy of a security identifier.
struct Sid(Vec<u32>);

impl Sid {
    /// # Safety
    /// `sid` must point to a valid SID.
    unsafe fn copy(sid: PSID) -> Self {
        // SAFETY: the caller promises a valid SID, so its length is readable.
        unsafe {
            let len = GetLengthSid(sid) as usize;
            let mut words = vec![0u32; len.div_ceil(4)];
            std::ptr::copy_nonoverlapping(sid.cast::<u8>(), words.as_mut_ptr().cast(), len);
            Self(words)
        }
    }

    fn as_psid(&self) -> PSID {
        self.0.as_ptr().cast_mut().cast()
    }

    fn to_text(&self) -> io::Result<String> {
        let mut text = null_mut();
        // SAFETY: valid SID and out pointer. The result is a NUL-terminated string.
        unsafe {
            check(ConvertSidToStringSidW(self.as_psid(), &mut text))?;
            let text = LocalMemory(text.cast());
            let start = text.0.cast::<u16>();
            let len = (0..).take_while(|&i| *start.add(i) != 0).count();
            Ok(String::from_utf16_lossy(std::slice::from_raw_parts(
                start, len,
            )))
        }
    }
}

fn app_container_sid(name: &str) -> io::Result<Sid> {
    let name = wide(OsStr::new(name));
    let mut sid = null_mut();
    // SAFETY: NUL-terminated name and a valid out pointer. The SID is copied, then freed.
    unsafe {
        let result = DeriveAppContainerSidFromAppContainerName(name.as_ptr(), &mut sid);
        if result < 0 || sid.is_null() {
            return Err(io::Error::other(format!("HRESULT {result:#010x}")));
        }
        let copy = Sid::copy(sid);
        FreeSid(sid);
        Ok(copy)
    }
}

/// A named capability is a hash of the name. It grants nothing by itself.
fn capability_sid(name: &str) -> io::Result<Sid> {
    let name = wide(OsStr::new(name));
    let (mut groups, mut sids) = (null_mut(), null_mut());
    let (mut group_count, mut sid_count) = (0u32, 0u32);
    // SAFETY: valid out pointers. Both arrays and all their members are freed below.
    unsafe {
        check(DeriveCapabilitySidsFromName(
            name.as_ptr(),
            &mut groups,
            &mut group_count,
            &mut sids,
            &mut sid_count,
        ))?;
        let take = |array: *mut PSID, count: u32| {
            let array = LocalMemory(array.cast());
            (0..count as usize)
                .map(|i| LocalMemory(*array.0.cast::<PSID>().add(i)))
                .collect::<Vec<_>>()
        };
        let _groups = take(groups, group_count);
        let sids = take(sids, sid_count);
        let first = sids
            .first()
            .ok_or_else(|| io::Error::other("no capability identifier"))?;
        Ok(Sid::copy(first.0))
    }
}

/// Capability tied to one directory, so a sandbox reads only the directories it lists.
fn path_capability(path: &Path) -> Result<Sid> {
    let path = verbatim(path).map_err(SandboxError::io("resolve directory"))?;
    let text = path
        .to_str()
        .ok_or_else(|| SandboxError::invalid("sandbox paths must be valid Unicode"))?;
    let name = format!(
        "pmev.sandbox.path.{}",
        text.trim_end_matches('\\').to_uppercase()
    );
    capability_sid(&name).map_err(SandboxError::io("derive capability"))
}

fn current_user_sid() -> io::Result<String> {
    // SAFETY: pseudo handle, always valid.
    let token = process_token(unsafe { GetCurrentProcess() }, TOKEN_QUERY)?;
    let user = token_information(&token, TokenUser)?;
    // SAFETY: the buffer holds a TOKEN_USER whose SID lies in the same buffer.
    unsafe { Sid::copy((*user.as_ptr().cast::<TOKEN_USER>()).User.Sid) }.to_text()
}

fn process_token(process: HANDLE, access: u32) -> io::Result<OwnedHandle> {
    let mut token = null_mut();
    // SAFETY: the caller passes a live process handle.
    check(unsafe { OpenProcessToken(process, access, &mut token) })?;
    own(token)
}

/// Raw information in a pointer-aligned buffer of at least one element.
fn token_information(
    token: &OwnedHandle,
    class: TOKEN_INFORMATION_CLASS,
) -> io::Result<Vec<usize>> {
    let mut size = 0;
    // SAFETY: the first call only reports the size. The second gets a buffer that large.
    unsafe {
        GetTokenInformation(raw(token), class, null_mut(), 0, &mut size);
        let words = (size as usize).div_ceil(size_of::<usize>()).max(2);
        let mut buffer = vec![0usize; words];
        check(GetTokenInformation(
            raw(token),
            class,
            buffer.as_mut_ptr().cast(),
            size_of_val(buffer.as_slice()) as u32,
            &mut size,
        ))?;
        Ok(buffer)
    }
}

// ---------------------------------------------------------------------------------------
// Host state

/// AppContainer traffic is dropped by filters that these two services maintain.
fn require_network_filtering() -> Result<()> {
    for service in ["BFE", "MpsSvc"] {
        match service_is_running(service) {
            Ok(true) => {}
            Ok(false) => {
                return Err(SandboxError::unsupported(
                    "network_isolation",
                    format!("the {service} service is not running"),
                ))
            }
            Err(e) => {
                return Err(SandboxError::unsupported(
                    "network_isolation",
                    format!("cannot query the {service} service: {e}"),
                ))
            }
        }
    }
    Ok(())
}

fn service_is_running(name: &str) -> io::Result<bool> {
    struct Service(SC_HANDLE);
    impl Drop for Service {
        fn drop(&mut self) {
            // SAFETY: opened below, closed once.
            unsafe { CloseServiceHandle(self.0) };
        }
    }
    let open = |handle: SC_HANDLE| {
        if handle.is_null() {
            Err(io::Error::last_os_error())
        } else {
            Ok(Service(handle))
        }
    };
    let name = wide(OsStr::new(name));
    // SAFETY: NUL-terminated names, live handles, and a buffer of the documented type.
    unsafe {
        let manager = open(OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT))?;
        let service = open(OpenServiceW(manager.0, name.as_ptr(), SERVICE_QUERY_STATUS))?;
        let mut status: SERVICE_STATUS_PROCESS = zeroed();
        let mut needed = 0;
        check(QueryServiceStatusEx(
            service.0,
            SC_STATUS_PROCESS_INFO,
            (&raw mut status).cast(),
            size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut needed,
        ))?;
        Ok(status.dwCurrentState == SERVICE_RUNNING)
    }
}

/// Physical memory of this machine.
pub fn host_memory() -> Result<HostMemory> {
    // SAFETY: plain data, valid when zeroed.
    let mut status: MEMORYSTATUSEX = unsafe { zeroed() };
    status.dwLength = size_of::<MEMORYSTATUSEX>() as u32;
    // SAFETY: the length field is set as required.
    check(unsafe { GlobalMemoryStatusEx(&mut status) })
        .map_err(SandboxError::io("read host memory"))?;
    Ok(HostMemory {
        total_bytes: status.ullTotalPhys,
        available_bytes: status.ullAvailPhys,
    })
}

/// What the person at this machine is doing. `None` means it could not be determined.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HostActivity {
    /// Time since the last keyboard or mouse input in this session.
    pub input_idle: Option<Duration>,
    pub on_battery: Option<bool>,
    pub battery_percent: Option<u8>,
}

pub fn host_activity() -> HostActivity {
    let mut activity = HostActivity::default();
    let mut session = 0;
    let mut input = LASTINPUTINFO {
        cbSize: size_of::<LASTINPUTINFO>() as u32,
        dwTime: 0,
    };
    // Session 0 belongs to services and never sees user input.
    // SAFETY: valid out pointers; the size field is set.
    unsafe {
        if ProcessIdToSessionId(std::process::id(), &mut session) != 0
            && session != 0
            && GetLastInputInfo(&mut input) != 0
        {
            // Both are 32-bit millisecond counters that wrap together.
            let idle = GetTickCount().wrapping_sub(input.dwTime);
            activity.input_idle = Some(Duration::from_millis(idle.into()));
        }
    }
    // SAFETY: plain data, valid when zeroed.
    let mut power: SYSTEM_POWER_STATUS = unsafe { zeroed() };
    // SAFETY: valid out pointer.
    if unsafe { GetSystemPowerStatus(&mut power) } != 0 {
        activity.on_battery = match power.ACLineStatus {
            0 => Some(true),
            1 => Some(false),
            _ => None,
        };
        activity.battery_percent = Some(power.BatteryLifePercent).filter(|p| *p <= 100);
    }
    activity
}

/// Whether `path` is a regular file that belongs to the current user and that nobody but
/// the user, the system and administrators can open.
pub fn owner_only(path: &Path) -> io::Result<bool> {
    if !file_identity(path)?.is_plain_file {
        return Ok(false);
    }
    let security = NamedSecurity::read(
        &verbatim(path)?,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
    )?;
    let user = current_user_sid()?;
    let (mut owner, mut defaulted) = (null_mut(), 0);
    // SAFETY: valid descriptor and out pointers. The owner lies inside the descriptor.
    let owner = unsafe {
        check(GetSecurityDescriptorOwner(
            security.descriptor.0,
            &mut owner,
            &mut defaulted,
        ))?;
        if owner.is_null() {
            return Ok(false);
        }
        Sid::copy(owner).to_text()?
    };
    // A missing list grants everything to everyone.
    if owner != user || security.dacl.is_null() {
        return Ok(false);
    }
    // SAFETY: `dacl` points into `security`.
    let count = u32::from(unsafe { (*security.dacl).AceCount });
    for index in 0..count {
        let mut entry = null_mut();
        // SAFETY: valid list. The SID is read only from the entry type that has it here.
        let trustee = unsafe {
            check(GetAce(security.dacl, index, &mut entry))?;
            let entry = entry.cast::<ACCESS_ALLOWED_ACE>();
            match u32::from((*entry).Header.AceType) {
                ACCESS_ALLOWED_ACE_TYPE => {
                    Sid::copy((&raw mut (*entry).SidStart).cast()).to_text()?
                }
                ACCESS_DENIED_ACE_TYPE => continue,
                // Conditional and other entries are not interpreted.
                _ => return Ok(false),
            }
        };
        if trustee != user && trustee != "S-1-5-18" && trustee != "S-1-5-32-544" {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Creates a new file that satisfies [`owner_only`] from the start.
pub fn write_owner_only(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let user = current_user_sid()?;
    let descriptor = SecurityDescriptor::parse(&format!(
        "O:{user}D:P(A;;FA;;;{user})(A;;FA;;;SY)(A;;FA;;;BA)"
    ))?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0 .0,
        bInheritHandle: 0,
    };
    let name = wide(verbatim(path)?.as_os_str());
    // SAFETY: NUL-terminated name; the descriptor lives until the call returns.
    let file = own(unsafe {
        CreateFileW(
            name.as_ptr(),
            FILE_GENERIC_WRITE,
            0,
            &attributes,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    })?;
    let mut file = fs::File::from(file);
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    if written.is_err() {
        let _ = fs::remove_file(path);
    }
    written
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FileIdentity {
    pub volume: u32,
    pub index: u64,
    pub links: u32,
    pub is_plain_file: bool,
}

/// Identity of the file or directory itself. Links are not followed.
pub(crate) fn file_identity(path: &Path) -> io::Result<FileIdentity> {
    let name = wide(verbatim(path)?.as_os_str());
    // SAFETY: NUL-terminated name. No access rights are requested beyond metadata.
    let file = own(unsafe {
        CreateFileW(
            name.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    })?;
    // SAFETY: plain data, valid when zeroed.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { zeroed() };
    // SAFETY: valid handle and out pointer.
    check(unsafe { GetFileInformationByHandle(raw(&file), &mut info) })?;
    Ok(FileIdentity {
        volume: info.dwVolumeSerialNumber,
        index: u64::from(info.nFileIndexHigh) << 32 | u64::from(info.nFileIndexLow),
        links: info.nNumberOfLinks,
        is_plain_file: info.dwFileAttributes
            & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)
            == 0,
    })
}

fn require_empty_dir(path: &Path) -> Result<()> {
    let inspect = "inspect scratch";
    let meta = fs::symlink_metadata(path).map_err(SandboxError::io(inspect))?;
    let is_link = meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0;
    if is_link || !meta.is_dir() {
        return Err(SandboxError::invalid("scratch must be a real directory"));
    }
    let mut entries = fs::read_dir(path).map_err(SandboxError::io(inspect))?;
    if entries.next().is_some() {
        return Err(SandboxError::invalid("scratch must be empty"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------
// Encoding

fn has_exe_extension(program: &Path) -> bool {
    program
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
}

/// Quotes for the rules of `CommandLineToArgvW` and the C runtime.
fn command_line(program: &Path, args: &[OsString]) -> Result<Vec<u16>> {
    let mut line = Vec::new();
    for arg in std::iter::once(program.as_os_str()).chain(args.iter().map(OsString::as_os_str)) {
        if !line.is_empty() {
            line.push(u16::from(b' '));
        }
        line.push(u16::from(b'"'));
        let mut backslashes = 0;
        for unit in arg.encode_wide() {
            if unit == 0 {
                return Err(SandboxError::invalid("argument contains NUL"));
            }
            if unit == u16::from(b'\\') {
                backslashes += 1;
            } else {
                if unit == u16::from(b'"') {
                    // Double the preceding backslashes and escape the quote.
                    line.extend(std::iter::repeat_n(u16::from(b'\\'), backslashes + 1));
                }
                backslashes = 0;
            }
            line.push(unit);
        }
        line.extend(std::iter::repeat_n(u16::from(b'\\'), backslashes));
        line.push(u16::from(b'"'));
        if line.len() >= MAX_COMMAND_LINE_UTF16 {
            return Err(SandboxError::invalid("command line is too long"));
        }
    }
    line.push(0);
    Ok(line)
}

fn environment_block(env: &BTreeMap<OsString, OsString>) -> Result<Vec<u16>> {
    // Names are case-insensitive on Windows and the block must be sorted that way.
    let mut sorted = BTreeMap::new();
    for (name, value) in env {
        let key = name.to_string_lossy().to_uppercase();
        if sorted.insert(key, (name, value)).is_some() {
            return Err(SandboxError::invalid(
                "environment names differ only in case",
            ));
        }
    }
    let mut block = Vec::new();
    for (name, value) in sorted.values() {
        if name
            .encode_wide()
            .chain(value.encode_wide())
            .any(|u| u == 0)
        {
            return Err(SandboxError::invalid("environment contains NUL"));
        }
        block.extend(name.encode_wide());
        block.push(u16::from(b'='));
        block.extend(value.encode_wide());
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    Ok(block)
}

/// Absolute path in `\\?\` form, which Windows uses without rewriting names.
fn verbatim(path: &Path) -> io::Result<PathBuf> {
    let path = std::path::absolute(path)?;
    let text = path.as_os_str().as_encoded_bytes();
    if text.starts_with(br"\\?\") {
        return Ok(path);
    }
    let (prefix, skip): (&str, usize) = if text.starts_with(br"\\") {
        (r"\\?\UNC\", 2)
    } else {
        (r"\\?\", 0)
    };
    let mut out = OsString::from(prefix);
    let rest: Vec<u16> = path.as_os_str().encode_wide().skip(skip).collect();
    out.push(OsString::from_wide(&rest));
    Ok(out.into())
}

fn wide(text: &OsStr) -> Vec<u16> {
    // Callers pass paths that exist or names made here. An embedded NUL would only cut the
    // text short, so it is replaced by a character no path can contain.
    text.encode_wide()
        .map(|unit| if unit == 0 { u16::from(b'|') } else { unit })
        .chain([0])
        .collect()
}

/// Unpredictable enough that two sandboxes never share an identity.
fn random_u64() -> u64 {
    let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
    hasher.write_u128(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos()),
    );
    hasher.write_u32(std::process::id());
    hasher.finish()
}

fn raw(handle: &OwnedHandle) -> HANDLE {
    handle.as_raw_handle()
}

fn own(handle: HANDLE) -> io::Result<OwnedHandle> {
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: every caller passes a handle it just received from the system.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

fn check(result: i32) -> io::Result<()> {
    if result == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn check_code(code: u32) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

fn last_error(context: &'static str) -> SandboxError {
    SandboxError::io(context)(io::Error::last_os_error())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires a Windows host that supports all job restrictions"]
    fn empty_job_configuration_only() {
        let processors = select_processors(
            &host_processors().unwrap(),
            &allowed_processors().unwrap(),
            DEFAULT_CPU_PERCENT,
        )
        .unwrap();
        let job = Job::sample(processors).unwrap();
        let info = job
            .query::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>(JobObjectBasicAccountingInformation)
            .unwrap();
        assert_eq!(info.ActiveProcesses, 0);
        assert_eq!(info.TotalProcesses, 0);
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("pmev-{name}-{:016x}", random_u64()));
        fs::create_dir(&dir).unwrap();
        dir
    }

    fn text(units: &[u16]) -> String {
        String::from_utf16(units).unwrap()
    }

    /// Any program that this process starts while a sandbox is being created can inherit
    /// the pipes of the sandbox and keep them open.
    #[test]
    fn pipes_held_by_an_unrelated_program_do_not_delay_or_lose_output() {
        let (out_read, out_write) = pipe().unwrap();
        let (in_read, in_write) = pipe().unwrap();
        for handle in [&out_write, &in_read] {
            let flag = HANDLE_FLAG_INHERIT;
            // SAFETY: the handle is open.
            check(unsafe { SetHandleInformation(raw(handle), flag, flag) }).unwrap();
        }
        let mut other = std::process::Command::new(r"C:\Windows\System32\PING.EXE")
            .args(["-n", "60", "127.0.0.1"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();

        let stdout = drain(out_read, 1 << 20);
        let stdin = feed(in_write, vec![0; 1 << 20]);
        let output = vec![7u8; 300_000];
        fs::File::from(out_write).write_all(&output).unwrap();
        drop(in_read);
        // Shows that the other program really holds both pipes.
        thread::sleep(Duration::from_millis(300));
        let blocked = !stdout.is_finished() && !stdin.is_finished();

        let started = Instant::now();
        finish(stdin).unwrap();
        let captured = finish(stdout).unwrap();
        let waited = started.elapsed();
        let running = other.try_wait().unwrap().is_none();
        other.kill().unwrap();
        other.wait().unwrap();
        assert!(blocked && running);
        assert!(waited < Duration::from_secs(2), "{waited:?}");
        assert!(captured.bytes == output && !captured.truncated);
    }

    #[test]
    fn arguments_are_quoted_and_bounded() {
        let args = ["a b", "x\"y", "end\\", "\\\"", ""].map(OsString::from);
        let line = command_line(Path::new(r"C:\l\lean.exe"), &args).unwrap();
        assert_eq!(
            text(&line),
            "\"C:\\l\\lean.exe\" \"a b\" \"x\\\"y\" \"end\\\\\" \"\\\\\\\"\" \"\"\0"
        );
        let program = Path::new("p.exe");
        assert!(command_line(program, &["a\0b".into()]).is_err());
        assert!(command_line(program, &["x".repeat(32_767).into()]).is_err());
    }

    #[test]
    fn environment_is_sorted_terminated_and_unambiguous() {
        let env = |pairs: &[(&str, &str)]| {
            let pairs = pairs.iter().map(|(k, v)| (k.into(), v.into()));
            environment_block(&pairs.collect())
        };
        assert_eq!(text(&env(&[]).unwrap()), "\0\0");
        assert_eq!(
            text(&env(&[("Z", "1"), ("a", "2")]).unwrap()),
            "a=2\0Z=1\0\0"
        );
        assert!(env(&[("Path", "1"), ("PATH", "2")]).is_err());
        assert!(env(&[("A", "x\0B=y")]).is_err());
    }

    /// One group whose processors have the given classes, in order.
    fn group(group: u16, classes: impl IntoIterator<Item = u8>) -> Vec<Processor> {
        (0..)
            .zip(classes)
            .map(|(number, class)| Processor {
                group,
                number,
                class,
            })
            .collect()
    }

    fn choose(all: &[Processor], allowed: &[(u16, usize)], percent: u32) -> Option<(u16, usize)> {
        let allowed: Vec<_> = allowed
            .iter()
            .map(|&(group, mask)| ProcessorSet { group, mask })
            .collect();
        select_processors(all, &allowed, percent).map(|set| (set.group, set.mask))
    }

    const ANY: usize = usize::MAX;
    const MASK_BITS: usize = usize::BITS as usize;
    const HALF_MASK: usize = ANY >> (MASK_BITS / 2);

    #[test]
    fn processors_come_from_the_fastest_class_only() {
        // 8 cores with two threads each, then 8 efficiency cores.
        let hybrid = group(0, [[1; 8], [1; 8], [0; 8]].concat());
        assert_eq!(choose(&hybrid, &[(0, ANY)], 50), Some((0, 0x00ff)));
        assert_eq!(choose(&hybrid, &[(0, ANY)], 100), Some((0, 0xffff)));
        assert_eq!(choose(&hybrid, &[(0, ANY)], 1), Some((0, 1)));
        // Classes in any order, and a process that is itself confined.
        let mixed = group(0, [1, 0, 0, 1, 0, 0, 1, 1]);
        assert_eq!(choose(&mixed, &[(0, ANY)], 50), Some((0, 0b0000_1001)));
        assert_eq!(choose(&mixed, &[(0, 0b0011_0110)], 50), Some((0, 0b0110)));
        assert_eq!(choose(&mixed, &[(0, 0x80)], 50), Some((0, 0x80)));
        assert_eq!(choose(&mixed, &[(0, 0)], 50), None);
        assert_eq!(choose(&mixed, &[], 50), None);
        assert_eq!(choose(&[], &[(0, ANY)], 50), None);
    }

    #[test]
    fn uniform_and_small_machines_keep_a_processor_free_when_there_is_one() {
        for (count, half) in [(1, 0b1), (2, 0b1), (3, 0b1), (4, 0b11), (16, 0xff)] {
            let host = group(0, vec![0; count]);
            assert_eq!(choose(&host, &[(0, ANY)], 50), Some((0, half)), "{count}");
        }
        let full = group(0, [0; MASK_BITS]);
        assert_eq!(choose(&full, &[(0, ANY)], 100), Some((0, ANY)));
        assert_eq!(choose(&full, &[(0, ANY)], 50), Some((0, HALF_MASK)));
        // The first index beyond a native mask cannot represent an allowed processor.
        let wide = group(0, [0; MASK_BITS + 1]);
        assert_eq!(choose(&wide[MASK_BITS..], &[(0, ANY)], 100), None);
    }

    #[test]
    fn large_machines_use_part_of_one_group() {
        let both = [(0, ANY), (1, ANY)];
        let even = [group(0, [0; MASK_BITS]), group(1, [0; MASK_BITS])].concat();
        assert_eq!(choose(&even, &both, 50), Some((1, HALF_MASK)));
        // This process belongs to the first group only.
        assert_eq!(choose(&even, &[(0, 0xff)], 50), Some((0, 0x0f)));
        let uneven = [group(0, [0; MASK_BITS]), group(1, [0; MASK_BITS / 2])].concat();
        assert_eq!(choose(&uneven, &both, 50), Some((0, HALF_MASK)));
        // The larger group has fewer fast processors.
        let hybrid = [group(0, [[1; 8], [0; 8]].concat()), group(1, vec![1; 12])].concat();
        assert_eq!(choose(&hybrid, &both, 50), Some((1, 0x3f)));
    }

    #[test]
    fn verbatim_paths_keep_odd_names() {
        let same = |a: &str, b: &str| assert_eq!(verbatim(Path::new(a)).unwrap(), Path::new(b));
        same(r"C:\a/b", r"\\?\C:\a\b");
        same(r"\\?\C:\a. ", r"\\?\C:\a. ");
        same(r"\\server\share\x", r"\\?\UNC\server\share\x");
    }

    #[test]
    fn cleaning_scratch_removes_a_junction_but_not_its_target() {
        let base = temp_dir("junction");
        let (scratch, victim) = (base.join("scratch"), base.join("victim"));
        fs::create_dir_all(scratch.join("out")).unwrap();
        fs::create_dir(&victim).unwrap();
        fs::write(victim.join("keep"), "keep").unwrap();
        for name in ["jump", r"out\jump"] {
            let status = std::process::Command::new("cmd")
                .args(["/c", "mklink", "/J"])
                .arg(scratch.join(name))
                .arg(&victim)
                .stdout(std::process::Stdio::null())
                .status()
                .unwrap();
            assert!(status.success());
        }
        let container = Container::new(&[], RunMode::Ordinary).unwrap();
        // One output pretends to live behind each junction.
        let wanted = ["jump/keep", "out/jump/keep"].map(PathBuf::from);
        let kept = keep_outputs(&scratch, &wanted, &container).unwrap();
        assert!(kept.is_empty(), "{kept:?}");
        assert_eq!(fs::read(victim.join("keep")).unwrap(), b"keep");
        assert!(!scratch.join("jump").exists() && !scratch.join("out").join("jump").exists());
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn owner_only_files_are_recognised() {
        let base = temp_dir("owner");
        let path = base.join("token");
        write_owner_only(&path, b"value").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"value");
        assert!(owner_only(&path).unwrap());
        assert_eq!(
            write_owner_only(&path, b"other").unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(fs::read(&path).unwrap(), b"value");
        assert!(!owner_only(&base).unwrap());
        assert!(owner_only(&base.join("missing")).is_err());

        let user = current_user_sid().unwrap();
        for (extra, expected) in [
            ("(D;;FA;;;WD)", true),
            ("(A;;FR;;;WD)", false),
            ("(A;;FR;;;BU)", false),
            ("(A;;FR;;;AC)", false),
        ] {
            let sddl = format!("{}{extra}", host_sddl(&user));
            SecurityDescriptor::parse(&sddl)
                .unwrap()
                .apply(&path)
                .unwrap();
            assert_eq!(owner_only(&path).unwrap(), expected, "{extra}");
        }
        // Remove the deny entry again so the directory can be deleted.
        SecurityDescriptor::parse(&host_sddl(&user))
            .unwrap()
            .apply(&path)
            .unwrap();
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn container_identities_and_path_capabilities_are_distinct() {
        let sid = |c: &Container| c.sid.to_text().unwrap();
        let (a, b) = (
            Container::new(&[], RunMode::Ordinary).unwrap(),
            Container::new(&[], RunMode::Ordinary).unwrap(),
        );
        assert_ne!(sid(&a), sid(&b));
        let capability = |p: &str| path_capability(Path::new(p)).unwrap().to_text().unwrap();
        assert_eq!(capability(r"C:\Job\src"), capability("c:/job/SRC/"));
        assert_ne!(capability(r"C:\job\src"), capability(r"C:\job\src2"));
    }

    #[test]
    fn host_probes_return_plausible_values() {
        let memory = host_memory().unwrap();
        assert!(memory.available_bytes > 0 && memory.available_bytes <= memory.total_bytes);
        let activity = host_activity();
        println!("{activity:?}");
        assert!(activity.battery_percent.is_none_or(|p| p <= 100));
        assert!(service_is_running("BFE").unwrap());
        assert!(service_is_running("pmev-no-such-service").is_err());
    }
}
