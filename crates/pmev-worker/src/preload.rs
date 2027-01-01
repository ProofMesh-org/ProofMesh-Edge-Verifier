//! 可选的 olean 地址锁：在沙箱里用 `LD_PRELOAD` 加载 `preload/aegis_mmap_lock.c`。
//!
//! 它只影响速度，不是安全边界。x86_64 上实测没有收益，因为 47 位地址空间里 olean 本来就
//! 能映射到自己的地址；39 位 ARM64 才可能受益，但还没有真机数据。
//!
//! 动态库嵌在 worker 里，随发布签名一起核对。每次运行前把磁盘上的文件与内嵌内容逐字节
//! 比较，缺失或不同就不加载，任务照常运行。

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use pmev_sandbox::limits::{ExecSpec, Limits};
use pmev_sandbox::outcome::{ExecReport, SandboxError};

use crate::config::{create_private_dir, MmapLockMode};
use crate::host::SandboxRunner;
use crate::log;

/// 其他平台为 `None`。
const LIBRARY: Option<&[u8]> = include!(concat!(env!("OUT_DIR"), "/mmap_lock.rs"));
const FILE_NAME: &str = "libaegis_mmap_lock.so";

/// 按配置决定是否给沙箱加上地址锁。装不上时原样返回沙箱。
pub fn with_mmap_lock(
    sandbox: Box<dyn SandboxRunner>,
    mode: MmapLockMode,
    dir: &Path,
) -> Box<dyn SandboxRunner> {
    if !wanted(mode, address_bits()) {
        return sandbox;
    }
    let Some(library) = LIBRARY else {
        if mode == MmapLockMode::On {
            log!("mmap_lock is not available on this platform");
        }
        return sandbox;
    };
    match install(dir, library) {
        Ok(file) => Box::new(MmapLock {
            sandbox,
            file,
            library,
            warned: AtomicBool::new(false),
        }),
        Err(error) => {
            log!("running without mmap_lock: {error}");
            sandbox
        }
    }
}

fn wanted(mode: MmapLockMode, address_bits: u32) -> bool {
    match mode {
        MmapLockMode::On => true,
        MmapLockMode::Off => false,
        MmapLockMode::Auto => address_bits <= 39,
    }
}

/// 栈靠近用户地址空间的顶端，它的地址位数就是地址空间的位数。
fn address_bits() -> u32 {
    let on_stack = 0u8;
    usize::BITS - std::ptr::from_ref(&on_stack).addr().leading_zeros()
}

/// 先写临时文件再改名，不改动可能正被映射的旧文件。
fn install(dir: &Path, library: &[u8]) -> io::Result<PathBuf> {
    create_private_dir(dir)?;
    let file = dir.join(FILE_NAME);
    if !is_intact(&file, library) {
        let staged = dir.join("new");
        fs::write(&staged, library)?;
        fs::rename(&staged, &file)?;
    }
    Ok(file)
}

fn is_intact(file: &Path, library: &[u8]) -> bool {
    let plain = fs::symlink_metadata(file)
        .is_ok_and(|meta| meta.is_file() && meta.len() == library.len() as u64);
    plain && fs::read(file).is_ok_and(|bytes| bytes == library)
}

struct MmapLock {
    sandbox: Box<dyn SandboxRunner>,
    file: PathBuf,
    library: &'static [u8],
    warned: AtomicBool,
}

impl SandboxRunner for MmapLock {
    fn ready_for_claim(&self) -> bool {
        self.sandbox.ready_for_claim()
    }

    fn run(
        &self,
        spec: &ExecSpec,
        limits: &Limits,
        cancel: &AtomicBool,
    ) -> Result<ExecReport, SandboxError> {
        if !is_intact(&self.file, self.library) {
            if !self.warned.swap(true, Ordering::Relaxed) {
                log!("the mmap_lock library is missing or was changed; running without it");
            }
            return self.sandbox.run(spec, limits, cancel);
        }
        let mut spec = spec.clone();
        spec.env
            .insert("LD_PRELOAD".into(), self.file.clone().into());
        spec.read_only.push(self.file.clone());
        self.sandbox.run(&spec, limits, cancel)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    /// 只记下收到的请求。
    struct Recorder(Arc<Mutex<Vec<ExecSpec>>>);

    impl SandboxRunner for Recorder {
        fn run(
            &self,
            spec: &ExecSpec,
            _: &Limits,
            _: &AtomicBool,
        ) -> Result<ExecReport, SandboxError> {
            self.0.lock().unwrap().push(spec.clone());
            Err(SandboxError::unsupported("test", "nothing runs"))
        }
    }

    #[test]
    fn only_small_address_spaces_use_it_by_default() {
        assert!(wanted(MmapLockMode::Auto, 39));
        assert!(!wanted(MmapLockMode::Auto, 42));
        assert!(!wanted(MmapLockMode::Auto, 47));
        assert!(wanted(MmapLockMode::On, 47));
        assert!(!wanted(MmapLockMode::Off, 39));
        // Only Linux embeds the LD_PRELOAD library. A Windows thread stack
        // can reside at a low address even in a 64-bit process.
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        assert!((40..=47).contains(&address_bits()), "{}", address_bits());
    }

    #[cfg(windows)]
    #[test]
    fn windows_never_installs_or_injects_the_linux_preload() {
        let dir = tempfile::tempdir().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sandbox = with_mmap_lock(
            Box::new(Recorder(seen.clone())),
            MmapLockMode::On,
            dir.path(),
        );
        let limits = Limits::new(1 << 30, std::time::Duration::from_secs(1));
        let _ = sandbox.run(&ExecSpec::default(), &limits, &AtomicBool::new(false));
        let spec = seen.lock().unwrap().pop().unwrap();
        assert!(spec.env.is_empty() && spec.read_only.is_empty());
        assert!(!dir.path().join(FILE_NAME).exists());
    }

    #[test]
    fn a_missing_or_changed_library_is_not_loaded() {
        let dir = tempfile::tempdir().unwrap();
        let library: &[u8] = b"library";
        let file = install(&dir.path().join("preload"), library).unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let lock = MmapLock {
            sandbox: Box::new(Recorder(seen.clone())),
            file: file.clone(),
            library,
            warned: AtomicBool::new(false),
        };
        let limits = Limits::new(1 << 30, std::time::Duration::from_secs(1));
        let run = || {
            let _ = lock.run(&ExecSpec::default(), &limits, &AtomicBool::new(false));
            seen.lock().unwrap().pop().unwrap()
        };
        let spec = run();
        assert_eq!(spec.env[std::ffi::OsStr::new("LD_PRELOAD")], file);
        assert_eq!(spec.read_only, std::slice::from_ref(&file));

        // 长度相同、内容不同。
        fs::write(&file, b"librarY").unwrap();
        let spec = run();
        assert!(spec.env.is_empty() && spec.read_only.is_empty());
        fs::remove_file(&file).unwrap();
        assert!(run().env.is_empty());

        // 重启时修复。
        fs::write(&file, b"other").unwrap();
        install(file.parent().unwrap(), library).unwrap();
        assert_eq!(run().env.len(), 1);
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "set PMEV_TEST_LEAN to a copy of Lean 4.36.0"]
    fn real_lean_loads_the_library_in_the_sandbox() {
        let root = PathBuf::from(std::env::var_os("PMEV_TEST_LEAN").unwrap());
        let dir = tempfile::tempdir().unwrap();
        let sandbox = Box::new(crate::host::Sandbox::new().unwrap());
        let sandbox = with_mmap_lock(sandbox, MmapLockMode::On, &dir.path().join("preload"));
        let scratch = dir.path().join("scratch");
        fs::create_dir(&scratch).unwrap();
        let spec = ExecSpec {
            program: root.join("bin/lean"),
            args: vec!["--stdin".into()],
            env: [("AEGIS_MMAP_LOCK_STATS".into(), "1".into())].into(),
            read_only: vec![root],
            scratch,
            stdin: b"example : 1 + 1 = 2 := rfl\n".to_vec(),
            ..ExecSpec::default()
        };
        let limits = Limits::new(2 << 30, std::time::Duration::from_secs(60));
        let report = sandbox
            .run(&spec, &limits, &AtomicBool::new(false))
            .unwrap();
        let stderr = String::from_utf8_lossy(&report.stderr.bytes).into_owned();
        assert!(report.success(), "{:?} {stderr}", report.termination);
        assert!(stderr.contains("aegis_mmap_lock active=1"), "{stderr}");
    }
}
