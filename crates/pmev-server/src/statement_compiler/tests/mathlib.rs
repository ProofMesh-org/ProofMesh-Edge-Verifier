//! What the center pays for a frozen statement that imports Mathlib, under the default limits.
//!
//! Besides the settings of `lean.rs` this needs `PMEV_MATHLIB_PATH`: the library
//! directories of Mathlib and its dependencies, separated like `LEAN_PATH`. They are copied, because the
//! sandbox needs trees it was granted access to; that takes about 9 GB next to the test
//! program. See docs/KERNEL_POOL.md for the versions.
//!
//! ```text
//! cargo test --release -p pmev-server --lib statement_compiler::tests::mathlib \
//!     -- --ignored --nocapture
//! ```

use std::time::Instant;

use pmev_arbiter::guard_v2::{guard, GuardInput};
use pmev_arbiter::statement_lock::Frozen;

use super::lean::{copy, setting, UNUSED};
use super::*;

/// Prints what the sandbox measured. `growth` turns on the limit on memory growth.
struct Measured {
    sandbox: platform::Sandbox,
    growth: Option<u64>,
}

impl Runner for Measured {
    fn run(
        &self,
        spec: &ExecSpec,
        limits: &Limits,
        cancel: &AtomicBool,
    ) -> Result<ExecReport, SandboxError> {
        let mut limits = limits.clone();
        limits.watchdog.max_growth_bytes_per_sec = self.growth;
        let report = self.sandbox.run(spec, &limits, cancel)?;
        println!(
            "  {}: {:.1?}, peak {} MiB of {} MiB, {:?}",
            spec.program.file_stem().unwrap().to_string_lossy(),
            report.wall_time,
            report.peak_memory_bytes / MIB,
            report.memory_limit_bytes / MIB,
            report.termination,
        );
        Ok(report)
    }
}

#[cfg(windows)]
fn copy_of(config: &LeanInstallConfig) -> LeanInstallConfig {
    let library = config.library.iter().map(|root| LibraryRoot {
        dir: root.dir.clone(),
        packs: root.packs.clone(),
    });
    LeanInstallConfig {
        toolchain: config.toolchain.clone(),
        root: config.root.clone(),
        native: config.native.clone(),
        exporter: config.exporter.clone(),
        exporter_sha256: config.exporter_sha256.clone(),
        library: library.collect(),
    }
}

/// Windows drops the cached pages of a file when it is opened without buffering.
#[cfg(windows)]
fn forget_cached(path: &Path) {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_NO_BUFFERING: u32 = 0x2000_0000;
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_NO_BUFFERING)
        .open(path)
        .unwrap();
}

fn is_module(relative: &str) -> bool {
    FileKind::ALL
        .iter()
        .any(|kind| relative.ends_with(kind.extension()))
}

/// Lean, its libraries and the whole library directory.
fn needed(relative: &str) -> bool {
    let file = relative.rsplit('/').next().unwrap();
    if is_native(relative) {
        let program = file.strip_suffix(std::env::consts::EXE_SUFFIX) == Some("lean");
        let library = file.ends_with(".dll") || file.contains(".so");
        return program || library && !UNUSED.iter().any(|name| file.starts_with(name));
    }
    relative.starts_with("lib/lean/") && is_module(relative)
}

#[test]
#[ignore = "needs Lean 4.36.0, Mathlib and kproof-export, copies about 9 GB"]
fn statements_on_mathlib_fit_the_default_limits() {
    let program = std::env::current_exe().unwrap();
    let dir = tempfile::tempdir_in(program.parent().unwrap()).unwrap();
    let (root, extra) = (dir.path().join("lean"), dir.path().join("extra"));
    let exporter = dir
        .path()
        .join("export")
        .join(format!("kproof-export{}", std::env::consts::EXE_SUFFIX));
    copy(&setting("PMEV_LEAN_TOOLCHAIN"), &root, &needed);
    for package in std::env::split_paths(&setting("PMEV_MATHLIB_PATH")) {
        copy(&package, &extra, &is_module);
    }
    fs::create_dir_all(exporter.parent().unwrap()).unwrap();
    fs::copy(setting("PMEV_KPROOF_EXPORT"), &exporter).unwrap();

    let config = describe(&root, &exporter, std::slice::from_ref(&extra));
    #[cfg(windows)]
    {
        for dir in [&root, &extra] {
            walk(dir, "", 0, &mut |_, path| {
                forget_cached(path);
                Ok(())
            })
            .unwrap();
        }
        let start = Instant::now();
        verify(copy_of(&config)).unwrap();
        println!("installation verified in {:.1?}, cold", start.elapsed());
    }
    let start = Instant::now();
    let install = verify(config).unwrap();
    println!("installation verified in {:.1?}, cached", start.elapsed());

    // As in `CenterCompiler::start`, with a runner that reports.
    let start = Instant::now();
    for path in install.compile_reads.iter().chain([&install.exporter_dir]) {
        platform::allow_reading(path).unwrap();
    }
    println!("access granted in {:.1?}", start.elapsed());
    let install = Arc::new(install);
    let compiler = |growth, run: usize| {
        CenterCompiler::with_runner(
            BTreeMap::from([("env".into(), Arc::clone(&install))]),
            &dir.path().join(format!("work-{growth:?}-{run}")),
            CompilerLimits::default(),
            Arc::default(),
            Box::new(Measured {
                sandbox: platform::Sandbox::new().unwrap(),
                growth,
            }),
        )
        .unwrap()
    };

    let cases = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../pmev-arbiter/src/final_review/tests/mathlib_cases");
    let mut refused = Vec::new();
    for name in ["p1", "p11"] {
        let read = |extension: &str| {
            fs::read_to_string(cases.join(name).with_extension(extension)).unwrap()
        };
        let guarded = guard(&GuardInput {
            capability: "lean4:l1",
            source: &read("lean"),
            signatures: &[read("signature")],
            allowed_imports: &Default::default(),
            target_module: None,
            allow_sorry: false,
        })
        .unwrap();
        let frozen = guarded.frozen_statement().unwrap();
        // 2 GB/s was the default until it turned out to stop Lean while it loads the library.
        for (growth, runs) in [(None, 3), (Some(2_000_000_000), 5)] {
            for run in 0..runs {
                println!("{name}, growth limit {growth:?}");
                let compiler = compiler(growth, run);
                let start = Instant::now();
                let central = match compiler.compile("env", SUBMISSION_MODULE, frozen) {
                    Ok(central) => central,
                    Err(why) => {
                        println!("  no statement: {why}");
                        if growth.is_none() {
                            refused.push(name);
                        }
                        continue;
                    }
                };
                println!("  {:.1?}", start.elapsed());
                Frozen::from_kproof(central.bytes(), &frozen.targets).unwrap();
                let start = Instant::now();
                let again = compiler.compile("env", SUBMISSION_MODULE, frozen).unwrap();
                println!("  cached: {:.1?}", start.elapsed());
                assert_eq!(again.sha256(), central.sha256());
            }
        }
    }
    assert!(refused.is_empty(), "under the default limits: {refused:?}");
}
