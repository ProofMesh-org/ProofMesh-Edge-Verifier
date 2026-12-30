use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fmt;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use pmev_arbiter::kernel_pool::{BaseInventory, BaseRoot};
use pmev_cas::packfile::{FileKind, VerifiedManifest};
use sha2::{Digest, Sha256};

use super::{Fields, InstallError, LeanInstall, LeanInstallConfig};

/// Deeper than any Lean installation, shallow enough to stop a directory cycle.
const MAX_DEPTH: usize = 64;

impl fmt::Display for InstallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Lean installation: {}", self.0)
    }
}

impl std::error::Error for InstallError {}

fn refuse<T>(why: impl Into<String>) -> Result<T, InstallError> {
    Err(InstallError(why.into()))
}

impl LeanInstall {
    /// Reads every file once. With Mathlib this takes a while.
    pub fn verify(config: LeanInstallConfig, stop: &AtomicBool) -> Result<Self, InstallError> {
        let root = resolved(&config.root)?;
        let exporter = resolved(&config.exporter)?;
        let Some(exporter_dir) = exporter.parent().map(Path::to_owned) else {
            return refuse("the exporter has no directory");
        };
        // Windows would load a library that lies next to the program.
        let neighbours = fs::read_dir(&exporter_dir)
            .map_err(|error| InstallError(format!("directory of the exporter: {error}")))?
            .count();
        if neighbours != 1 {
            return refuse("the exporter is not alone in its directory");
        }
        let mut identity = Fields::new(b"pmev-lean-install-v1");
        identity.add(config.toolchain.as_bytes());

        let mut native = BTreeMap::new();
        walk(&root, "", 0, &mut |relative, path| {
            if is_native(relative) {
                native.insert(relative.to_owned(), path.to_owned());
            }
            Ok(())
        })?;
        if let Some(missing) = config
            .native
            .keys()
            .find(|name| !native.contains_key(*name))
        {
            return refuse(format!("{missing} is missing"));
        }
        for (relative, path) in &native {
            let Some(expected) = config.native.get(relative) else {
                return refuse(format!("{relative} is not listed"));
            };
            check_sha256(path, relative, expected, stop)?;
            identity.add(relative.as_bytes());
            identity.add(expected.as_bytes());
        }
        check_sha256(&exporter, "the exporter", &config.exporter_sha256, stop)?;
        identity.add(config.exporter_sha256.as_bytes());

        let lean = root
            .join("bin")
            .join(format!("lean{}", std::env::consts::EXE_SUFFIX));
        if !lean.is_file() {
            return refuse("there is no bin/lean");
        }
        let mut dirs = Vec::with_capacity(config.library.len());
        let mut roots = Vec::with_capacity(config.library.len());
        for library in config.library {
            let dir = resolved(&library.dir)?;
            identity.add(b"root");
            identity.add(&check_compiled_code(&dir, &library.packs, stop)?);
            dirs.push(dir.clone());
            roots.push(BaseRoot {
                dir,
                packs: library.packs,
            });
        }
        if !dirs.contains(&root.join("lib").join("lean")) {
            return refuse("the library of the toolchain has no manifest");
        }
        // Also refuses other toolchains, doubled modules and unusable paths.
        BaseInventory::new(&config.toolchain, roots)
            .and_then(|base| base.verify(stop))
            .map_err(|error| InstallError(error.to_string()))?;
        let lean_path = std::env::join_paths(&dirs)
            .map_err(|_| InstallError("a search path cannot be joined".into()))?;

        let mut compile_reads = vec![root.clone()];
        compile_reads.extend(dirs.into_iter().filter(|dir| !dir.starts_with(&root)));
        Ok(Self {
            lean,
            exporter,
            lean_path,
            compile_reads,
            exporter_dir,
            identity: identity.finish(),
        })
    }

    /// Lowercase hex digest of every verified toolchain, exporter and library file.
    pub fn identity_hex(&self) -> String {
        hex::encode(self.identity)
    }

    pub(crate) fn lean(&self) -> &Path {
        &self.lean
    }

    pub(crate) fn lean_path(&self) -> &OsStr {
        &self.lean_path
    }

    pub(crate) fn compile_reads(&self) -> &[PathBuf] {
        &self.compile_reads
    }

    pub(crate) fn exporter(&self) -> &Path {
        &self.exporter
    }

    pub(crate) fn exporter_dir(&self) -> &Path {
        &self.exporter_dir
    }
}

/// Follows links once, so that the checked file and the one that runs are the same.
pub(super) fn resolved(path: &Path) -> Result<PathBuf, InstallError> {
    if !path.is_absolute() {
        return refuse(format!("{} is not absolute", path.display()));
    }
    let real = fs::canonicalize(path)
        .map_err(|error| InstallError(format!("{}: {error}", path.display())))?;
    // Windows answers with a verbatim prefix, which Lean does not understand.
    Ok(
        match real.to_str().and_then(|text| text.strip_prefix(r"\\?\")) {
            Some(rest) if !rest.starts_with("UNC") => PathBuf::from(rest),
            _ => real,
        },
    )
}

/// Whether the system could load this file as code.
pub(super) fn is_native(relative: &str) -> bool {
    let name = relative.to_ascii_lowercase();
    let file = name.rsplit('/').next().unwrap_or(&name);
    name.starts_with("bin/")
        || [".exe", ".dll", ".so", ".dylib"]
            .iter()
            .any(|extension| file.ends_with(extension))
        || file.contains(".so.")
}

/// Calls `visit` for everything that is not a directory. Linked directories are refused.
pub(super) fn walk(
    dir: &Path,
    prefix: &str,
    depth: usize,
    visit: &mut dyn FnMut(&str, &Path) -> Result<(), InstallError>,
) -> Result<(), InstallError> {
    let io = |error: io::Error| InstallError(format!("{}: {error}", dir.display()));
    if depth > MAX_DEPTH {
        return refuse(format!("{prefix} is nested too deep"));
    }
    for entry in fs::read_dir(dir).map_err(io)? {
        let entry = entry.map_err(io)?;
        let path = entry.path();
        let relative = format!("{prefix}{}", entry.file_name().to_string_lossy());
        let kind = entry.file_type().map_err(io)?;
        if kind.is_symlink() && path.is_dir() {
            return refuse(format!("{relative} is a linked directory"));
        }
        if kind.is_dir() {
            walk(&path, &format!("{relative}/"), depth + 1, visit)?;
        } else {
            visit(&relative, &path)?;
        }
    }
    Ok(())
}

fn check_sha256(
    path: &Path,
    name: &str,
    expected: &str,
    stop: &AtomicBool,
) -> Result<(), InstallError> {
    if stop.load(Ordering::Relaxed) {
        return refuse("shutting down");
    }
    let mut hasher = Sha256::new();
    File::open(path)
        .and_then(|mut file| io::copy(&mut file, &mut hasher))
        .map_err(|error| InstallError(format!("{name}: {error}")))?;
    if hex::encode(hasher.finalize()) != expected {
        return refuse(format!("{name} has the wrong content"));
    }
    Ok(())
}

/// Checks the `.ir` files, which hold the code that elaboration runs. The kernels do not load
/// them, so [`BaseInventory`] leaves them out. Returns a digest over all files of the root.
fn check_compiled_code(
    dir: &Path,
    packs: &[VerifiedManifest],
    stop: &AtomicBool,
) -> Result<[u8; 32], InstallError> {
    let mut listed = BTreeMap::new();
    for module in packs.iter().flat_map(|pack| &pack.modules) {
        for file in &module.files {
            listed.insert(module.relative_path(file.kind), file);
        }
    }
    walk(dir, "", 0, &mut |relative, _| {
        let name = relative.to_ascii_lowercase();
        let code = name.ends_with(".ir") || name.ends_with(".ir.sig");
        if code && !listed.contains_key(relative) {
            return refuse(format!("{relative} is not listed"));
        }
        Ok(())
    })?;
    let mut identity = Fields::new(b"pmev-lean-root-v1");
    for (relative, file) in &listed {
        identity.add(relative.as_bytes());
        identity.add(file.hash.as_bytes());
        if !matches!(file.kind, FileKind::Ir | FileKind::IrSig) {
            continue;
        }
        if stop.load(Ordering::Relaxed) {
            return refuse("shutting down");
        }
        let mut hasher = blake3::Hasher::new();
        File::open(dir.join(relative))
            .and_then(|open| hasher.update_reader(open).map(|_| ()))
            .map_err(|error| InstallError(format!("{relative}: {error}")))?;
        if hasher.finalize() != file.hash {
            return refuse(format!("{relative} has the wrong content"));
        }
    }
    Ok(identity.finish())
}
