use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError};

use pmev_contract::kproof_meta::SUBMISSION_MODULE;
use pmev_sandbox::limits::{ExecSpec, Limits, MIB};

use super::files::copy_regular_atomic_readonly;
use super::imports::extract_import_header;
use super::{platform, CenterCompiler, Fields, LeanInstall, OLEAN, WORK_PREFIX};

pub(super) const HEADER_SNAP: &str = "header.snap";
const HEADER_DEPS: &str = "header.snap.deps";

/// Upper bound for a single `--incr-header-save` snapshot (full Mathlib header is ~210-310 MiB).
const MAX_HEADER_SNAP_BYTES: u64 = 512 * MIB;
/// Upper bound for the companion `.snap.deps` manifest (~5-6 MiB for full Mathlib).
const MAX_HEADER_DEPS_BYTES: u64 = 32 * MIB;
/// Upper bound on distinct header keys tracked for 2-hit admission (prevents unbounded growth).
pub(super) const MAX_HEADER_SEEN_KEYS: usize = 1_024;

impl CenterCompiler {
    /// Pre-build and cache an incremental header snapshot for a clean import header
    /// (for example `"import Mathlib\n"` at startup) so the first matching job gets a warm hit.
    pub fn prewarm_header(&self, environment_id: &str, import_header: &str) -> Result<(), String> {
        if self.limits.max_header_snapshots == 0 {
            return Ok(());
        }
        let Some(install) = self.installs.get(environment_id) else {
            return Err("the center has no Lean installation for this environment".into());
        };
        let Some(canonical) = extract_import_header(import_header) else {
            return Err("header is not eligible for incremental snapshot prewarming".into());
        };
        let _turn = self.wait_for_turn()?;
        let key = self.header_key(install, environment_id, &canonical);
        {
            let mut cache = self
                .header_cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if cache.entries.contains_key(&key) || !cache.in_flight.insert(key) {
                return Ok(());
            }
        }
        let guard = InFlightGuard::new(&self.header_cache, key);
        let handle = self.build_header_snapshot(install, &key, &canonical)?;
        guard.complete(Some(handle));
        Ok(())
    }

    /// Key covering every input that Lean's `--incr-header-save` / `--incr-load` fast-path
    /// freezes inside `cmdState.scopes[0].opts`. Because Lean reuses baked-in `.snap` options
    /// instead of re-applying `-D...` flags on `--incr-load`, `self.lean_args()` MUST match
    /// verbatim between `build_header_snapshot` and `build`, and MUST be included in this key.
    pub(super) fn header_key(
        &self,
        install: &LeanInstall,
        environment_id: &str,
        import_header: &str,
    ) -> [u8; 32] {
        let mut key = Fields::new(b"pmev-frozen-header-v2");
        key.add(&install.identity);
        key.add(environment_id.as_bytes());
        key.add(SUBMISSION_MODULE.as_bytes());
        // As for a full statement, different sandbox budgets can produce the same Lean -M.
        key.add(&self.limits.memory_bytes.to_le_bytes());
        for arg in self.lean_args() {
            key.add(arg.as_encoded_bytes());
        }
        key.add(b"imports");
        key.add(import_header.as_bytes());
        key.finish()
    }

    pub(super) fn header_snapshot_for(
        &self,
        install: &LeanInstall,
        environment_id: &str,
        source: &str,
    ) -> Option<([u8; 32], Arc<HeaderSnapHandle>)> {
        if self.limits.max_header_snapshots == 0 {
            return None;
        }
        let header_block = extract_import_header(source)?;
        let key = self.header_key(install, environment_id, &header_block);
        let action = self
            .header_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .lookup_or_claim(key);
        match action {
            LookupAction::Hit(handle) => {
                if handle.snap_path.is_file() && handle.deps_path.is_file() {
                    return Some((key, handle));
                }
                self.header_cache
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .invalidate(&key, &handle);
                None
            }
            LookupAction::Skip => None,
            LookupAction::Build => {
                let guard = InFlightGuard::new(&self.header_cache, key);
                // Build from the center-extracted pure-import header using the exact same
                // `self.lean_args()` (including all `-D` flags in `LEAN_OPTIONS`) so zero
                // untrusted user terms enter `.snap` and baked-in Lean options match verbatim.
                let Ok(handle) = self.build_header_snapshot(install, &key, &header_block) else {
                    return None;
                };
                guard.complete(Some(Arc::clone(&handle)));
                Some((key, handle))
            }
        }
    }

    fn build_header_snapshot(
        &self,
        install: &LeanInstall,
        key: &[u8; 32],
        header_block: &str,
    ) -> Result<Arc<HeaderSnapHandle>, String> {
        let io = |error: io::Error| format!("header snapshot io: {error}");
        let job = tempfile::Builder::new()
            .prefix(WORK_PREFIX)
            .tempdir_in(&self.work)
            .map_err(io)?;
        let mut args = self.lean_args();
        args.push(format!("--incr-header-save={HEADER_SNAP}").into());
        let mut spec = ExecSpec {
            program: install.lean.clone(),
            args,
            env: BTreeMap::from([("LEAN_PATH".into(), install.lean_path.clone())]),
            read_only: install.compile_reads.clone(),
            scratch: job.path().to_owned(),
            outputs: vec![OLEAN.into(), HEADER_SNAP.into(), HEADER_DEPS.into()],
            stdin: header_block.as_bytes().to_vec(),
        };
        spec.env.extend(
            platform::environment(&spec.scratch)
                .map_err(|e| format!("header snapshot env: {e}"))?,
        );
        let mut limits = Limits::new(self.limits.memory_bytes, self.limits.compile_timeout);
        limits.max_file_bytes = MAX_HEADER_SNAP_BYTES;
        limits.scratch_bytes = MAX_HEADER_SNAP_BYTES
            .saturating_add(MAX_HEADER_DEPS_BYTES)
            .saturating_add(64 * MIB);
        if !platform::MEASURES_PRESSURE {
            limits.watchdog.pressure = None;
        }
        let report = self
            .sandbox
            .run(&spec, &limits, &self.stop)
            .map_err(|e| format!("header snapshot sandbox: {e}"))?;
        if !report.success() {
            return Err("header snapshot build failed".into());
        }
        let snap_out = PathBuf::from(HEADER_SNAP);
        let deps_out = PathBuf::from(HEADER_DEPS);
        if !report.outputs.contains(&snap_out) || !report.outputs.contains(&deps_out) {
            return Err("header snapshot outputs not reported by sandbox".into());
        }

        // Lazily create and grant read access to `header_dir` BEFORE creating snapshot files
        // inside it: on Windows, objects created inside `header_dir` inherit its AppContainer
        // read capability ACL (`windows_job::grant_read_only`); on Unix, explicit `0o755` dir
        // + `0o444` file modes guarantee readability across sandbox UIDs without allowing writes.
        fs::create_dir_all(&self.header_dir).map_err(io)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&self.header_dir, fs::Permissions::from_mode(0o755)).map_err(io)?;
        }
        platform::allow_reading(&self.header_dir)
            .map_err(|e| format!("header snapshot dir acl: {e}"))?;

        let seq = self.header_seq.fetch_add(1, Ordering::Relaxed);
        let stem = format!("{}.{seq}", hex::encode(key));
        let dst_deps = self.header_dir.join(format!("{stem}.snap.deps"));
        let dst_snap = self.header_dir.join(format!("{stem}.snap"));
        let tmp_deps = self.header_dir.join(format!(".{stem}.snap.deps.tmp"));
        let tmp_snap = self.header_dir.join(format!(".{stem}.snap.tmp"));

        // Stream-copy with `O_NOFOLLOW` + regular-file + size-cap checks, fsync, and publish
        // `.snap.deps` BEFORE `.snap` so no reader can ever observe a truncated or torn pair.
        copy_regular_atomic_readonly(
            &job.path().join(HEADER_DEPS),
            &tmp_deps,
            &dst_deps,
            MAX_HEADER_DEPS_BYTES,
        )
        .map_err(io)?;
        if let Err(err) = copy_regular_atomic_readonly(
            &job.path().join(HEADER_SNAP),
            &tmp_snap,
            &dst_snap,
            MAX_HEADER_SNAP_BYTES,
        ) {
            let _ = fs::remove_file(&dst_deps);
            return Err(io(err));
        }

        Ok(Arc::new(HeaderSnapHandle {
            snap_path: dst_snap,
            deps_path: dst_deps,
        }))
    }
}

/// Reference-counted on-disk handle for one `--incr-header-save` snapshot pair.
/// Unlinks `.snap` and `.snap.deps` only when the last `Arc` drops (after eviction AND after
/// every active compilation reading it has exited), eliminating TOCTOU use-after-delete races.
pub(super) struct HeaderSnapHandle {
    pub(super) snap_path: PathBuf,
    pub(super) deps_path: PathBuf,
}

impl Drop for HeaderSnapHandle {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.snap_path);
        let _ = fs::remove_file(&self.deps_path);
    }
}

pub(super) enum LookupAction {
    Hit(Arc<HeaderSnapHandle>),
    Build,
    Skip,
}

/// Bounded LRU + single-flight cache of verified center-built `--incr-header-save` snapshots,
/// keyed by install identity, environment, module, sandbox budget, Lean arguments and exact imports.
pub(super) struct HeaderSnapshotCache {
    limit: usize,
    clock: u64,
    /// Bounded 2-hit admission table (`key -> (count, last_clock)`), capped at `MAX_HEADER_SEEN_KEYS`.
    pub(super) seen_hits: HashMap<[u8; 32], (u32, u64)>,
    /// Keys currently being compiled into a snapshot (single-flight deduplication).
    in_flight: HashSet<[u8; 32]>,
    pub(super) entries: HashMap<[u8; 32], (Arc<HeaderSnapHandle>, u64)>,
}

impl HeaderSnapshotCache {
    pub(super) fn new(limit: usize) -> Self {
        Self {
            limit,
            clock: 0,
            seen_hits: HashMap::new(),
            in_flight: HashSet::new(),
            entries: HashMap::new(),
        }
    }

    pub(super) fn lookup_or_claim(&mut self, key: [u8; 32]) -> LookupAction {
        if self.limit == 0 {
            return LookupAction::Skip;
        }
        self.clock += 1;
        if let Some((handle, used)) = self.entries.get_mut(&key) {
            *used = self.clock;
            return LookupAction::Hit(Arc::clone(handle));
        }
        if self.in_flight.contains(&key) {
            return LookupAction::Skip;
        }
        if !self.seen_hits.contains_key(&key) && self.seen_hits.len() >= MAX_HEADER_SEEN_KEYS {
            if let Some(oldest) = self
                .seen_hits
                .iter()
                .min_by_key(|(_, (_, last))| *last)
                .map(|(k, _)| *k)
            {
                self.seen_hits.remove(&oldest);
            }
        }
        let (count, last) = self.seen_hits.entry(key).or_insert((0, 0));
        *count = count.saturating_add(1);
        *last = self.clock;
        if *count >= 2 {
            self.in_flight.insert(key);
            LookupAction::Build
        } else {
            LookupAction::Skip
        }
    }

    pub(super) fn finish_build(&mut self, key: [u8; 32], built: Option<Arc<HeaderSnapHandle>>) {
        self.in_flight.remove(&key);
        let Some(handle) = built else {
            return;
        };
        if self.limit == 0 || self.entries.contains_key(&key) {
            return;
        }
        while self.entries.len() >= self.limit {
            let oldest = self
                .entries
                .iter()
                .min_by_key(|(_, (_, used))| *used)
                .map(|(k, _)| *k);
            let Some(oldest) = oldest else { break };
            self.entries.remove(&oldest);
        }
        self.clock += 1;
        self.entries.insert(key, (handle, self.clock));
    }

    pub(super) fn invalidate(&mut self, key: &[u8; 32], failed: &Arc<HeaderSnapHandle>) {
        if let Some((existing, _)) = self.entries.get(key) {
            if Arc::ptr_eq(existing, failed) {
                self.entries.remove(key);
                self.seen_hits.remove(key);
            }
        }
    }
}

/// RAII guard guaranteeing `HeaderSnapshotCache::in_flight` is always cleared on error or panic.
struct InFlightGuard<'a> {
    cache: &'a Mutex<HeaderSnapshotCache>,
    key: [u8; 32],
    active: bool,
}

impl<'a> InFlightGuard<'a> {
    fn new(cache: &'a Mutex<HeaderSnapshotCache>, key: [u8; 32]) -> Self {
        Self {
            cache,
            key,
            active: true,
        }
    }

    fn complete(mut self, built: Option<Arc<HeaderSnapHandle>>) {
        self.active = false;
        self.cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .finish_build(self.key, built);
    }
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            self.cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .finish_build(self.key, None);
        }
    }
}
