use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, PoisonError};

use pmev_cas::Hash;
use pmev_sandbox::outcome::{ExecReport, Termination};

use super::files::{copy_regular_nofollow, remove_cached_file, set_file_read_only};
use super::{BuildGuard, SnapHandle, DEPS_OUTPUT_NAME, MAX_SINGLE_SNAP_BYTES, SNAP_OUTPUT_NAME};

impl SnapHandle {
    pub fn key(&self) -> Hash {
        self.key
    }

    pub fn snap_path(&self) -> &Path {
        &self.snap_path
    }

    /// Lean 4.36 的专用诊断只出现在 stderr，必须完整匹配当前 --incr-load 的路径。
    pub(super) fn has_address_conflict(&self, report: &ExecReport) -> bool {
        if report.termination != Termination::Exited(1)
            || report.stdout.truncated
            || !report.stdout.bytes.is_empty()
            || report.stderr.truncated
        {
            return false;
        }
        let expected = format!(
            "failed to read '{}': region_reader: dep regions have overlapping `base_addr` ranges",
            self.snap_path.display()
        );
        let line = report.stderr.bytes.as_slice();
        let line = line
            .strip_suffix(b"\r\n")
            .or_else(|| line.strip_suffix(b"\n"))
            .unwrap_or(line);
        line == expected.as_bytes()
    }

    #[cfg(test)]
    pub fn deps_path(&self) -> &Path {
        &self.deps_path
    }

    #[cfg(test)]
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    /// 返回应加入 `ExecSpec::read_only` 的只读路径。
    /// - Linux：精确只读绑定 `.snap` 与 `.deps` 两个单文件（最小权限，沙箱不可见其他快照）。
    /// - Windows：传递 `pch_dir` 目录以匹配 `grant_read_only(&pch_dir)` 能力 SID。
    pub fn sandbox_read_only_paths(&self) -> Vec<PathBuf> {
        #[cfg(target_os = "linux")]
        {
            vec![self.snap_path.clone(), self.deps_path.clone()]
        }
        #[cfg(not(target_os = "linux"))]
        {
            vec![self.root.clone()]
        }
    }

    pub(super) fn mark_evicted(&self) {
        self.evicted.store(true, Ordering::Release);
    }
}

impl Drop for SnapHandle {
    fn drop(&mut self) {
        if self.evicted.load(Ordering::Acquire) {
            remove_cached_file(&self.snap_path);
            remove_cached_file(&self.deps_path);
        }
    }
}

impl<'a> BuildGuard<'a> {
    #[cfg(test)]
    pub fn key(&self) -> Hash {
        self.key
    }

    /// 核验沙箱 `report.outputs` 后，将 `scratch` 中的快照经两阶段原子发布进 `PchCache`。
    pub fn publish_from_scratch(
        mut self,
        scratch: &Path,
        report: &ExecReport,
    ) -> io::Result<Arc<SnapHandle>> {
        let snap_rel = Path::new(SNAP_OUTPUT_NAME);
        let deps_rel = Path::new(DEPS_OUTPUT_NAME);
        if !report.success()
            || !report.outputs.iter().any(|p| p == snap_rel)
            || !report.outputs.iter().any(|p| p == deps_rel)
        {
            return Err(io::Error::other(
                "PCH build did not report both header.snap and header.snap.deps in outputs",
            ));
        }

        let max_entry = self.cache.max_bytes.min(MAX_SINGLE_SNAP_BYTES);
        let src_deps = scratch.join(deps_rel);
        let src_snap = scratch.join(snap_rel);

        let generation = self.cache.next_gen.fetch_add(1, Ordering::Relaxed);
        let stem = format!("{}-{generation}", self.key.to_hex());
        let final_deps = self.cache.root.join(format!("{stem}.snap.deps"));
        let final_snap = self.cache.root.join(format!("{stem}.snap"));
        let tmp_deps = self.cache.root.join(format!("{stem}.deps.tmp"));
        let tmp_snap = self.cache.root.join(format!("{stem}.snap.tmp"));

        // 阶段 1：直接新建文件复制到 pch_dir（确保 Windows 继承目录 ACL）并原子 rename .deps。
        let deps_bytes = copy_regular_nofollow(&src_deps, &tmp_deps, max_entry)?;
        if let Err(err) = set_file_read_only(&tmp_deps) {
            remove_cached_file(&tmp_deps);
            return Err(err);
        }
        if let Err(err) = fs::rename(&tmp_deps, &final_deps) {
            remove_cached_file(&tmp_deps);
            return Err(err);
        }

        // 阶段 2：在 .deps 已就绪且可读后，再复制并原子 rename .snap。
        let snap_limit = max_entry.saturating_sub(deps_bytes);
        let snap_bytes = match copy_regular_nofollow(&src_snap, &tmp_snap, snap_limit) {
            Ok(bytes) => bytes,
            Err(err) => {
                remove_cached_file(&tmp_snap);
                remove_cached_file(&final_deps);
                return Err(err);
            }
        };
        if let Err(err) = set_file_read_only(&tmp_snap) {
            remove_cached_file(&tmp_snap);
            remove_cached_file(&final_deps);
            return Err(err);
        }
        if let Err(err) = fs::rename(&tmp_snap, &final_snap) {
            remove_cached_file(&tmp_snap);
            remove_cached_file(&final_deps);
            return Err(err);
        }

        let handle = Arc::new(SnapHandle {
            key: self.key,
            root: self.cache.root.clone(),
            snap_path: final_snap,
            deps_path: final_deps,
            bytes: deps_bytes.saturating_add(snap_bytes),
            evicted: AtomicBool::new(false),
        });

        self.cache.commit_handle(self.key, Arc::clone(&handle));
        self.released = true;
        Ok(handle)
    }
}

impl Drop for BuildGuard<'_> {
    fn drop(&mut self) {
        if !self.released {
            let mut state = self
                .cache
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            state.in_flight.remove(&self.key);
        }
    }
}
