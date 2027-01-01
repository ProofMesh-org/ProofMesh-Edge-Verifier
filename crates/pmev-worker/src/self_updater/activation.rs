use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use semver::Version;

use super::components::components_dir;
use super::files::{copy_synced, hash_file, rename_executable, rename_retrying};
use super::{
    io_err, now_ms, self_check_line, Activated, Pending, Release, ReleaseFile, Result, Startup,
    State, UpdateError, Updater, VerifiedBundle, MAX_PROBATION_STARTS,
};

const MAX_SELF_CHECK_OUTPUT: u64 = 64 * 1024;

impl Updater {
    /// 自检候选程序，装好附件，再原子替换。有任务在执行时返回 [`UpdateError::Busy`]，
    /// 空闲后可以重试，不必重新下载。
    pub fn activate(&self, bundle: &VerifiedBundle) -> Result<Activated> {
        let _operation = self.lock_operation()?;
        let mut state = self.load_state()?;
        if state.pending.is_some() {
            return Err(UpdateError::RestartPending);
        }
        let release = &bundle.release;
        // 下载期间另一个进程可能已见过更新的清单。
        if release.sequence < state.sequence {
            return Err(UpdateError::Replayed);
        }
        if release.expires_at_ms <= now_ms()?.max(state.clock_floor_ms) {
            return Err(UpdateError::Expired);
        }
        let activity = self.gate.exclusive()?;
        let executable = &self.config.executable;
        let staged = self.sibling("staged");
        self.remove_leftovers();

        let prepared = if release.repair {
            // 期间程序可能被重新安装过，附件不能装给别的版本。
            hash_file(executable).and_then(|hash| match hash == release.worker.sha256 {
                true => Ok(hash),
                false => Err(UpdateError::Replayed),
            })
        } else {
            self.stage_worker(release)
        }
        .and_then(|from_sha256| {
            self.install_components(release)?;
            Ok(from_sha256)
        });
        let from_sha256 = match prepared {
            Ok(hash) => hash,
            Err(e) => {
                self.remove_leftovers();
                return Err(e);
            }
        };
        let mut activated = Activated {
            durability: Ok(()),
            version: release.version.clone(),
            _activity: activity,
        };
        if release.repair {
            return Ok(activated);
        }
        // 先记账再替换，这样在任何一步断电，下次启动都能按哈希判断停在哪里。
        state.pending = Some(Pending {
            from_version: self.config.running_version.clone(),
            to_version: release.version.clone(),
            from_sha256: from_sha256.clone(),
            to_sha256: release.worker.sha256.clone(),
            starts: 0,
        });
        self.save_state(&state)?;
        // 普通 Err 会让更新循环恢复领单。只有确定旧程序仍在时才允许清理并继续。
        activated.durability =
            match rename_executable(&staged, executable, &self.sibling("displaced")) {
                Ok(()) => (self.sync_executable_dir)(executable),
                Err(error) if hash_file(executable).is_ok_and(|hash| hash == from_sha256) => {
                    state.pending = None;
                    self.save_state(&state)?;
                    self.remove_leftovers();
                    return Err(error);
                }
                // Windows 两步改名可能连恢复原状也失败。保留备份和持锁的重启守卫。
                Err(error) => Err(error),
            };
        if let Err(error) = &activated.durability {
            crate::log!("cannot confirm durable executable replacement, keeping rollback state for restart: {error}");
        }
        Ok(activated)
    }

    /// 把候选程序放到程序旁边并自检，再备份当前程序，返回备份的哈希。
    fn stage_worker(&self, release: &Release) -> Result<String> {
        let staged = self.sibling("staged");
        self.take_download(&release.worker, &staged)?;
        if let Err(e) = self.self_check(&staged, &release.version) {
            // 可能只是机器太忙，放回去以免每次都重新下载。
            let _ = fs::rename(&staged, self.partial(&release.worker));
            return Err(e);
        }
        copy_synced(&self.config.executable, &self.sibling("previous"))
    }

    /// 取走一个下载好的文件。从下载到安装可能隔了很久，所以重新核对。
    pub(super) fn take_download(&self, file: &ReleaseFile, to: &Path) -> Result<()> {
        let from = self.partial(file);
        if hash_file(&from)? != file.sha256 {
            let _ = fs::remove_file(&from);
            return Err(UpdateError::HashMismatch);
        }
        #[cfg(unix)]
        fs::set_permissions(&from, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .map_err(io_err("set permissions"))?;
        OpenOptions::new()
            .write(true)
            .open(&from)
            .and_then(|file| file.sync_all())
            .map_err(io_err("sync download"))?;
        rename_retrying(&from, to)
    }

    /// 只由长期运行的 `start` 调用。每次调用计一次启动，次数用完仍未确认就回滚。
    pub fn on_startup(&self) -> Result<Startup> {
        let _operation = self.lock_operation()?;
        let mut state = self.load_state()?;
        let Some(pending) = state.pending.as_mut() else {
            self.remove_leftovers();
            return Ok(Startup::Normal);
        };
        let current = hash_file(&self.config.executable)?;
        if current == pending.to_sha256 {
            // 目录未同步时，断电可能撤销已记账的回滚。不能再次试用已拒绝的版本。
            if pending.starts >= MAX_PROBATION_STARTS || state.rejected.contains(&pending.to_sha256)
            {
                return self.roll_back(state);
            }
            pending.starts += 1;
            let startup = Startup::Probation {
                version: pending.to_version.clone(),
                starts: pending.starts,
            };
            self.save_state(&state)?;
            return Ok(startup);
        }
        // 程序不是新版：替换没有发生、回滚后没来得及记账，或用户重新安装过。
        if current == pending.from_sha256 && pending.starts > 0 {
            let failed = pending.to_sha256.clone();
            state.reject(&failed);
        }
        state.pending = None;
        self.save_state(&state)?;
        self.remove_leftovers();
        Ok(Startup::Normal)
    }

    /// 新版本已健康运行。重复调用无副作用；旧进程调用不会误确认。
    pub fn confirm_startup(&self) -> Result<()> {
        let _operation = self.lock_operation()?;
        let mut state = self.load_state()?;
        let Some(pending) = &state.pending else {
            return Ok(());
        };
        // 回滚后的旧进程仍可能发出心跳。确认前还要核对磁盘上的程序。
        if pending.starts == 0
            || pending.to_version != self.config.running_version
            || state.rejected.contains(&pending.to_sha256)
            || hash_file(&self.config.executable)? != pending.to_sha256
        {
            return Ok(());
        }
        state.pending = None;
        self.save_state(&state)?;
        self.remove_leftovers();
        Ok(())
    }

    /// 新版本自己发现无法工作时立即换回旧版。
    pub fn rollback(&self) -> Result<Startup> {
        let _operation = self.lock_operation()?;
        self.roll_back(self.load_state()?)
    }

    fn roll_back(&self, mut state: State) -> Result<Startup> {
        let pending = state.pending.take().ok_or(UpdateError::NothingToRollBack)?;
        let previous = self.sibling("previous");
        if hash_file(&previous).ok().as_ref() != Some(&pending.from_sha256) {
            return Err(UpdateError::BackupDamaged);
        }
        rename_executable(
            &previous,
            &self.config.executable,
            &self.sibling("displaced"),
        )?;
        // 改名后当前进程必须退出。目录同步失败时同时保存拒绝记录和待核对的哈希，
        // 下次启动按实际安装的程序收尾。记账失败也不能让已回滚的进程继续领单。
        state.reject(&pending.to_sha256);
        if let Err(error) = (self.sync_executable_dir)(&self.config.executable) {
            state.pending = Some(pending.clone());
            crate::log!(
                "rollback directory sync failed, retaining pending update for restart: {error}"
            );
        }
        if let Err(error) = self.save_state(&state) {
            crate::log!(
                "executable restored, cannot persist rollback state before restart: {error}"
            );
        }
        Ok(Startup::RolledBack {
            failed: pending.to_version,
            restored: pending.from_version,
        })
    }

    /// 与程序同目录的辅助文件，保证同一文件系统内改名；保留扩展名以便 Windows 执行。
    pub(super) fn sibling(&self, role: &str) -> PathBuf {
        let executable = &self.config.executable;
        let mut name = executable.file_stem().unwrap_or_default().to_owned();
        name.push(".");
        name.push(role);
        if let Some(extension) = executable.extension() {
            name.push(".");
            name.push(extension);
        }
        executable.with_file_name(name)
    }

    /// 尽力清理，只留下当前程序、它的附件和没下完的部分。
    /// Windows 上仍在运行的旧程序删不掉，留到下次启动。
    fn remove_leftovers(&self) {
        for role in ["staged", "previous", "displaced"] {
            let _ = fs::remove_file(self.sibling(role));
        }
        let Ok(current) = hash_file(&self.config.executable) else {
            return;
        };
        let entries = fs::read_dir(components_dir(&self.config.executable));
        for entry in entries.into_iter().flatten().flatten() {
            let name = entry.file_name();
            if name != current.as_str() && name != "downloads" {
                let _ = fs::remove_dir_all(entry.path());
            }
        }
    }

    fn self_check(&self, candidate: &Path, version: &Version) -> Result<()> {
        // 输出写文件而不是管道，候选程序不会因管道写满或孙进程占用而卡住这里。
        let output_path = self.config.state_dir.join("self-check.out");
        let output = File::create(&output_path).map_err(io_err("create self-check output"))?;
        let status = self.run_check(candidate, &self.self_check_args, &output, None)?;
        drop(output);
        if !status.success() {
            return Err(UpdateError::SelfCheckFailed(status.to_string()));
        }
        let file = File::open(&output_path).map_err(io_err("open self-check output"))?;
        let mut text = Vec::new();
        file.take(MAX_SELF_CHECK_OUTPUT)
            .read_to_end(&mut text)
            .map_err(io_err("read self-check output"))?;
        let expected = self_check_line(version);
        if !String::from_utf8_lossy(&text)
            .lines()
            .any(|line| line.trim_end() == expected)
        {
            return Err(UpdateError::SelfCheckFailed(
                "program does not report the version in the manifest".into(),
            ));
        }
        // 在备份、替换或写入待确认状态之前，还需由新版自己核对实际要求的隔离设置。
        #[cfg(windows)]
        super::windows_check::check(self, candidate)?;
        Ok(())
    }

    pub(super) fn run_check(
        &self,
        candidate: &Path,
        args: &[std::ffi::OsString],
        output: &File,
        error: Option<&File>,
    ) -> Result<std::process::ExitStatus> {
        #[cfg(all(test, windows))]
        if let Some(result) = self
            .check_process
            .and_then(|run| run(candidate, args, output, error))
        {
            return result;
        }
        #[cfg(windows)]
        let deadline = Instant::now() + self.self_check_timeout;
        let mut attempts = 0;
        let mut child = loop {
            let stdout = output
                .try_clone()
                .map_err(io_err("clone self-check output"))?;
            let stderr = match error {
                Some(file) => {
                    Stdio::from(file.try_clone().map_err(io_err("clone self-check error"))?)
                }
                None => Stdio::null(),
            };
            match Command::new(candidate)
                .args(args)
                .stdin(Stdio::null())
                .stdout(stdout)
                .stderr(stderr)
                .spawn()
            {
                Ok(child) => break child,
                // 其他线程此刻 fork 出的子进程可能短暂继承了写句柄（ETXTBSY）。
                Err(e) if e.kind() == io::ErrorKind::ExecutableFileBusy && attempts < 20 => {
                    attempts += 1;
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(e) => return Err(UpdateError::SelfCheckFailed(e.to_string())),
            }
        };
        #[cfg(not(windows))]
        {
            // 非 Windows 保留原有的子进程等待和回收方式。
            let deadline = Instant::now() + self.self_check_timeout;
            loop {
                if let Some(status) = child.try_wait().map_err(io_err("wait for self-check"))? {
                    return Ok(status);
                }
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(UpdateError::SelfCheckFailed("timed out".into()));
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        #[cfg(windows)]
        loop {
            let result = child.try_wait();
            match timely(result, Instant::now(), deadline) {
                Ok(Some(status)) => return Ok(status),
                Ok(None) => std::thread::sleep(
                    Duration::from_millis(50)
                        .min(deadline.saturating_duration_since(Instant::now())),
                ),
                Err(error) => {
                    // 终止失败或进程迟迟未退出时也要停止换版，不能无限阻塞更新循环。
                    stop_check(&mut child);
                    return Err(error);
                }
            }
        }
    }
}

// 在读取状态之后看时间。睡眠或调度延迟期间结束的进程也不能越过截止时间。
#[cfg(windows)]
pub(super) fn timely<T>(
    result: io::Result<Option<T>>,
    observed: Instant,
    deadline: Instant,
) -> Result<Option<T>> {
    if observed >= deadline {
        return Err(UpdateError::SelfCheckFailed("timed out".into()));
    }
    result.map_err(io_err("wait for self-check"))
}

#[cfg(windows)]
fn stop_check(child: &mut std::process::Child) {
    if !matches!(child.try_wait(), Ok(Some(_))) && child.kill().is_ok() {
        let end = Instant::now() + Duration::from_secs(1);
        while Instant::now() < end && matches!(child.try_wait(), Ok(None)) {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}
