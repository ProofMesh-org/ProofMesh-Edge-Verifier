use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::components::components_dir;
use super::files::{create_private_dir, hash_file};
use super::signed::check_url;
use super::{
    io_err, read_limited, try_exclusive, Release, ReleaseFile, Result, UpdateError, Updater,
    VerifiedBundle,
};

const MAX_REDIRECTS: usize = 5;
/// 每次请求最多读这么久，然后从断点再请求。这样退出时不会久等，也能发现卡住的连接。
const SEGMENT_TIMEOUT: Duration = Duration::from_secs(20);
/// 服务器不支持续传时，一次请求要读完整个文件。
const WHOLE_FILE_TIMEOUT: Duration = Duration::from_secs(30 * 60);
const DOWNLOAD_DEADLINE: Duration = Duration::from_secs(6 * 60 * 60);
/// 一次请求少于这么多字节就算没有进展，连续几次后放弃，已下载的部分留到下次。
const MIN_PROGRESS: u64 = 64 * 1024;
pub(super) const MAX_STALLS: u32 = 5;

impl Updater {
    /// 下载全部文件并核对大小与哈希，任何一个不符就整体失败。中断后再次调用会接着下载。
    /// `cancelled` 返回真时尽快停下，已下载的部分保留。
    pub fn download(
        &self,
        release: &Release,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<VerifiedBundle> {
        let _download = try_exclusive(
            &self.config.state_dir.join("download.lock"),
            UpdateError::UpdateInProgress,
        )?;
        let dir = self.downloads();
        create_private_dir(&dir)?;
        self.remove_other_downloads(release);
        self.check_disk(release)?;
        for file in release.wanted() {
            self.download_file(file, cancelled)?;
        }
        Ok(VerifiedBundle {
            release: release.clone(),
        })
    }

    pub(super) fn downloads(&self) -> PathBuf {
        components_dir(&self.config.executable).join("downloads")
    }

    pub(super) fn partial(&self, file: &ReleaseFile) -> PathBuf {
        self.downloads().join(format!("{}.part", file.sha256))
    }

    /// 尽力清理以前的版本没下完的部分。
    fn remove_other_downloads(&self, release: &Release) {
        let keep: Vec<_> = release.wanted().map(|file| self.partial(file)).collect();
        for entry in fs::read_dir(self.downloads())
            .into_iter()
            .flatten()
            .flatten()
        {
            if !keep.contains(&entry.path()) {
                let _ = fs::remove_file(entry.path());
            }
        }
    }

    /// 下载剩余部分，再加上备份当前程序。
    fn check_disk(&self, release: &Release) -> Result<()> {
        let length = |path: &Path| fs::metadata(path).map_or(0, |meta| meta.len());
        let mut need = self.disk_margin;
        if !release.repair {
            need = need.saturating_add(length(&self.config.executable));
        }
        for file in release.wanted() {
            let left = file.size.saturating_sub(length(&self.partial(file)));
            need = need.saturating_add(left);
        }
        let free = fs4::available_space(self.downloads()).map_err(io_err("query disk space"))?;
        if free < need {
            return Err(UpdateError::DiskFull { need, free });
        }
        Ok(())
    }

    fn download_file(&self, wanted: &ReleaseFile, cancelled: &dyn Fn() -> bool) -> Result<()> {
        let path = self.partial(wanted);
        let result = self.fill(wanted, &path, cancelled).and_then(|()| {
            if hash_file(&path)? != wanted.sha256 {
                return Err(UpdateError::HashMismatch);
            }
            Ok(())
        });
        // 网络原因可以接着下载；内容不对或写不进磁盘时，留着只会占地方。
        let keep = match &result {
            Ok(()) | Err(UpdateError::Cancelled) => true,
            Err(error) => is_transient(error),
        };
        if !keep {
            let _ = fs::remove_file(&path);
        }
        result
    }

    fn fill(&self, wanted: &ReleaseFile, path: &Path, cancelled: &dyn Fn() -> bool) -> Result<()> {
        let mut options = OpenOptions::new();
        // Windows 的追加模式不允许截断，所以自己定位到末尾。
        options.write(true).create(true).truncate(false);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut partial = Partial {
            file: options.open(path).map_err(io_err("create download"))?,
            length: 0,
            timeout: SEGMENT_TIMEOUT,
        };
        let metadata = partial.file.metadata();
        partial.length = metadata.map_err(io_err("inspect download"))?.len();
        partial
            .file
            .seek(SeekFrom::Start(partial.length))
            .map_err(io_err("resume download"))?;
        if partial.length > wanted.size {
            partial.restart()?;
        }
        let deadline = Instant::now() + DOWNLOAD_DEADLINE;
        let mut stalls = 0;
        while partial.length < wanted.size {
            let before = partial.length;
            let result = self.fetch_segment(wanted, &mut partial, cancelled);
            let failure = match result {
                Ok(()) => UpdateError::SizeMismatch,
                Err(error) if is_transient(&error) => error,
                Err(error) => return Err(error),
            };
            if partial.length == wanted.size {
                break;
            }
            // 不能续传时每次都从头来，这样的重试次数也要有限。
            let resumable = partial.timeout == SEGMENT_TIMEOUT;
            if resumable && partial.length >= before.saturating_add(MIN_PROGRESS) {
                stalls = 0;
            } else {
                stalls += 1;
                pause(self.retry_delay * (1 << stalls), cancelled)?;
            }
            if stalls >= MAX_STALLS || Instant::now() >= deadline {
                return Err(failure);
            }
        }
        Ok(())
    }

    /// 从断点请求一次，读到结束、超时或取消为止。
    fn fetch_segment(
        &self,
        wanted: &ReleaseFile,
        partial: &mut Partial,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<()> {
        let range = Some(partial.length);
        let mut response = self.request(&wanted.url, range, partial.timeout)?;
        match response.status().as_u16() {
            206 => {
                let range = response.headers().get("content-range");
                let range = range.and_then(|value| value.to_str().ok());
                if range.and_then(parse_content_range) != Some((partial.length, wanted.size)) {
                    return Err(UpdateError::SizeMismatch);
                }
            }
            200 => {
                match response.body().content_length() {
                    Some(length) if length > wanted.size => {
                        return Err(UpdateError::TooLarge(wanted.size))
                    }
                    Some(length) if length < wanted.size => return Err(UpdateError::SizeMismatch),
                    _ => {}
                }
                // 服务器不支持续传，只能从头来，并且要在一次请求里读完。
                partial.restart()?;
                partial.timeout = WHOLE_FILE_TIMEOUT;
            }
            416 => return Err(UpdateError::SizeMismatch),
            status => return Err(UpdateError::HttpStatus(status)),
        }
        let mut body = response.body_mut().as_reader();
        let mut buffer = vec![0; 64 * 1024];
        loop {
            if cancelled() {
                return Err(UpdateError::Cancelled);
            }
            let read = match body.read(&mut buffer) {
                Ok(0) => return Ok(()),
                Ok(read) => read,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(http_error(e)),
            };
            if partial.length + read as u64 > wanted.size {
                return Err(UpdateError::TooLarge(wanted.size));
            }
            partial
                .file
                .write_all(&buffer[..read])
                .map_err(io_err("write download"))?;
            partial.length += read as u64;
        }
    }

    pub(super) fn fetch(&self, url: &str, limit: u64, timeout: Duration) -> Result<Vec<u8>> {
        let mut response = self.request(url, None, timeout)?;
        match response.status().as_u16() {
            200 => {}
            status => return Err(UpdateError::HttpStatus(status)),
        }
        if response
            .body()
            .content_length()
            .is_some_and(|len| len > limit)
        {
            return Err(UpdateError::TooLarge(limit));
        }
        read_limited(response.body_mut().as_reader(), limit, "read response")
    }

    /// 逐跳检查重定向，返回最终的响应。`offset` 用来请求从某个字节开始的部分。
    fn request(
        &self,
        start: &str,
        offset: Option<u64>,
        timeout: Duration,
    ) -> Result<ureq::http::Response<ureq::Body>> {
        let mut url = check_url(start, self.config.allow_loopback_http)?;
        for _ in 0..=MAX_REDIRECTS {
            let mut request = self.agent.get(url.as_str());
            if let Some(offset) = offset {
                request = request
                    .header("Range", format!("bytes={offset}-"))
                    .header("Accept-Encoding", "identity");
            }
            let response = request
                .config()
                .timeout_global(Some(timeout))
                .build()
                .call()
                .map_err(http_error)?;
            if !matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
                return Ok(response);
            }
            let next = response
                .headers()
                .get("location")
                .and_then(|value| value.to_str().ok())
                .and_then(|value| url.join(value).ok())
                .ok_or(UpdateError::InsecureUrl("bad redirect"))?;
            url = check_url(next.as_str(), self.config.allow_loopback_http)?;
        }
        Err(UpdateError::TooManyRedirects)
    }
}

/// 正在下载的文件，只在末尾追加。
struct Partial {
    file: File,
    length: u64,
    timeout: Duration,
}

impl Partial {
    fn restart(&mut self) -> Result<()> {
        self.file
            .set_len(0)
            .and_then(|()| self.file.rewind())
            .map_err(io_err("reset download"))?;
        self.length = 0;
        Ok(())
    }
}

fn http_error(error: impl ToString) -> UpdateError {
    UpdateError::Http(error.to_string().chars().take(200).collect())
}

/// 换个时间再试可能成功，已下载的部分仍然有用。
fn is_transient(error: &UpdateError) -> bool {
    match error {
        UpdateError::Http(_) => true,
        UpdateError::HttpStatus(status) => matches!(status, 408 | 429 | 500..=599),
        _ => false,
    }
}

/// `bytes 起点-终点/总长`，返回起点和总长。服务器可以只给一段，剩下的下次再请求。
fn parse_content_range(value: &str) -> Option<(u64, u64)> {
    let (range, total) = value.strip_prefix("bytes ")?.split_once('/')?;
    let (start, end) = range.split_once('-')?;
    let (start, end, total) = (
        start.parse().ok()?,
        end.parse::<u64>().ok()?,
        total.parse().ok()?,
    );
    (start <= end && end < total).then_some((start, total))
}

fn pause(duration: Duration, cancelled: &dyn Fn() -> bool) -> Result<()> {
    let until = Instant::now() + duration;
    loop {
        if cancelled() {
            return Err(UpdateError::Cancelled);
        }
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(());
        }
        std::thread::sleep(left.min(Duration::from_millis(200)));
    }
}
