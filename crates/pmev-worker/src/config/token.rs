use super::{create_private_dir, io_error, ConfigError, Token};
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::Path;

const MAX_TOKEN_BYTES: usize = 512;

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Token(..)")
    }
}

impl Token {
    pub fn parse(raw: &str) -> Result<Self, ConfigError> {
        let raw = raw.trim();
        if raw.is_empty()
            || raw.len() > MAX_TOKEN_BYTES
            || !raw.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(ConfigError::BadToken);
        }
        Ok(Self(raw.to_owned()))
    }

    /// 只用于计算 worker_id 和构造 `Authorization` 头。
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// 环境变量优先。文件必须是仅本人可读的普通文件。
    pub fn load(from_env: Option<String>, file: &Path) -> Result<Self, ConfigError> {
        if let Some(raw) = from_env {
            return Self::parse(&raw);
        }
        let opened = match open_no_follow(file) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(ConfigError::NoToken)
            }
            other => other.map_err(io_error("open token file"))?,
        };
        if !is_owner_only(&opened, file).map_err(io_error("inspect token file"))? {
            return Err(ConfigError::TokenExposed(file.to_owned()));
        }
        let mut raw = String::new();
        opened
            .take(MAX_TOKEN_BYTES as u64 + 8)
            .read_to_string(&mut raw)
            .map_err(io_error("read token file"))?;
        Self::parse(&raw)
    }

    /// 供 `enroll` 使用：以仅本人可读的权限新建文件，再替换旧文件。
    pub fn save(&self, file: &Path) -> Result<(), ConfigError> {
        if let Some(parent) = file.parent() {
            create_private_dir(parent).map_err(io_error("create config directory"))?;
        }
        let staged = file.with_extension("new");
        match fs::remove_file(&staged) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => {
                return Err(io_error("remove stale token file")(error))
            }
            _ => {}
        }
        write_owner_only(&staged, self.0.as_bytes()).map_err(io_error("write token file"))?;
        fs::rename(&staged, file).map_err(io_error("replace token file"))
    }
}

#[cfg(unix)]
fn open_no_follow(path: &Path) -> io::Result<File> {
    use rustix::fs::OFlags;
    use std::os::unix::fs::OpenOptionsExt;
    let flags = OFlags::NOFOLLOW | OFlags::NONBLOCK;
    File::options()
        .read(true)
        .custom_flags(flags.bits() as i32)
        .open(path)
}

#[cfg(not(unix))]
fn open_no_follow(path: &Path) -> io::Result<File> {
    if fs::symlink_metadata(path)?.is_file() {
        File::open(path)
    } else {
        Err(io::Error::other("not a regular file"))
    }
}

#[cfg(unix)]
fn is_owner_only(file: &File, _path: &Path) -> io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    let meta = file.metadata()?;
    Ok(meta.is_file()
        && meta.mode() & 0o077 == 0
        && meta.uid() == rustix::process::geteuid().as_raw())
}

#[cfg(windows)]
fn is_owner_only(_file: &File, path: &Path) -> io::Result<bool> {
    pmev_sandbox::windows_job::owner_only(path)
}

/// 没有办法证明文件仅本人可读，一律拒绝。
#[cfg(not(any(unix, windows)))]
fn is_owner_only(_file: &File, _path: &Path) -> io::Result<bool> {
    Ok(false)
}

#[cfg(unix)]
fn write_owner_only(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

#[cfg(windows)]
use pmev_sandbox::windows_job::write_owner_only;

#[cfg(not(any(unix, windows)))]
fn write_owner_only(_path: &Path, _bytes: &[u8]) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "token files are not supported on this platform; use the environment variable",
    ))
}
