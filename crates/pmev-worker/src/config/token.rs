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

    /// 持锁到授权结束。崩溃后内核释放锁，锁文件不保存任何授权数据。
    pub fn begin_enrollment(file: &Path, has_env: bool) -> Result<File, String> {
        if has_env {
            return Err("环境变量已指定身份，请先核对 PMEV_WORKER_TOKEN".into());
        }
        let parent = file.parent().ok_or("无法确定配置目录")?;
        create_private_dir(parent).map_err(|_| "无法创建配置目录")?;
        let lock = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(parent.join("enroll.lock"))
            .map_err(|_| "无法打开登记锁")?;
        fs4::FileExt::try_lock(&lock).map_err(|_| "无法取得登记锁，请确认没有其他登录操作")?;
        let exists = |path: &Path| match fs::symlink_metadata(path) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(_) => Err("无法确认已有身份，未开始登记"),
        };
        if exists(file)? {
            return Err("已有本地身份，未覆盖。更换前请先核对并撤销旧令牌".into());
        }
        if exists(&file.with_extension("site"))? {
            return Err("仅发现 token.site 标记。请先到原站核对并撤销遗留令牌，确认旧身份已停用后再移除标记并登录".into());
        }
        Ok(lock)
    }

    fn site(&self, base: &str) -> String {
        format!(
            "{} {}",
            pmev_contract::edge_v2::edge_worker_id(&self.0),
            blake3::hash(base.as_bytes())
        )
    }

    /// 防止换配置时把设备凭据误送给其他站点。旧文件没有绑定，仍可读取。
    pub fn check_site(&self, file: &Path, base: &str) -> Result<(), String> {
        let site = file.with_extension("site");
        let failed = "无法核对登录站点，请检查 token.site 文件";
        match fs::symlink_metadata(&site) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Ok(meta) if meta.is_file() => (),
            _ => return Err(failed.into()),
        }
        let mut saved = String::new();
        open_no_follow(&site)
            .map_err(|_| failed)?
            .take(128)
            .read_to_string(&mut saved)
            .map_err(|_| failed)?;
        if self.site(base) != saved {
            return Err("身份或登录站点不匹配，请确认原配置的中心地址、端口与路径".into());
        }
        Ok(())
    }

    /// 先写完私有文件，再通过同卷硬链接原子发布。并发出现的文件或链接绝不替换。
    pub fn save(&self, file: &Path) -> Result<(), ConfigError> {
        self.save_with_site(file, None)
    }

    pub fn save_with_site(&self, file: &Path, base: Option<&str>) -> Result<(), ConfigError> {
        let parent = file.parent().ok_or(ConfigError::BadToken)?;
        create_private_dir(parent).map_err(io_error("create config directory"))?;
        let staging = tempfile::tempdir_in(parent).map_err(io_error("stage token file"))?;
        let staged = staging.path().join("token");
        write_owner_only(&staged, self.0.as_bytes()).map_err(io_error("write token file"))?;
        if let Some(base) = base {
            // 先发布不含秘密的站点标记。中断时宁可留下待人工核对的标记，也不发布未绑定令牌。
            let site = staged.with_extension("site");
            write_owner_only(&site, self.site(base).as_bytes()).map_err(io_error("write site"))?;
            fs::hard_link(&site, file.with_extension("site")).map_err(io_error("bind site"))?;
        }
        fs::hard_link(&staged, file).map_err(io_error("create token file"))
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
