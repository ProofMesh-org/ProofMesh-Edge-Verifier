use super::{err, ConfigError, Secret};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Component, Path, PathBuf};

/// Typed access to variables, shared with the other listeners of this crate.
pub(crate) struct Env<'a> {
    pub(crate) lookup: &'a dyn Fn(&str) -> Result<Option<String>, ConfigError>,
}

impl Env<'_> {
    pub(crate) fn optional(&self, name: &str) -> Result<Option<String>, ConfigError> {
        Ok((self.lookup)(name)?
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty()))
    }

    pub(crate) fn required(&self, name: &str) -> Result<String, ConfigError> {
        match self.optional(name)? {
            Some(value) => Ok(value),
            None => err(format!("{name} is required")),
        }
    }

    pub(crate) fn secret_opt(&self, name: &str) -> Result<Option<Secret>, ConfigError> {
        match self.optional(name)? {
            None => Ok(None),
            Some(value) => match Secret::new(value) {
                Some(secret) => Ok(Some(secret)),
                None => err(format!(
                    "{name} must be at least 32 printable ASCII characters and not a member token"
                )),
            },
        }
    }

    pub(crate) fn secret(&self, name: &str) -> Result<Secret, ConfigError> {
        match self.secret_opt(name)? {
            Some(secret) => Ok(secret),
            None => err(format!("{name} is required")),
        }
    }

    pub(crate) fn address(&self, name: &str) -> Result<Option<SocketAddr>, ConfigError> {
        match self.optional(name)? {
            None => Ok(None),
            Some(value) => match value.parse() {
                Ok(address) => Ok(Some(address)),
                Err(_) => err(format!("{name} must be an IP address with a port")),
            },
        }
    }

    pub(crate) fn flag(&self, name: &str) -> Result<bool, ConfigError> {
        match self.optional(name)?.as_deref() {
            None | Some("0") => Ok(false),
            Some("1") => Ok(true),
            _ => err(format!("{name} must be 0 or 1")),
        }
    }

    pub(crate) fn number(
        &self,
        name: &str,
        range: std::ops::RangeInclusive<u64>,
        default: u64,
    ) -> Result<u64, ConfigError> {
        match self.optional(name)? {
            None => Ok(default),
            Some(value) => match value.parse() {
                Ok(number) if range.contains(&number) => Ok(number),
                _ => err(format!(
                    "{name} must be between {} and {}",
                    range.start(),
                    range.end()
                )),
            },
        }
    }

    /// Comma-separated, without empty entries.
    pub(crate) fn list(&self, name: &str) -> Result<Vec<String>, ConfigError> {
        let Some(raw) = self.optional(name)? else {
            return Ok(Vec::new());
        };
        let entries: Vec<String> = raw.split(',').map(|part| part.trim().to_owned()).collect();
        if entries.iter().any(String::is_empty) {
            return err(format!("{name} must not contain empty entries"));
        }
        Ok(entries)
    }
}

pub(crate) fn existing_directory(name: &str, raw: &str) -> Result<PathBuf, ConfigError> {
    let path = Path::new(raw);
    if !path.is_absolute() || path.components().any(|part| part == Component::ParentDir) {
        return err(format!("{name} must be an absolute path without `..`"));
    }
    // The directory itself must not be a symbolic link; its parents may be.
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => Ok(path.to_owned()),
        _ => err(format!("{name} must be an existing directory")),
    }
}

/// HTTPS anywhere, or plain HTTP to a literal loopback address. No credentials,
/// path, query or fragment.
pub(crate) fn validate_origin(name: &str, raw: &str) -> Result<String, ConfigError> {
    let invalid = || {
        ConfigError(format!(
            "{name} must be an https:// origin, or http:// on a loopback address"
        ))
    };
    let url = reqwest::Url::parse(raw).map_err(|_| invalid())?;
    let loopback = match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(_)) => false,
        None => return Err(invalid()),
    };
    if !(url.scheme() == "https" || (url.scheme() == "http" && loopback))
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(invalid());
    }
    Ok(url.origin().ascii_serialization())
}

/// HTTPS anywhere, or plain HTTP to literal loopback (`127.0.0.1` or `[::1]`).
/// May include a path prefix, but no credentials, query or fragment.
pub(crate) fn validate_artifact_base_url(name: &str, raw: &str) -> Result<String, ConfigError> {
    let invalid = || {
        ConfigError(format!(
            "{name} must be an https:// URL, or http:// on 127.0.0.1/[::1], without credentials or query"
        ))
    };
    let url = reqwest::Url::parse(raw).map_err(|_| invalid())?;
    let loopback = match url.host() {
        Some(url::Host::Ipv4(ip)) => ip == Ipv4Addr::LOCALHOST,
        Some(url::Host::Ipv6(ip)) => ip == Ipv6Addr::LOCALHOST,
        Some(url::Host::Domain(_)) => false,
        None => return Err(invalid()),
    };
    if !(url.scheme() == "https" || (url.scheme() == "http" && loopback))
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(invalid());
    }
    let normalized = url.as_str().trim_end_matches('/').to_owned();
    if normalized.len() > 2_000 || !normalized.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(invalid());
    }
    Ok(normalized)
}
