//! Poll and apply consecutive trust root rotations.

use super::{PackIndex, LOG_TARGET};
use pmev_cas::packfile::MAX_TRUST_ROOT_LEN;
use pmev_contract::edge_v2::trust_root_rotation_url;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::PoisonError;
use std::time::Duration;

/// Maximum consecutive rotation steps fetched in a single refresh pass.
const MAX_ROTATIONS_PER_REFRESH: usize = 16;
const MAX_ROTATION_REDIRECTS: usize = 5;
const ROTATION_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const ROTATION_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

impl PackIndex {
    /// Poll `trust_root_base_url` for consecutive `v<N>.pmroot` rotation documents, verify
    /// and persist each via [`TrustRootLedger::apply_rotation`], and advance the in-memory
    /// trust store. Returns how many rotations were accepted.
    ///
    /// [`TrustRootLedger::apply_rotation`]: pmev_cas::packfile::TrustRootLedger::apply_rotation
    pub fn poll_trust_root(&self) -> usize {
        let Some(base_url) = self.trust_root_base_url.as_deref() else {
            return 0;
        };
        let allow_loopback_http = base_url.starts_with("http://");
        let mut rotated = 0;
        for _ in 0..MAX_ROTATIONS_PER_REFRESH {
            let current = self.trust_root_version();
            let Some(next) = current.checked_add(1) else {
                break;
            };
            let url = trust_root_rotation_url(base_url, next);
            let bytes = match self.fetch_rotation_document(&url, allow_loopback_http) {
                RotationFetch::Found(bytes) => bytes,
                RotationFetch::NotFound => break,
                RotationFetch::Error => break,
            };
            let mut guard = self.trust.lock().unwrap_or_else(PoisonError::into_inner);
            if guard.version() != current {
                continue;
            }
            match guard.apply_rotation(&bytes) {
                Ok(new_version) => {
                    drop(guard);
                    if let Some(metrics) = &self.metrics {
                        metrics.set_trust_root_version(new_version);
                    }
                    tracing::info!(target: LOG_TARGET, version = new_version, "rotated pack trust root");
                    rotated += 1;
                }
                Err(error) => {
                    tracing::warn!(target: LOG_TARGET, version = next, %error, "refused or failed to persist pack trust root rotation");
                    break;
                }
            }
        }
        rotated
    }

    fn fetch_rotation_document(&self, url: &str, allow_loopback_http: bool) -> RotationFetch {
        let url = url.to_owned();
        match tokio::runtime::Handle::try_current() {
            Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
                let client = self
                    .rotation_http
                    .clone()
                    .or_else(|| build_rotation_client(allow_loopback_http).ok());
                let Some(client) = client else {
                    return RotationFetch::Error;
                };
                tokio::task::block_in_place(|| {
                    handle.block_on(fetch_rotation_async(&client, &url, allow_loopback_http))
                })
            }
            Ok(_) => {
                // Inside a `current_thread` runtime (such as a `#[tokio::test]`): run on a
                // short helper thread with its own runtime so we never block or nest runtimes.
                std::thread::spawn(move || fetch_rotation_blocking(&url, allow_loopback_http))
                    .join()
                    .unwrap_or(RotationFetch::Error)
            }
            Err(_) => fetch_rotation_blocking(&url, allow_loopback_http),
        }
    }
}

enum RotationFetch {
    Found(Vec<u8>),
    NotFound,
    Error,
}

pub(super) fn build_rotation_client(
    allow_loopback_http: bool,
) -> Result<reqwest::Client, reqwest::Error> {
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(ROTATION_CONNECT_TIMEOUT)
        .timeout(ROTATION_REQUEST_TIMEOUT);
    if allow_loopback_http {
        builder = builder.no_proxy();
    }
    builder.build()
}

fn fetch_rotation_blocking(url: &str, allow_loopback_http: bool) -> RotationFetch {
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return RotationFetch::Error;
    };
    let Ok(client) = build_rotation_client(allow_loopback_http) else {
        return RotationFetch::Error;
    };
    runtime.block_on(fetch_rotation_async(&client, url, allow_loopback_http))
}

fn check_rotation_url(url: &reqwest::Url, allow_loopback_http: bool) -> bool {
    if !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    let loopback = match url.host() {
        Some(url::Host::Ipv4(ip)) => ip == Ipv4Addr::LOCALHOST,
        Some(url::Host::Ipv6(ip)) => ip == Ipv6Addr::LOCALHOST,
        Some(url::Host::Domain(_)) | None => false,
    };
    match url.scheme() {
        "https" => true,
        "http" => allow_loopback_http && loopback,
        _ => false,
    }
}

fn redacted_url(url: &reqwest::Url) -> String {
    let mut clean = url.clone();
    clean.set_query(None);
    clean.set_fragment(None);
    clean.to_string()
}

async fn fetch_rotation_async(
    client: &reqwest::Client,
    initial_url: &str,
    allow_loopback_http: bool,
) -> RotationFetch {
    let Ok(mut url) = reqwest::Url::parse(initial_url) else {
        tracing::warn!(target: LOG_TARGET, "invalid trust root rotation URL");
        return RotationFetch::Error;
    };
    let mut allow_http = allow_loopback_http && url.scheme() == "http";
    if !check_rotation_url(&url, allow_http) {
        tracing::warn!(target: LOG_TARGET, url = %redacted_url(&url), "refused trust root rotation URL");
        return RotationFetch::Error;
    }
    for _ in 0..=MAX_ROTATION_REDIRECTS {
        let mut response = match client.get(url.clone()).send().await {
            Ok(response) => response,
            Err(error) => {
                tracing::warn!(target: LOG_TARGET, url = %redacted_url(&url), %error, "cannot fetch trust root rotation");
                return RotationFetch::Error;
            }
        };
        let status = response.status().as_u16();
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            let Some(next) = response
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|value| value.to_str().ok())
                .and_then(|loc| url.join(loc).ok())
            else {
                tracing::warn!(target: LOG_TARGET, url = %redacted_url(&url), "trust root redirect without valid location");
                return RotationFetch::Error;
            };
            // Never allow downgrading from HTTPS to HTTP across redirects.
            if url.scheme() == "https" {
                allow_http = false;
            }
            if !check_rotation_url(&next, allow_http) {
                tracing::warn!(target: LOG_TARGET, url = %redacted_url(&next), "refused trust root redirect target");
                return RotationFetch::Error;
            }
            url = next;
            continue;
        }
        // Object stores return 401/403/404/410 when the next rotation document does not exist yet.
        if matches!(status, 401 | 403 | 404 | 410) {
            return RotationFetch::NotFound;
        }
        if status != 200 {
            tracing::warn!(target: LOG_TARGET, url = %redacted_url(&url), status, "unexpected status fetching trust root rotation");
            return RotationFetch::Error;
        }
        if response
            .content_length()
            .is_some_and(|len| len > MAX_TRUST_ROOT_LEN as u64)
        {
            tracing::warn!(target: LOG_TARGET, url = %redacted_url(&url), "trust root rotation document exceeds size limit");
            return RotationFetch::Error;
        }
        let mut bytes = Vec::new();
        loop {
            match response.chunk().await {
                Ok(Some(chunk)) => {
                    if bytes.len().saturating_add(chunk.len()) > MAX_TRUST_ROOT_LEN {
                        tracing::warn!(target: LOG_TARGET,
                            url = %redacted_url(&url),
                            "trust root rotation document exceeds size limit"
                        );
                        return RotationFetch::Error;
                    }
                    bytes.extend_from_slice(&chunk);
                }
                Ok(None) => return RotationFetch::Found(bytes),
                Err(error) => {
                    tracing::warn!(target: LOG_TARGET, url = %redacted_url(&url), %error, "cannot read trust root rotation body");
                    return RotationFetch::Error;
                }
            }
        }
    }
    tracing::warn!(target: LOG_TARGET, url = %redacted_url(&url), "too many redirects fetching trust root rotation");
    RotationFetch::Error
}
