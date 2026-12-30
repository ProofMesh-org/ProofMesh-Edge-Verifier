//! 来源地址校验、预签名识别和日志脱敏。

use pmev_contract::edge_v2::PackRef;
use url::{Host, Url};

use super::{FetchError, HttpFetcher};

/// 任一对象用预签名 GET 时，整个包都必须避开 P2P，包括清单或字典单独受限的情况。
pub fn is_presigned_pack(pack: &PackRef) -> bool {
    [&pack.r2_url, &pack.manifest_url, &pack.outboard_url]
        .into_iter()
        .chain(&pack.dictionary_url)
        .any(|url| is_presigned_url(url))
}

impl HttpFetcher {
    pub(super) fn parse_url(&self, url: &str) -> Result<Url, FetchError> {
        if url.contains('\\') || url.chars().any(char::is_control) {
            return Err(FetchError::BadUrl("invalid url characters"));
        }
        let parsed = Url::parse(url).map_err(|_| FetchError::BadUrl("not an absolute url"))?;
        if is_presigned(&parsed) && parsed.as_str() != url {
            return Err(FetchError::BadUrl("non-canonical presigned url"));
        }
        self.check_url(parsed)
    }

    pub(super) fn check_url(&self, mut url: Url) -> Result<Url, FetchError> {
        if !url.username().is_empty() || url.password().is_some() {
            return Err(FetchError::BadUrl("credentials in url"));
        }
        let loopback = match url.host() {
            Some(Host::Ipv4(ip)) => ip.is_loopback(),
            Some(Host::Ipv6(ip)) => ip.is_loopback(),
            Some(Host::Domain(_)) => false,
            None => return Err(FetchError::BadUrl("no host")),
        };
        match url.scheme() {
            "https" => {}
            "http" if loopback && self.config.allow_loopback_http => {}
            _ => return Err(FetchError::BadUrl("only https is allowed")),
        }
        if url.fragment().is_some() {
            if is_presigned(&url) {
                return Err(FetchError::BadUrl("fragment in presigned url"));
            }
            url.set_fragment(None);
        }
        Ok(url)
    }
}

pub(super) fn is_presigned(url: &Url) -> bool {
    has_signature(url.query())
}

pub(super) fn is_presigned_url(url: &str) -> bool {
    has_signature(url.split_once('?').map(|(_, query)| query))
}

fn has_signature(query: Option<&str>) -> bool {
    // 只读解析用于策略判断，不能重排、解码后重写或追加签名查询参数。
    query.is_some_and(|query| {
        url::form_urlencoded::parse(query.as_bytes())
            .any(|(name, _)| name.eq_ignore_ascii_case("X-Amz-Signature"))
    })
}

pub(super) fn redacted(url: &Url) -> String {
    url.origin().ascii_serialization()
}
