//! 签名信封的有界读写和发布端签名。

use super::{
    Malformed, PackError, Reader, MAX_KEYS, MAX_TOC_LEN, TOC_DOMAIN, TOC_DOMAIN_V2, TOC_MAGIC,
    TOC_MAGIC_V2,
};
#[cfg(any(test, feature = "publisher"))]
use super::{Manifest, TrustRoot, MAX_TRUST_ROOT_LEN, ROOT_DOMAIN, ROOT_MAGIC};

pub(super) type SignatureRecord = ([u8; 32], [u8; 64]);

pub(super) fn open_envelope(
    magic: [u8; 8],
    bytes: &[u8],
    max_len: usize,
) -> Result<(Vec<SignatureRecord>, &[u8]), PackError> {
    if bytes.len() > max_len {
        return Err(Malformed("document too large"));
    }
    let mut reader = Reader(bytes);
    if reader.array()? != magic {
        return Err(Malformed("unknown magic or version"));
    }
    let count = usize::from(reader.u16()?);
    if count > MAX_KEYS {
        return Err(Malformed("too many signatures"));
    }
    let body_len = reader.u32()? as usize;
    let mut signatures = Vec::with_capacity(count);
    for _ in 0..count {
        signatures.push((reader.array()?, reader.array()?));
    }
    let body = reader.take(body_len)?;
    reader.end()?;
    Ok((signatures, body))
}

#[cfg(any(test, feature = "publisher"))]
pub(super) fn write_envelope(
    magic: [u8; 8],
    body: &[u8],
    max_len: usize,
    signatures: &[SignatureRecord],
) -> Result<Vec<u8>, PackError> {
    let total = 14 + signatures.len() * (32 + 64) + body.len();
    if signatures.len() > MAX_KEYS || total > max_len {
        return Err(Malformed("document too large"));
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&magic);
    out.extend_from_slice(&(signatures.len() as u16).to_le_bytes());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    for (public, signature) in signatures {
        out.extend_from_slice(public);
        out.extend_from_slice(signature);
    }
    out.extend_from_slice(body);
    Ok(out)
}

#[cfg(any(test, feature = "publisher"))]
pub(super) fn seal_envelope(
    magic: [u8; 8],
    domain: &[u8],
    body: &[u8],
    max_len: usize,
    keys: &[ed25519_dalek::SigningKey],
) -> Result<Vec<u8>, PackError> {
    use ed25519_dalek::Signer;
    let message = [domain, body].concat();
    let sign = |key: &ed25519_dalek::SigningKey| {
        (
            key.verifying_key().to_bytes(),
            key.sign(&message).to_bytes(),
        )
    };
    let signatures: Vec<_> = keys.iter().map(sign).collect();
    write_envelope(magic, body, max_len, &signatures)
}

type TocEnvelope<'a> = (Vec<SignatureRecord>, &'a [u8], &'static [u8], bool);

pub(crate) fn open_toc_envelope(bytes: &[u8]) -> Result<TocEnvelope<'_>, PackError> {
    if bytes.starts_with(&TOC_MAGIC_V2) {
        let (signatures, body) = open_envelope(TOC_MAGIC_V2, bytes, MAX_TOC_LEN)?;
        Ok((signatures, body, TOC_DOMAIN_V2, true))
    } else {
        let (signatures, body) = open_envelope(TOC_MAGIC, bytes, MAX_TOC_LEN)?;
        Ok((signatures, body, TOC_DOMAIN, false))
    }
}

#[cfg(any(test, feature = "publisher"))]
pub fn sign_manifest(
    manifest: &Manifest,
    keys: &[ed25519_dalek::SigningKey],
) -> Result<Vec<u8>, PackError> {
    let (magic, domain) = manifest.toc_envelope_spec();
    seal_envelope(magic, domain, &manifest.encode(), MAX_TOC_LEN, keys)
}

#[cfg(any(test, feature = "publisher"))]
pub fn sign_trust_root(
    root: &TrustRoot,
    keys: &[ed25519_dalek::SigningKey],
) -> Result<Vec<u8>, PackError> {
    seal_envelope(
        ROOT_MAGIC,
        ROOT_DOMAIN,
        &root.encode(),
        MAX_TRUST_ROOT_LEN,
        keys,
    )
}
