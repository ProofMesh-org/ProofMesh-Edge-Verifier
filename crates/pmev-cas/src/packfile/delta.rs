//! 可选增量包的成员顺序、组标识和签名验证。

use std::ops::Range;

use blake3::Hash;

use super::trust::{count_valid, require};
use super::{
    oleanz_dep_order, open_envelope, Codec, DeltaOffer, FileEntry, FileKind, Malformed, PackError,
    Reader, TrustStore, VerifiedManifest, DELTA_DOMAIN, DELTA_MAGIC, MAX_DELTA_BYTES,
    MAX_DELTA_OFFER,
};

pub(crate) fn delta_members(files: &[FileEntry]) -> Vec<(FileKind, u64, Hash)> {
    let order = oleanz_dep_order(&files.iter().map(|f| f.kind).collect::<Vec<_>>());
    order
        .into_iter()
        .map(|i| (files[i].kind, files[i].raw_len, files[i].hash))
        .collect()
}

// Domain fixes S11 and version. Bind module, pack, epoch, toolchain, leader
// position and ordered member identities even if two .ltoc files share a root.
pub(crate) fn delta_group_id(
    manifest: &VerifiedManifest,
    module: &str,
    files: &[FileEntry],
) -> Hash {
    let mut h = blake3::Hasher::new();
    h.update(DELTA_DOMAIN);
    for text in [&manifest.pack_id[..], &manifest.toolchain, module] {
        h.update(&(text.len() as u64).to_le_bytes());
        h.update(text.as_bytes());
    }
    h.update(manifest.lcas_root.as_bytes());
    h.update(&manifest.epoch.to_le_bytes());
    h.update(&manifest.lcas_len.to_le_bytes());
    h.update(&files[0].offset.to_le_bytes());
    h.update(&files[0].stored_len.to_le_bytes());
    h.update(crate::oleanz_delta::compute_delta_group_digest(&delta_members(files)).as_bytes());
    h.finalize()
}

impl TrustStore {
    pub(crate) fn verify_delta<'a>(
        &self,
        signed: &'a [u8],
        target: &VerifiedManifest,
        module: &str,
        files: &[FileEntry],
        span: Range<u64>,
    ) -> Result<DeltaOffer<'a>, PackError> {
        let (signatures, body) = open_envelope(DELTA_MAGIC, signed, MAX_DELTA_OFFER)?;
        if !signatures.windows(2).all(|pair| pair[0].0 < pair[1].0) {
            return Err(Malformed("noncanonical delta signers"));
        }
        let msg = [DELTA_DOMAIN, body].concat();
        let base = count_valid(&self.root.base, &msg, &signatures);
        if base < usize::from(self.root.spec.base_threshold) {
            require(
                base + count_valid(&self.root.extension, &msg, &signatures),
                self.root.spec.extension_threshold,
            )?;
            if target.epoch == 0 || self.root.is_reserved(module) {
                return Err(PackError::OutOfScope(module.to_owned()));
            }
        }
        let mut r = Reader(body);
        let base_root = Hash::from_bytes(r.array()?);
        let base_group = Hash::from_bytes(r.array()?);
        let target_id = Hash::from_bytes(r.array()?);
        let delta_root = Hash::from_bytes(r.array()?);
        let len = r.u64()?;
        let crc = r.u32()?;
        let level = i32::from(r.u8()?);
        if files[0].codec != Codec::OleanzS11
            || target_id != delta_group_id(target, module, files)
            || base_root == target.lcas_root
            || !(1..=MAX_DELTA_BYTES).contains(&len)
            || len >= files[0].stored_len
            || !(1..=9).contains(&level)
        {
            return Err(Malformed("invalid delta binding"));
        }
        let range = files[0].stored_range();
        let before = r.take(
            range
                .start
                .checked_sub(span.start)
                .ok_or(PackError::NotCovered)? as usize,
        )?;
        let after = r.take(
            span.end
                .checked_sub(range.end)
                .ok_or(PackError::NotCovered)? as usize,
        )?;
        r.end()?;
        Ok(DeltaOffer {
            base_root,
            base_group,
            delta_root,
            len,
            crc,
            level,
            before,
            after,
        })
    }
}
