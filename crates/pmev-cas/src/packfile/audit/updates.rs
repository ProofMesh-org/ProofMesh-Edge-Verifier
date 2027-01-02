//! Verify every published sidecar. Unlike the network fetcher, never silently
//! replace a missing or unusable update with a full transfer during the audit.
use super::packs::{Catalog, Data};
use super::{bind, ensure, files, Result};
use crate::bao_verify::{Outboard, VerifiedRange};
use crate::oleanz::{compress_group, TransformMode};
use crate::oleanz_appendpack::crc32_ieee;
use crate::oleanz_delta::{
    apply_delta_from_pmoz_v1, compute_delta_group_digest, inspect_delta_header, DeltaLimits,
};
use crate::packfile::{
    delta_group_id, delta_members, open_envelope, trust::count_valid, Codec, DeltaOffer, FileEntry,
    TrustStore, VerifiedManifest, DELTA_DOMAIN, DELTA_MAGIC, MAX_DELTA_OFFER, MAX_GROUP_RAW_LEN,
};
use blake3::Hasher;
use std::path::Path;

pub(super) struct Updates<'a> {
    dir: files::Directory,
    old: &'a Catalog,
    trust: &'a TrustStore,
    last: Option<(usize, Data)>,
    groups: usize,
    bytes: u64,
}

impl<'a> Updates<'a> {
    pub fn open(dir: &Path, old: &'a Catalog, trust: &'a TrustStore) -> Result<Self> {
        // At most two physical S11 groups per module, three objects each.
        Ok(Self {
            dir: files::Directory::open(dir, 6 * old.modules.len())?,
            old,
            trust,
            last: None,
            groups: 0,
            bytes: 0,
        })
    }

    pub fn check(
        &mut self,
        name: &str,
        group: &[FileEntry],
        target: &VerifiedManifest,
        verified: &VerifiedRange,
        fingerprint: &mut Hasher,
    ) -> Result<()> {
        let leader = group.first().ok_or("missing leader")?;
        if leader.codec != Codec::OleanzS11 {
            return Ok(());
        }
        let id = delta_group_id(target, name, group);
        let filename = format!("{}-{id}.pmds", target.lcas_root);
        // An S11 update is optional, e.g. it may exceed the standalone size.
        // A previously present triple cannot vanish under a pinned fingerprint.
        if !self.dir.names.contains(&filename) {
            return Ok(());
        }
        let sidecar = files::read(&self.dir.take(&filename)?, MAX_DELTA_OFFER as u64)?;
        let start = verified.offset();
        let end = start + verified.data().len() as u64;
        let offer = self
            .trust
            .verify_delta(&sidecar, target, name, group, start..end)
            .map_err(|_| "invalid signed offer")?;
        // The normal reader only needs a quorum. Reject stray, invalid or
        // duplicate signatures in a publication, even when quorum survives.
        let (signatures, body) = open_envelope(DELTA_MAGIC, &sidecar, MAX_DELTA_OFFER)
            .map_err(|_| "invalid offer envelope")?;
        let message = [DELTA_DOMAIN, body].concat();
        let root = self.trust.root();
        ensure(
            count_valid(&root.base, &message, &signatures)
                + count_valid(&root.extension, &message, &signatures)
                == signatures.len(),
            "untrusted extra offer signer",
        )?;
        let (index, module) = *self.old.modules.get(name).ok_or("missing base module")?;
        let prior = &self.old.packs[index];
        let base = prior.toc.modules[module]
            .storage_groups()
            .into_iter()
            .find(|g| {
                g.first()
                    .is_some_and(|f| f.kind == leader.kind && f.codec == Codec::OleanzS11)
            })
            .ok_or("missing S11 base")?;
        ensure(
            offer.base_root == prior.toc.lcas_root
                && offer.base_group == delta_group_id(&prior.toc, name, base),
            "wrong standalone base",
        )?;
        let combined = base.iter().chain(group).map(|f| f.raw_len).sum::<u64>();
        ensure(combined <= MAX_GROUP_RAW_LEN, "worker delta limit")?;
        if self.last.as_ref().is_none_or(|(n, _)| *n != index) {
            self.last = Some((index, prior.open()?));
        }
        let old = self.last.as_mut().ok_or("base reader")?.1.group(base)?;
        let frame = verified_patch(&mut self.dir, &offer)?;
        let limits = DeltaLimits::default();
        let header =
            inspect_delta_header(frame.data(), limits).map_err(|_| "invalid PMD1 header")?;
        let members = delta_members(base);
        ensure(
            header.hop_count == 1
                && header.base_group_blake3 == compute_delta_group_digest(&members)
                && header.target_members == delta_members(group),
            "PMD1 member mismatch",
        )?;
        let bytes = old.slice(base[0].stored_range()).ok_or("base range")?;
        let decoded = apply_delta_from_pmoz_v1(frame.data(), &members, bytes, limits)
            .map_err(|_| "PMD1 reconstruction")?;
        let slices: Vec<_> = decoded.iter().map(|m| m.bytes.as_slice()).collect();
        let pmoz = compress_group(&slices, &[], TransformMode::S11, offer.level, true)
            .map_err(|_| "S11 re-encoding")?
            .ok_or("S11 fallback")?;
        // Match the complete authenticated span, including both signed Bao
        // edges. A correct decoded group alone would not check these bytes.
        let range = leader.stored_range();
        ensure(
            verified.slice(start..range.start) == Some(offer.before)
                && verified.slice(range.end..end) == Some(offer.after)
                && verified.slice(range) == Some(pmoz.as_slice()),
            "target reconstruction mismatch",
        )?;
        bind(fingerprint, filename.as_bytes());
        bind(fingerprint, &sidecar);
        self.bytes += offer.len;
        self.groups += 1;
        Ok(())
    }

    pub fn finish(self) -> Result<(usize, u64)> {
        self.dir.finish()?;
        ensure(self.groups > 0, "no updates")?;
        Ok((self.groups, self.bytes))
    }
}

fn verified_patch(dir: &mut files::Directory, offer: &DeltaOffer<'_>) -> Result<VerifiedRange> {
    let root = offer.delta_root;
    let max = Outboard::encoded_len(offer.len).map_err(|_| "patch tree size")?;
    let meta = files::read(&dir.take(&format!("{root}.obao"))?, max)?;
    let tree = Outboard::parse(root, offer.len, &meta).map_err(|_| "invalid patch tree")?;
    let bytes = files::read(&dir.take(&format!("{root}.pmd1"))?, offer.len)?;
    ensure(bytes.len() as u64 == offer.len, "truncated PMD1")?;
    let frame = tree
        .verify_range(0, bytes)
        .map_err(|_| "patch Bao verification")?;
    ensure(crc32_ieee(&[frame.data()]) == offer.crc, "patch CRC")?;
    Ok(frame)
}
