//! 在共享截止时间内尝试从本地基包安装可选增量。

use std::io::Read;
use std::sync::atomic::Ordering;
use std::time::Instant;

use super::admission::{RANGES, RANGE_BYTES, SMALL_FILE_BYTES, WRITERS};
use super::{DeltaInstall, DeltaStats, FetchError, Group, HttpFetcher, InstallPlan};
use crate::bao_verify::{Outboard, VerifiedRange};
use crate::local_store::{LocalStore, Pinned};
use crate::packfile::{FileEntry, PackError, Unpacker, VerifiedManifest};

enum LocalBase {
    Hot(Vec<Vec<u8>>),
    Cold(VerifiedRange),
}

impl HttpFetcher {
    /// An explicit public directory only. Never derive it from a pack URL.
    pub fn with_delta_origin(mut self, origin: Option<&str>) -> Result<Self, FetchError> {
        self.delta_origin = match origin {
            None => None,
            Some(value) => {
                let url = self.parse_url(value)?;
                if url.query().is_some() || value.contains('#') || value.len() > 2048 {
                    return Err(FetchError::BadUrl("invalid delta directory"));
                }
                Some(url.as_str().trim_end_matches('/').to_owned())
            }
        };
        Ok(self)
    }

    pub fn delta_stats(&self) -> &DeltaStats {
        &self.delta_stats
    }

    pub(super) fn try_deltas(
        &self,
        context: DeltaInstall<'_>,
        plan: &mut InstallPlan<'_>,
    ) -> Result<(), FetchError> {
        // No peer source, retries or redirects for optional immutable objects.
        let mut direct = self.clone();
        direct.config.max_redirects = 0;
        direct.config.max_attempts = 1;
        direct.source = None;
        let deadline = self
            .delta_deadline
            .unwrap_or_else(|| self.new_delta_deadline());
        direct.request_deadline = Some(deadline);
        let mut remaining = std::mem::take(&mut plan.missing).into_iter();
        while let Some(group) = remaining.next() {
            self.check_cancel()?;
            if Instant::now() >= deadline {
                plan.missing.push(group);
                plan.missing.extend(remaining);
                break;
            }
            if group.leader().codec != crate::packfile::Codec::OleanzS11 {
                plan.missing.push(group);
                continue;
            }
            let counter = match direct.install_delta(&context, group) {
                Ok(Some(pins)) => {
                    plan.pins.extend(pins.into_iter().map(|p| (p.hash(), p)));
                    &self.delta_stats.installed
                }
                Err(
                    error @ (FetchError::Cancelled
                    | FetchError::Store(_)
                    | FetchError::Status {
                        status: 401 | 403, ..
                    }
                    | FetchError::Pack(
                        PackError::LimitExceeded(_)
                        | PackError::Oleanz(crate::oleanz::OleanzError::Allocation),
                    )),
                ) => return Err(error),
                result => {
                    plan.missing.push(group);
                    match result {
                        Ok(None)
                        | Err(
                            FetchError::DeltaBudgetExpired
                            | FetchError::Transport { .. }
                            | FetchError::Status { .. },
                        ) => &self.delta_stats.unavailable,
                        _ => &self.delta_stats.invalid,
                    }
                }
            };
            counter.fetch_add(1, Ordering::Relaxed);
        }
        self.check_cancel()
    }

    fn install_delta(
        &self,
        ctx: &DeltaInstall<'_>,
        group: Group<'_>,
    ) -> Result<Option<Vec<Pinned>>, FetchError> {
        use crate::oleanz::{self, TransformMode};
        use crate::oleanz_delta::{self as delta, DeltaError, DeltaLimits};
        use crate::packfile::{
            delta_group_id, delta_members, Codec, MAX_DELTA_OFFER, MAX_GROUP_RAW_LEN,
        };
        let target = ctx.target;
        let store = ctx.store;
        let id = delta_group_id(target, group.module, group.files);
        let name = format!("{}/{}-{id}.pmds", ctx.origin, target.lcas_root);
        let signed = self.document(&name, MAX_DELTA_OFFER as u64)?;
        let span = ctx.outboard.align(group.stored_range())?;
        let offer =
            ctx.trust
                .verify_delta(&signed, target, group.module, group.files, span.clone())?;
        if store.is_private_pack(&offer.base_root) {
            return Ok(None);
        }
        // Resolve exactly once, locally, from the prior standalone manifest.
        // There is deliberately no call to install_selection or delta discovery.
        let Some(toc) = store.cached_manifest(&offer.base_root) else {
            return Ok(None);
        };
        let prior = ctx.trust.open_manifest(&toc)?;
        if prior.lcas_root != offer.base_root || prior.toolchain != target.toolchain {
            return Err(PackError::ContentMismatch.into());
        }
        let Some(files) = prior.module(group.module).and_then(|m| {
            m.storage_groups()
                .into_iter()
                .find(|g| g[0].kind == group.leader().kind)
        }) else {
            return Ok(None);
        };
        if files[0].codec != Codec::OleanzS11 {
            return Ok(None);
        }
        if delta_group_id(&prior, group.module, files) != offer.base_group {
            return Err(PackError::ContentMismatch.into());
        }
        let base = Group::new(group.module, files)?;
        let total = base.raw_len + group.raw_len;
        if total > MAX_GROUP_RAW_LEN {
            return Ok(None);
        }
        if [base, group].iter().any(|g| {
            g.raw_len > self.limits.max_group_raw_len
                || g.files.iter().any(|f| f.raw_len > self.limits.max_file_len)
        }) {
            return Err(PackError::LimitExceeded("delta group").into());
        }
        // Do not require delta workspace for a base that was already evicted.
        if files.iter().any(|f| !store.contains(&f.hash))
            && store
                .cold()
                .and_then(|c| c.pin(crate::cold_tier::key(&prior, false, files)))
                .is_none()
        {
            return Ok(None);
        }
        let _range = RANGES.acquire_until(
            1,
            offer.len > RANGE_BYTES,
            &self.cancel,
            self.request_deadline,
        )?;
        let _writer = WRITERS.acquire_until(
            1,
            total > SMALL_FILE_BYTES,
            &self.cancel,
            self.request_deadline,
        )?;
        // Combined raw, transform tables, dictionary, compressor and both spans.
        let extra =
            2 * offer.len + 2 * (files[0].stored_len + group.leader().stored_len) + (64 << 20);
        let _permit =
            self.gate
                .materialize_until(total, extra, true, &self.cancel, self.request_deadline)?;
        self.check_cancel()?;
        let Some(local) = self.local_delta_base(store, &prior, files)? else {
            return Ok(None);
        };
        self.check_cancel()?;
        let url = format!("{}/{}", ctx.origin, offer.delta_root);
        let tree = self.fetch_outboard(&format!("{url}.obao"), offer.delta_root, offer.len)?;
        let data = self.fetch_aligned(&format!("{url}.pmd1"), &tree, 0..offer.len)?;
        let frame = data.data();
        if crate::oleanz_appendpack::crc32_ieee(&[frame]) != offer.crc {
            return Err(PackError::ContentMismatch.into());
        }
        let limits = DeltaLimits {
            max_segment_bytes: self.limits.max_file_len,
            max_group_bytes: self.limits.max_group_raw_len,
            max_window_log: self.limits.max_zstd_window_log,
            ..Default::default()
        };
        let header =
            delta::inspect_delta_header(frame, limits).map_err(|_| PackError::ContentMismatch)?;
        let base_members = delta_members(files);
        if header.base_group_blake3 != delta::compute_delta_group_digest(&base_members)
            || header.target_members != delta_members(group.files)
        {
            return Err(PackError::ContentMismatch.into());
        }
        self.check_cancel()?;
        let decoded = match local {
            LocalBase::Cold(range) => delta::apply_delta_from_pmoz_v1(
                frame,
                &base_members,
                range
                    .slice(files[0].stored_range())
                    .ok_or(PackError::NotCovered)?,
                limits,
            ),
            LocalBase::Hot(raw) => {
                let inputs: Vec<_> = base_members
                    .iter()
                    .zip(&raw)
                    .map(|(m, b)| crate::oleanz_appendpack::GroupMemberInput {
                        file_kind: m.0,
                        bytes: b,
                    })
                    .collect();
                delta::apply_delta_from_raw_v1(frame, &inputs, limits)
            }
        }
        .map_err(|e| match e {
            DeltaError::Oleanz(oleanz::OleanzError::Allocation) => {
                PackError::LimitExceeded("delta allocation")
            }
            _ => PackError::ContentMismatch,
        })?;
        self.check_cancel()?;
        let slices: Vec<_> = decoded.iter().map(|m| m.bytes.as_slice()).collect();
        let pmoz = oleanz::compress_group(&slices, &[], TransformMode::S11, offer.level, true)
            .map_err(PackError::from)?
            .ok_or(PackError::ContentMismatch)?;
        if pmoz.len() as u64 != group.leader().stored_len {
            return Err(PackError::ContentMismatch.into());
        }
        drop(decoded);
        let verified = ctx
            .outboard
            .verify_range(span.start, [offer.before, &pmoz, offer.after].concat())?;
        drop(pmoz);
        self.check_cancel()?;
        let raw = Unpacker::from_root_with_limits(target.lcas_root, None, self.limits)?
            .extract_group(group.files, &verified)?;
        let pins = self.publish_group(&mut store.writer(), group, raw)?;
        if let Some(cold) = store.cold() {
            let _ = cold.put(
                crate::cold_tier::key(target, false, group.files),
                verified.data(),
            );
        }
        Ok(Some(pins))
    }

    fn local_delta_base(
        &self,
        store: &LocalStore,
        prior: &VerifiedManifest,
        files: &[FileEntry],
    ) -> Result<Option<LocalBase>, FetchError> {
        if let Some(pin) = store
            .cold()
            .and_then(|c| c.pin(crate::cold_tier::key(prior, false, files)))
        {
            let len = Outboard::encoded_len(prior.lcas_len)?;
            let bytes = if len == 0 {
                Some(Vec::new())
            } else {
                store.cached_outboard(&prior.lcas_root, len)
            };
            if let Some(bytes) = bytes {
                let tree = Outboard::parse(prior.lcas_root, prior.lcas_len, &bytes)?;
                if let Some(data) = pin.read(&tree, &files[0]) {
                    return Ok(Some(LocalBase::Cold(data)));
                }
                pin.invalidate();
                return Err(PackError::ContentMismatch.into());
            }
        }
        let mut raw = Vec::new();
        for (_, len, hash) in crate::packfile::delta_members(files) {
            self.check_cancel()?;
            let Some(pin) = store.delta_base_pin(&hash)? else {
                return Ok(None);
            };
            let mut bytes = Vec::new();
            bytes
                .try_reserve_exact(len as usize + 1)
                .map_err(|_| PackError::LimitExceeded("base allocation"))?;
            pin.open()
                .and_then(|file| file.take(len + 1).read_to_end(&mut bytes))
                .map_err(|_| PackError::ContentMismatch)?;
            if bytes.len() as u64 != len || blake3::hash(&bytes) != hash {
                return Err(PackError::ContentMismatch.into());
            }
            raw.push(bytes);
        }
        Ok(Some(LocalBase::Hot(raw)))
    }
}
