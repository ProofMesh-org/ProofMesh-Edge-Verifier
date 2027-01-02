//! 固定缓存命中项，按批次解包并发布缺失文件。

use std::collections::{HashMap, HashSet};
use std::io::{self, Read, Seek, SeekFrom};
use std::ops::Range;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;

use blake3::Hash;

use super::admission::{MAX_SLOTS, MIN_PARALLEL_FILES, RANGES, SMALL_FILE_BYTES, WRITERS};
use super::{FetchError, Group, HttpFetcher, InstallPlan, InstalledModule, PackSource};
use crate::bao_verify::{Outboard, VerifiedRange};
use crate::local_store::{LocalStore, ObjectWriter, Pinned, StoreError};
use crate::packfile::{ModuleEntry, PackError, Unpacker, VerifiedManifest};

// 每个小文件批次在压缩包内最多跨 4 MiB（另加首尾 bao 对齐）。
// 大文件独立成批，既不切断 zstd 帧，也不与其他解包器同时持有原文。
pub(super) fn write_batches<'a>(
    mut files: &'a [Group<'a>],
) -> impl Iterator<Item = &'a [Group<'a>]> {
    std::iter::from_fn(move || {
        let first = files.first()?;
        let limit = first.leader().offset + SMALL_FILE_BYTES;
        let count = files
            .iter()
            .take_while(|f| f.raw_len <= SMALL_FILE_BYTES && f.stored_range().end <= limit)
            .count()
            .max(1);
        let (batch, rest) = files.split_at(count);
        files = rest;
        Some(batch)
    })
}

impl HttpFetcher {
    /// Pin every hot hit before any hydration can trigger eviction. Deduplicate
    /// repeated selections by physical leader, including cached leaders whose
    /// followers are missing.
    pub(super) fn prepare<'a>(
        &self,
        manifest: &VerifiedManifest,
        outboard: &Outboard,
        store: &LocalStore,
        modules: &[&'a ModuleEntry],
    ) -> Result<InstallPlan<'a>, FetchError> {
        if outboard.root() != manifest.lcas_root || outboard.object_len() != manifest.lcas_len {
            return Err(PackError::Mismatch("outboard").into());
        }
        let mut plan = InstallPlan::default();
        let mut seen = HashSet::new();
        for (name, files) in modules.iter().flat_map(|module| {
            module
                .storage_groups()
                .into_iter()
                .map(|g| (module.name.as_str(), g))
        }) {
            self.check_cancel()?;
            if !seen.insert(files[0].offset) {
                continue;
            }
            let mut missing = false;
            for file in files {
                match store.get_verified(&file.hash)? {
                    Some(pin) if pin.len() == file.raw_len => {
                        plan.pins.insert(file.hash, pin);
                    }
                    Some(_) => return Err(PackError::ContentMismatch.into()),
                    None => missing = true,
                }
            }
            if missing {
                plan.missing.push(Group::new(name, files)?);
            }
        }
        if let Some(cold) = store.cold().filter(|_| manifest.uses_oleanz()) {
            let mut writer = store.writer();
            let mut unpacker =
                Unpacker::from_root_with_limits(manifest.lcas_root, None, self.limits)?;
            for group in std::mem::take(&mut plan.missing) {
                self.check_cancel()?;
                let pin = group
                    .leader()
                    .codec
                    .is_oleanz_leader()
                    .then(|| {
                        cold.pin(crate::cold_tier::key(
                            manifest,
                            store.is_private_pack(&manifest.lcas_root),
                            group.files,
                        ))
                    })
                    .flatten();
                let Some(pin) = pin else {
                    plan.missing.push(group);
                    continue;
                };
                let span = outboard.align(group.stored_range())?;
                let _permit = self.gate.materialize(
                    group.raw_len,
                    span.end - span.start,
                    true,
                    &self.cancel,
                )?;
                let Some(data) = pin.read(outboard, group.leader()) else {
                    pin.invalidate();
                    plan.missing.push(group);
                    continue;
                };
                self.check_cancel()?;
                // A Bao-authenticated frame with invalid signed metadata will
                // fail identically at origin. Never mask a resource failure.
                let decoded = unpacker.extract_group(group.files, &data)?;
                for pin in self.publish_group(&mut writer, group, decoded)? {
                    plan.pins.insert(pin.hash(), pin);
                }
            }
        }
        self.check_cancel()?;
        Ok(plan)
    }

    pub(super) fn publish_group(
        &self,
        writer: &mut ObjectWriter<'_>,
        group: Group<'_>,
        decoded: Vec<Vec<u8>>,
    ) -> Result<Vec<Pinned>, FetchError> {
        group
            .files
            .iter()
            .zip(decoded)
            .map(|(file, bytes)| {
                self.check_cancel()?;
                Ok(writer.put_bytes(file.hash, &bytes)?)
            })
            .collect()
    }

    pub(super) fn install_entries(
        &self,
        pack: PackSource<'_>,
        store: &LocalStore,
        modules: &[&ModuleEntry],
        plan: InstallPlan<'_>,
    ) -> Result<Vec<InstalledModule>, FetchError> {
        let PackSource {
            lcas_url,
            manifest,
            outboard,
            dictionary,
        } = pack;
        let mut unpacker = Unpacker::with_limits(manifest, dictionary, self.limits)?;
        let InstallPlan {
            mut pins,
            mut missing,
        } = plan;
        // Sort missing frames once by ascending offset for single-pass streaming
        // extraction instead of scanning all files per range.
        missing.sort_unstable_by_key(|file| file.leader().offset);
        let needed: Vec<_> = missing.iter().map(|file| file.stored_range()).collect();
        if !store.is_private_pack(&outboard.root()) {
            self.keep_pack(lcas_url, outboard, &missing, store)?;
        }
        let mut cursor = 0usize;
        for range in self.plan(outboard, &needed)? {
            self.check_cancel()?;
            while cursor < missing.len() && missing[cursor].leader().offset < range.start {
                cursor += 1;
            }
            let start_idx = cursor;
            while cursor < missing.len() && missing[cursor].stored_range().end <= range.end {
                cursor += 1;
            }
            let slice_files = &missing[start_idx..cursor];
            if slice_files.is_empty() {
                continue;
            }
            // 64 MiB 合并请求只保留一个滚动窗口。按最大实际窗口一次领足
            // 读额度，避免持小额度等升级。写额度仅在数据就绪的批次内持有。
            let batches = write_batches(slice_files)
                .map(|files| {
                    let span = files[0].leader().offset..files[files.len() - 1].stored_range().end;
                    outboard.align(span).map(|aligned| (files, aligned))
                })
                .collect::<Result<Vec<_>, _>>()?;
            let peak = batches
                .iter()
                .map(|(_, span)| span.end - span.start)
                .max()
                .unwrap_or(0);
            let _range_slots = RANGES.acquire_range(peak, &self.cancel)?;
            // Vec growth can retain up to twice the rolling window.
            self.gate.check_workspace(peak.saturating_mul(2))?;
            let mut install = |files: &[Group<'_>], data: &VerifiedRange| {
                self.install_batch(pack, store, data, files, &mut unpacker, &mut pins)
            };
            // 本地整包也按窗口校验。中途被淘汰或损坏，从第一个未安装的窗口回源。
            let mut batches = batches.into_iter().peekable();
            while let Some((files, span)) = batches.peek() {
                self.check_cancel()?;
                let Some(data) = read_kept_pack(store, outboard, span)? else {
                    break;
                };
                install(files, &data)?;
                batches.next();
            }
            let Some((_, first)) = batches.peek() else {
                continue;
            };
            let range = first.start..range.end;
            let mut window = VerifiedRange::empty(outboard.root(), range.start);
            let mut extract_err = None;
            let stream_res = self.stream(lcas_url, outboard, range, Some(store), &mut |group| {
                window.append(&group).map_err(io::Error::other)?;
                let avail_end = window.offset() + window.data().len() as u64;
                while let Some((files, _)) = batches.next_if(|(_, span)| span.end <= avail_end) {
                    if let Err(err) = install(files, &window) {
                        extract_err = Some(err);
                        return Err(io::Error::other("unpack failed"));
                    }
                }
                // 相邻窗口可能共享一个 16 KiB 组，该组留给下一批。
                let keep_from = batches.peek().map_or(avail_end, |(_, span)| span.start);
                window.drop_verified_before(keep_from);
                Ok(())
            });
            if let Some(err) = extract_err {
                return Err(err);
            }
            if let Err(error) = stream_res {
                // The last verified group may contain complete files from
                // the unfinished batch. Keep those files for the next grant,
                // never the incomplete frame or any unverified tail bytes.
                if let Some((files, _)) = batches.peek() {
                    let end = window.offset() + window.data().len() as u64;
                    let count = files.partition_point(|file| file.stored_range().end <= end);
                    if count > 0 {
                        install(&files[..count], &window)?;
                    }
                }
                return Err(error);
            }
        }
        self.resolve(store, modules)
    }

    /// 一批全为小帧，或仅含一个大帧。按完整物理帧准入、解包并校验所有成员，
    /// 再由 put_bytes 逐文件校验、同步、原子发布。
    fn install_batch(
        &self,
        pack: PackSource<'_>,
        store: &LocalStore,
        data: &VerifiedRange,
        files: &[Group<'_>],
        unpacker: &mut Unpacker,
        pins: &mut HashMap<Hash, Pinned>,
    ) -> Result<(), FetchError> {
        let large = files[0].raw_len > SMALL_FILE_BYTES;
        let requested = if files.len() < MIN_PARALLEL_FILES {
            1
        } else {
            std::thread::available_parallelism().map_or(1, |n| n.get().min(MAX_SLOTS))
        };
        let slots = WRITERS.acquire(requested, large, &self.cancel)?;
        let write = |worker: &mut Unpacker,
                     writer: &mut ObjectWriter<'_>,
                     group: &Group<'_>|
         -> Result<Vec<Pinned>, FetchError> {
            let structured = group.leader().codec.is_oleanz_leader();
            let _permit = self.gate.materialize(
                group.raw_len,
                2 * data.data().len() as u64,
                structured,
                &self.cancel,
            )?;
            let decoded = worker.extract_group(group.files, data)?;
            let published = self.publish_group(writer, *group, decoded)?;
            if let Some(cold) = store.cold().filter(|_| structured) {
                let key = crate::cold_tier::key(
                    pack.manifest,
                    store.is_private_pack(&data.root()),
                    group.files,
                );
                let span = pack.outboard.align(group.stored_range())?;
                if let Some(bytes) = data.slice(span) {
                    self.check_cancel()?;
                    // Optional cache failures never undo a verified hot install.
                    let _ = cold.put(key, bytes);
                }
            }
            Ok(published)
        };
        if large || slots.count == 1 {
            // Linux 上 writer 析构时会同步尾批目录，收尾后再检查取消。
            {
                let mut writer = store.writer();
                for group in files {
                    for pin in write(unpacker, &mut writer, group)? {
                        pins.insert(pin.hash(), pin);
                    }
                }
            }
            return self.check_cancel();
        }

        let next = AtomicUsize::new(0);
        let failure = OnceLock::new();
        let run = |worker: &mut Unpacker| {
            let mut writer = store.writer();
            let mut done = Vec::new();
            while failure.get().is_none() {
                let Some(file) = files.get(next.fetch_add(1, Ordering::Relaxed)) else {
                    break;
                };
                match write(worker, &mut writer, file) {
                    Ok(group) => done.extend(group),
                    Err(error) => {
                        let _ = failure.set(error);
                        break;
                    }
                }
            }
            done
        };
        std::thread::scope(|scope| {
            let mut helpers = Vec::new();
            for _ in 1..slots.count {
                let spawned =
                    std::thread::Builder::new().spawn_scoped(
                        scope,
                        || match Unpacker::with_limits(pack.manifest, pack.dictionary, self.limits)
                        {
                            Ok(mut worker) => run(&mut worker),
                            Err(error) => {
                                let _ = failure.set(error.into());
                                Vec::new()
                            }
                        },
                    );
                // 无法再创建线程时，调用线程和已有的助手仍会取完余下的文件。
                let Ok(handle) = spawned else { break };
                helpers.push(handle);
            }
            let mut keep = |done: Vec<Pinned>| {
                pins.extend(done.into_iter().map(|pin| (pin.hash(), pin)));
            };
            keep(run(unpacker));
            for helper in helpers {
                match helper.join() {
                    Ok(done) => keep(done),
                    Err(_) => {
                        let error = StoreError::Io(io::Error::other("CAS writer panicked"));
                        let _ = failure.set(error.into());
                    }
                }
            }
        });
        // 所有在途写入均已收尾。其他线程停止取件不影响原始故障的分类。
        match failure.into_inner() {
            Some(error) => Err(error),
            None => self.check_cancel(),
        }
    }

    pub(super) fn resolve(
        &self,
        store: &LocalStore,
        modules: &[&ModuleEntry],
    ) -> Result<Vec<InstalledModule>, FetchError> {
        modules
            .iter()
            .map(|module| {
                self.check_cancel()?;
                Ok(InstalledModule {
                    name: module.name.clone(),
                    layout: module.layout,
                    files: store.resolve_module(module)?,
                })
            })
            .collect()
    }

    /// 按 [`super::FetchConfig::keep_packs`] 先取回整包。空间不宽裕时跳过，之后仍按区间下载。
    fn keep_pack(
        &self,
        url: &str,
        outboard: &Outboard,
        missing: &[Group<'_>],
        store: &LocalStore,
    ) -> Result<(), FetchError> {
        let len = outboard.object_len();
        let stored: u64 = missing.iter().map(|file| file.leader().stored_len).sum();
        if !self.config.keep_packs || stored <= len / 2 {
            return Ok(());
        }
        let unpacked: u64 = missing.iter().map(|file| file.raw_len).sum();
        if len.saturating_add(unpacked) > store.usage().capacity / 2 {
            return Ok(());
        }
        match self.fetch_object(url, outboard, store) {
            Err(FetchError::Store(StoreError::CapacityExceeded { .. } | StoreError::Busy)) => {
                Ok(())
            }
            result => result.map(drop),
        }
    }
}

/// 从本地保留的整包读取一段。没有整包，或内容损坏已被移除时返回 `None`。
fn read_kept_pack(
    store: &LocalStore,
    outboard: &Outboard,
    range: &Range<u64>,
) -> Result<Option<VerifiedRange>, FetchError> {
    let Some(pack) = store.get(&outboard.root()) else {
        return Ok(None);
    };
    let mut data = Vec::new();
    let mut file = pack.open().map_err(StoreError::Io)?;
    file.seek(SeekFrom::Start(range.start))
        .and_then(|_| file.take(range.end - range.start).read_to_end(&mut data))
        .map_err(StoreError::Io)?;
    match outboard.verify_range(range.start, data) {
        Ok(data) if data.data().len() as u64 == range.end - range.start => Ok(Some(data)),
        _ => {
            drop(pack);
            store.scrub(&outboard.root())?;
            Ok(None)
        }
    }
}
