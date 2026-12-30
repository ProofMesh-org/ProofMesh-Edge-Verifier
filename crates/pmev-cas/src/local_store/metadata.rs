//! 私有包标记、清单与 outboard 缓存，以及模块文件解析。

use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use blake3::Hash;

use super::{
    hex_name, remove, sync_dir, LocalStore, ResolvedFile, StoreError, MANIFEST_DIR, OUTBOARD_DIR,
    PRIVATE_PACK_DIR, TMP_DIR,
};
use crate::packfile::{open_no_follow, Manifest, ModuleEntry, MAX_TOC_LEN};

/// 清单缓存的总上限，不计入对象容量。
const MAX_MANIFEST_CACHE: u64 = 128 * 1024 * 1024;
/// Bounded cache for `.obao` outboard trees (all 46 packs total ~9.85 MiB).
/// Every cached `.obao` is cryptographically re-verified against `bao_root` on load.
const MAX_OUTBOARD_CACHE: u64 = 64 * 1024 * 1024;

fn read_metadata_file(path: &Path, limit: u64) -> Option<Vec<u8>> {
    let file = open_no_follow(path, false).ok()?;
    let len = file.metadata().ok()?.len();
    if len > limit {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(len.saturating_add(1))
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() as u64 == len).then_some(bytes)
}

/// 临时文件名是可预测的本地序号，不能覆盖残留文件或跟随链接。
fn replace_metadata_file(temporary: &Path, target: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(temporary)?;
    file.write_all(bytes)?;
    drop(file);
    fs::rename(temporary, target)
}

impl LocalStore {
    /// 在安装私有包之前禁止 P2P 使用该根。清单被淘汰、重新授权或重启均不撤销限制。
    pub fn mark_private_pack(&self, root: &Hash) -> Result<(), StoreError> {
        // 即使磁盘故障导致本次安装失败，也先停止对旧副本的分享。
        self.0.lock().private_packs.insert(*root);
        let directory = self.0.root.join(PRIVATE_PACK_DIR);
        let path = directory.join(root.to_hex().as_str());
        match OpenOptions::new().write(true).create_new(true).open(path) {
            Ok(file) => {
                file.sync_all()?;
                sync_dir(&directory)?;
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
        Ok(())
    }

    pub(crate) fn is_private_pack(&self, root: &Hash) -> bool {
        self.0.lock().private_packs.contains(root)
    }

    fn manifest_path(&self, bao_root: &Hash) -> PathBuf {
        let name = format!("{}.ltoc", bao_root.to_hex());
        self.0.root.join(MANIFEST_DIR).join(name)
    }

    /// 缓存的 `.ltoc` 原文。它不受 CAS 哈希保护，每次使用都必须重新验签。
    pub fn cached_manifest(&self, bao_root: &Hash) -> Option<Vec<u8>> {
        read_metadata_file(&self.manifest_path(bao_root), MAX_TOC_LEN as u64)
    }

    /// 已缓存 `.ltoc` 的各包根哈希，只看文件名，按哈希排序。读不了目录时返回空表。
    ///
    /// 仅供上报：清单在缓存中不代表包内文件都在本地。
    pub fn cached_pack_roots(&self) -> Vec<Hash> {
        let Ok(entries) = fs::read_dir(self.0.root.join(MANIFEST_DIR)) else {
            return Vec::new();
        };
        let mut roots: Vec<_> = entries
            .flatten()
            .filter_map(|entry| {
                let name = entry.file_name();
                hex_name(name.to_str()?.strip_suffix(".ltoc")?)
            })
            .collect();
        roots.sort_unstable_by_key(|root| *root.as_bytes());
        roots
    }

    /// 缓存的清单列出的全部文件哈希，已去重。没有缓存、无法解析或不是这个包的清单时返回 `None`。
    ///
    /// 不验签，仅供上报，不得据此信任任何内容。
    pub fn pack_files(&self, bao_root: &Hash) -> Option<Vec<Hash>> {
        let manifest = Manifest::decode_unverified(&self.cached_manifest(bao_root)?).ok()?;
        if manifest.lcas_root != *bao_root {
            return None;
        }
        let files = manifest.modules.iter().flat_map(|module| &module.files);
        let mut hashes: Vec<_> = files.map(|file| file.hash).collect();
        hashes.sort_unstable_by_key(|hash| *hash.as_bytes());
        hashes.dedup();
        Some(hashes)
    }

    /// 缓存一份 `.ltoc` 原文，总量超限时先删最旧的。
    pub fn cache_manifest(&self, bao_root: &Hash, signed: &[u8]) -> Result<(), StoreError> {
        let mut state = self.0.lock();
        let path = self.manifest_path(bao_root);
        let temporary = self
            .0
            .root
            .join(TMP_DIR)
            .join(format!("{}.ltoc", state.touch()));
        if let Err(error) = replace_metadata_file(&temporary, &path, signed) {
            let _ = remove(&temporary);
            return Err(error.into());
        }
        let mut cached = Vec::new();
        for entry in fs::read_dir(self.0.root.join(MANIFEST_DIR))? {
            let entry = entry?;
            let metadata = entry.metadata()?;
            let modified = metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH);
            cached.push((modified, metadata.len(), entry.path()));
        }
        cached.sort_unstable();
        let mut total: u64 = cached.iter().map(|entry| entry.1).sum();
        for (_, len, old) in cached {
            if total <= MAX_MANIFEST_CACHE {
                break;
            }
            if old != path && remove(&old).is_ok() {
                total -= len;
            }
        }
        Ok(())
    }

    fn outboard_path(&self, bao_root: &Hash) -> PathBuf {
        let name = format!("{}.obao", bao_root.to_hex());
        self.0.root.join(OUTBOARD_DIR).join(name)
    }

    /// Returns cached `.obao` bytes for `bao_root`. Untrusted until parsed and
    /// cryptographically verified via `Outboard::parse(bao_root, object_len, &bytes)`.
    pub fn cached_outboard(&self, bao_root: &Hash, expected_len: u64) -> Option<Vec<u8>> {
        read_metadata_file(
            &self.outboard_path(bao_root),
            expected_len.min(MAX_OUTBOARD_CACHE),
        )
        .filter(|bytes| bytes.len() as u64 == expected_len)
    }

    /// Caches verified `.obao` bytes with bounded LRU eviction so incremental module
    /// installs never re-download the outboard tree over WAN.
    pub fn cache_outboard(&self, bao_root: &Hash, encoded: &[u8]) -> Result<(), StoreError> {
        if encoded.len() as u64 > MAX_OUTBOARD_CACHE {
            return Ok(());
        }
        let mut state = self.0.lock();
        let path = self.outboard_path(bao_root);
        let temporary = self
            .0
            .root
            .join(TMP_DIR)
            .join(format!("{}.obao", state.touch()));
        if let Err(error) = replace_metadata_file(&temporary, &path, encoded) {
            let _ = remove(&temporary);
            return Err(error.into());
        }
        let mut cached = Vec::new();
        for entry in fs::read_dir(self.0.root.join(OUTBOARD_DIR))? {
            let entry = entry?;
            let metadata = entry.metadata()?;
            let modified = metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH);
            cached.push((modified, metadata.len(), entry.path()));
        }
        cached.sort_unstable();
        let mut total: u64 = cached.iter().map(|entry| entry.1).sum();
        for (_, len, old) in cached {
            if total <= MAX_OUTBOARD_CACHE {
                break;
            }
            if old != path && remove(&old).is_ok() {
                total -= len;
            }
        }
        Ok(())
    }

    /// 取出一个模块应有的全部文件。清单所列文件缺任何一个都报错。
    pub fn resolve_module(&self, module: &ModuleEntry) -> Result<Vec<ResolvedFile>, StoreError> {
        module
            .files
            .iter()
            .map(|entry| {
                let target = module.relative_path(entry.kind);
                match self.get_verified(&entry.hash)? {
                    Some(file) if file.len() == entry.raw_len => Ok(ResolvedFile {
                        kind: entry.kind,
                        target,
                        file,
                    }),
                    _ => Err(StoreError::MissingFile(target)),
                }
            })
            .collect()
    }
}
