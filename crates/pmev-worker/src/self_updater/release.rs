use std::cmp::Ordering;
use std::fs;
use std::time::Duration;

use semver::Version;
use sha2::{Digest, Sha256};

use super::files::hash_file;
use super::signed::{
    malformed, open_manifest, Feed, FileDoc, ManifestDoc, MAX_FEED_BYTES, MAX_ROOT_CHAIN,
};
use super::{now_ms, Check, Release, ReleaseFile, Result, State, UpdateError, Updater};

const FEED_TIMEOUT: Duration = Duration::from_secs(30);

impl Release {
    fn new(doc: &ManifestDoc, version: Version, target: &str, loopback: bool) -> Result<Self> {
        let file = |(file, sha256): (&FileDoc, [u8; 32])| ReleaseFile {
            role: file.role.clone(),
            url: file.url.clone(),
            size: file.size,
            sha256: hex::encode(sha256),
            lean_version: file.lean_version.clone(),
        };
        // `files` 保证 worker 存在且排在第一个。
        let mut files = doc.files(target, loopback)?.into_iter().map(file);
        let worker = files
            .next()
            .ok_or_else(|| UpdateError::NoArtifact(target.to_owned()))?;
        Ok(Self {
            version,
            sequence: doc.sequence,
            expires_at_ms: doc.expires_at_ms,
            worker,
            components: files.collect(),
            repair: false,
        })
    }

    pub fn version(&self) -> &Version {
        &self.version
    }

    /// 要下载的总字节数，不扣除已经下载的部分。
    pub fn size(&self) -> u64 {
        self.wanted()
            .fold(0, |sum: u64, file| sum.saturating_add(file.size))
    }

    pub(super) fn wanted(&self) -> impl Iterator<Item = &ReleaseFile> {
        let worker = (!self.repair).then_some(&self.worker);
        worker.into_iter().chain(&self.components)
    }
}

impl Updater {
    /// 拉取并验证发布清单。只更新信任根和防重放记录，不下载制品。
    pub fn check(&self) -> Result<Check> {
        let _operation = self.lock_operation()?;
        let mut state = self.load_state()?;
        if state.pending.is_some() {
            return Ok(Check::RestartPending);
        }
        let bytes = self.fetch(&self.config.feed_url, MAX_FEED_BYTES, FEED_TIMEOUT)?;
        self.evaluate(&bytes, &mut state, now_ms()?)
    }

    pub(super) fn evaluate(
        &self,
        feed: &[u8],
        state: &mut State,
        system_now: u64,
    ) -> Result<Check> {
        let feed: Feed = serde_json::from_slice(feed).map_err(|e| malformed("feed", e))?;
        // 保存的链若接不上内置根（例如重新发布了内置根），就从内置根重新开始。
        let (known, mut chain) = self
            .root
            .advance(&state.root_chain)
            .unwrap_or_else(|_| (self.root.clone(), Vec::new()));
        let (root, added) = known.advance(&feed.roots)?;
        if !added.is_empty() {
            chain.extend(added);
            if chain.len() > MAX_ROOT_CHAIN {
                return Err(malformed("root", "chain too long").into());
            }
            state.root_chain = chain;
            if root.release != known.release {
                // 旧发布密钥可能曾签出极大的序号，换钥后重新计数，避免更新被永久卡死。
                state.sequence = 0;
                state.manifest_sha256.clear();
                state.clock_floor_ms = 0;
            }
            // 先落盘：即使清单不合格，已撤销的发布密钥也不能再用。
            self.save_state(state)?;
        }
        let now = system_now.max(state.clock_floor_ms);
        let payload = &feed.manifest.payload;
        let (doc, version) = open_manifest(&root, &feed.manifest, system_now, now)?;
        let digest = hex::encode(Sha256::digest(payload.as_bytes()));
        if doc.sequence < state.sequence
            || (doc.sequence == state.sequence
                && !state.manifest_sha256.is_empty()
                && state.manifest_sha256 != digest)
        {
            return Err(UpdateError::Replayed);
        }
        if state.manifest_sha256 != digest {
            state.sequence = doc.sequence;
            state.manifest_sha256 = digest;
            state.clock_floor_ms = state.clock_floor_ms.max(doc.issued_at_ms);
            self.save_state(state)?;
        }

        let order = version.cmp_precedence(&self.config.running_version);
        if order == Ordering::Less {
            return Err(UpdateError::Downgrade {
                running: self.config.running_version.clone(),
                offered: version,
            });
        }
        let loopback = self.config.allow_loopback_http;
        let mut release = match Release::new(&doc, version, &self.config.target, loopback) {
            Err(UpdateError::NoArtifact(_)) if order == Ordering::Equal => {
                return Ok(Check::UpToDate)
            }
            release => release?,
        };
        if order == Ordering::Equal {
            // 自行编译的同版本程序不配发布的附件。
            if hash_file(&self.config.executable)? != release.worker.sha256
                || self.components_intact(&release)
            {
                let _ = fs::remove_dir_all(self.downloads());
                return Ok(Check::UpToDate);
            }
            release.repair = true;
        } else if state.rejected.contains(&release.worker.sha256) {
            return Ok(Check::PreviouslyFailed(release.version));
        }
        Ok(Check::Available(release))
    }
}
