//! 缓存增量、全量快照与持有质询应答。

use std::collections::{HashMap, HashSet};
use std::io::{Read, Seek, SeekFrom};

use base64::Engine as _;
use pmev_cas::local_store::LocalStore;
use pmev_cas::Hash;
use pmev_contract::cache_digest::{
    custody_digest, digest_key, BaselineFilter, DigestError, MAX_REPORTED_KEYS,
};
use pmev_contract::edge_v2::*;

/// 产生连续编号的缓存增量，中心要求时改发全量快照。未获确认的一条会原样重发，
/// 服务端按编号去重。
pub(crate) struct CacheReporter {
    incarnation: u64,
    seq: u64,
    generation: u64,
    reported: HashSet<u64>,
    /// 已见过的包及其全部文件。
    packs: HashMap<Hash, Vec<Hash>>,
    pending: Option<CacheReport>,
    want_baseline: bool,
}

impl CacheReporter {
    pub(crate) fn new(incarnation: u64) -> Self {
        Self {
            incarnation,
            seq: 0,
            generation: 0,
            reported: HashSet::new(),
            packs: HashMap::new(),
            pending: None,
            want_baseline: true,
        }
    }

    pub(super) fn next(&mut self, store: Option<&LocalStore>) -> CacheReport {
        if let Some(pending) = &self.pending {
            return pending.clone();
        }
        let held = store.map(|store| self.held(store)).unwrap_or_default();
        if self.want_baseline {
            match self.snapshot(&held) {
                Ok(report) => return report,
                Err(error) => log!("cannot build the cache baseline: {error}"),
            }
        }
        self.diff(&held)
    }

    /// 文件齐全的包只报 bao_root，其余逐个报文件；超出上限时保留最近使用的。
    pub(crate) fn held(&mut self, store: &LocalStore) -> HashSet<u64> {
        let hashes = store.hashes();
        let present: HashSet<&Hash> = hashes.iter().collect();
        let roots = store.cached_pack_roots();
        let mut known = std::mem::take(&mut self.packs);
        for root in roots {
            // 清单由哈希命名，内容不变，每个包只解析一次。
            let files = known
                .remove(&root)
                .unwrap_or_else(|| store.pack_files(&root).unwrap_or_default());
            self.packs.insert(root, files);
        }
        let mut keys = Vec::new();
        let mut covered: HashSet<&Hash> = HashSet::new();
        for (root, files) in &self.packs {
            if !files.is_empty() && files.iter().all(|file| present.contains(file)) {
                keys.push(digest_key(root.as_bytes()));
                covered.extend(files);
            }
        }
        let loose = hashes.iter().filter(|hash| !covered.contains(hash));
        keys.into_iter()
            .chain(loose.map(|hash| digest_key(hash.as_bytes())))
            .take(MAX_REPORTED_KEYS)
            .collect()
    }

    /// 全量快照。它取代此前的全部增量，因此 `covers_seq` 是最后一条增量的编号，
    /// 本条消息不再另带增量。
    fn snapshot(&mut self, held: &HashSet<u64>) -> Result<CacheReport, DigestError> {
        let keys: Vec<u64> = held.iter().copied().collect();
        let filter = BaselineFilter::build(&keys)?.encode();
        self.generation += 1;
        self.reported = held.clone();
        let report = CacheReport {
            incarnation: self.incarnation,
            baseline: Some(BaselineDigest {
                generation: self.generation,
                covers_seq: self.seq,
                filter_b64: base64::engine::general_purpose::STANDARD.encode(filter),
            }),
            ..CacheReport::default()
        };
        self.pending = Some(report.clone());
        Ok(report)
    }

    pub(super) fn diff(&mut self, held: &HashSet<u64>) -> CacheReport {
        // 先报淘汰：误称持有比漏报更糟。
        let evicted: Vec<u64> = self
            .reported
            .difference(held)
            .copied()
            .take(MAX_DELTA_KEYS)
            .collect();
        let added: Vec<u64> = held
            .difference(&self.reported)
            .copied()
            .take(MAX_DELTA_KEYS - evicted.len())
            .collect();
        if evicted.is_empty() && added.is_empty() {
            return CacheReport {
                incarnation: self.incarnation,
                ..CacheReport::default()
            };
        }
        self.seq += 1;
        for key in &evicted {
            self.reported.remove(key);
        }
        self.reported.extend(&added);
        let report = CacheReport {
            incarnation: self.incarnation,
            delta_seq: self.seq,
            delta_added: added,
            delta_evicted: evicted,
            baseline: None,
        };
        self.pending = Some(report.clone());
        report
    }

    pub(super) fn acknowledged(&mut self, need_baseline: bool) {
        self.pending = None;
        self.want_baseline = need_baseline;
    }
}

/// `BLAKE3(nonce || 文件片段)`。文件不在、读不到或偏移越界都答“没有”，不编造。
pub(super) fn answer_custody(
    challenge: &CustodyChallenge,
    store: Option<&LocalStore>,
) -> CustodyResponse {
    let digest = || -> Option<String> {
        let hash = Hash::from_hex(&challenge.file_blake3).ok()?;
        let nonce: [u8; 32] = hex::decode(&challenge.nonce).ok()?.try_into().ok()?;
        let object = store?.get(&hash)?;
        if challenge.byte_offset >= object.len() {
            return None;
        }
        let mut file = object.open().ok()?;
        file.seek(SeekFrom::Start(challenge.byte_offset)).ok()?;
        let mut slice = Vec::new();
        file.take(CUSTODY_SLICE_BYTES)
            .read_to_end(&mut slice)
            .ok()?;
        Some(custody_digest(&nonce, &slice).to_hex().to_string())
    };
    CustodyResponse {
        nonce: challenge.nonce.clone(),
        digest: digest(),
    }
}
