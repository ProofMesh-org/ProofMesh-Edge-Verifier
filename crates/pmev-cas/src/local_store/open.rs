use super::filesystem::hash_file;
use super::*;

impl LocalStore {
    /// 打开或创建 CAS。同一目录同时只能由一个 `LocalStore`（及其克隆）使用。
    ///
    /// 已有对象按名称和修改时间重建索引，不重算哈希；只读位丢失的文件说明被改动过，
    /// 会重新校验，不符即删除。
    pub fn open(root: impl AsRef<Path>, capacity: u64) -> Result<Self, StoreError> {
        Self::open_inner(root.as_ref(), capacity, None)
    }

    /// Open both tiers under the same exclusive store lock. Each capacity
    /// is independent, so reclaiming hot objects preserves their cold copy.
    pub fn open_two_tier(
        root: impl AsRef<Path>,
        hot_capacity: u64,
        cold_capacity: u64,
    ) -> Result<Self, StoreError> {
        Self::open_inner(root.as_ref(), hot_capacity, Some(cold_capacity))
    }

    fn open_inner(
        root: &Path,
        capacity: u64,
        cold_capacity: Option<u64>,
    ) -> Result<Self, StoreError> {
        let root = std::path::absolute(root)?;
        if let Some(parent) = root.parent() {
            fs::create_dir_all(parent)?;
        }
        ensure_dir(&root)?;
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(root.join(".lock"))?;
        match fs4::FileExt::try_lock(&lock) {
            Ok(()) => {}
            Err(fs4::TryLockError::WouldBlock) => return Err(StoreError::Locked),
            Err(fs4::TryLockError::Error(error)) => return Err(error.into()),
        }
        ensure_dir(&root.join(TMP_DIR))?;
        ensure_dir(&root.join(PARTIAL_DIR))?;
        ensure_dir(&root.join(MANIFEST_DIR))?;
        ensure_dir(&root.join(OUTBOARD_DIR))?;
        ensure_dir(&root.join(PRIVATE_PACK_DIR))?;
        for entry in fs::read_dir(root.join(TMP_DIR))? {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                remove(&entry.path())?;
            }
        }

        let mut state = State {
            capacity,
            used: 0,
            tick: 0,
            objects: HashMap::new(),
            lru_order: BTreeSet::new(),
            partials: HashMap::new(),
            private_packs: HashSet::new(),
        };
        for entry in fs::read_dir(root.join(PRIVATE_PACK_DIR))? {
            if let Some(hash) = entry?.file_name().to_str().and_then(hex_name) {
                state.private_packs.insert(hash);
            }
        }
        let mut found = scan_objects(&root)?;
        found.sort_unstable_by_key(|(_, _, modified)| *modified);
        for (hash, stamp, _) in found {
            state.insert(hash, stamp);
            state.used = state.used.saturating_add(stamp.len);
        }
        for object in state.objects.values_mut() {
            object.pins = 0;
        }
        for entry in fs::read_dir(root.join(PARTIAL_DIR))? {
            let entry = entry?;
            let name = entry.file_name();
            let hash = name
                .to_str()
                .and_then(|name| name.strip_suffix(".part"))
                .and_then(hex_name);
            if let (Some(hash), true) = (hash, entry.file_type()?.is_file()) {
                let len = entry.metadata()?.len();
                state
                    .partials
                    .insert(hash, PartialEntry { len, active: false });
                state.used = state.used.saturating_add(len);
            }
        }
        let inner = Inner {
            cold: cold_capacity
                .map(|cap| crate::cold_tier::ColdTier::open(&root, cap))
                .transpose()?,
            root,
            _lock: lock,
            state: Mutex::new(state),
        };
        // 容量调小后重新打开时立即收缩；此时没有固定对象。
        inner.evict(&mut inner.lock(), capacity);
        Ok(Self(Arc::new(inner)))
    }
}

fn scan_objects(root: &Path) -> Result<Vec<(Hash, FileStamp, SystemTime)>, StoreError> {
    let mut found = Vec::new();
    for prefix in fs::read_dir(root)? {
        let prefix = prefix?;
        let prefix_name = prefix.file_name();
        // DirEntry::file_type 不跟随链接，符号链接和联接在这里都不是目录。
        if prefix_name.len() != 2 || !prefix.file_type()?.is_dir() {
            continue;
        }
        for entry in fs::read_dir(prefix.path())? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let Some(hash) = hex_name(name) else { continue };
            if prefix_name.to_str() != Some(&name[..2]) || !entry.file_type()?.is_file() {
                continue;
            }
            let metadata = entry.metadata()?;
            if !metadata.permissions().readonly() {
                if hash_file(&entry.path())? != hash {
                    remove(&entry.path())?;
                    continue;
                }
                set_read_only(&entry.path())?;
            }
            let modified = metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH);
            found.push((hash, FileStamp::from_metadata(&metadata), modified));
        }
    }
    Ok(found)
}
