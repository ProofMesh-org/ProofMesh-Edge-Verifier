use std::fs;
use std::time::SystemTime;

/// 与对象代际一起保留，最后一个工作区释放后仍能识别被替换的文件。
/// 硬链接的增删会改变 ctime 和链接数，不应使内容失效。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct FileStamp {
    pub(super) len: u64,
    #[cfg(target_os = "linux")]
    pub(super) identity: (u64, u64, i64, i64),
}

impl FileStamp {
    pub(super) fn from_metadata(metadata: &fs::Metadata) -> Self {
        Self {
            len: metadata.len(),
            #[cfg(target_os = "linux")]
            identity: link_identity(metadata),
        }
    }

    pub(super) fn matches(self, metadata: &fs::Metadata) -> bool {
        metadata.is_file()
            && metadata.permissions().readonly()
            && self == Self::from_metadata(metadata)
    }
}

#[cfg(target_os = "linux")]
pub(super) fn link_identity(meta: &fs::Metadata) -> (u64, u64, i64, i64) {
    use std::os::unix::fs::MetadataExt;
    (meta.dev(), meta.ino(), meta.mtime(), meta.mtime_nsec())
}

/// 文件内容校验使用更严格的时间戳。即便 mtime 被恢复，也要在状态变更后重算。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct VerificationStamp {
    modified: SystemTime,
    #[cfg(unix)]
    identity: (u64, u64, i64, i64),
    #[cfg(not(unix))]
    created: SystemTime,
}

pub(super) fn verification_stamp(metadata: &fs::Metadata) -> Option<VerificationStamp> {
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;
    Some(VerificationStamp {
        modified: metadata.modified().ok()?,
        #[cfg(unix)]
        identity: (
            metadata.dev(),
            metadata.ino(),
            metadata.ctime(),
            metadata.ctime_nsec(),
        ),
        #[cfg(not(unix))]
        created: metadata.created().ok()?,
    })
}
