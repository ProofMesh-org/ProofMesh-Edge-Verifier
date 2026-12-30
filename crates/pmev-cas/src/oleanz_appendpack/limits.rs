use crate::oleanz::{DecodeLimits, MAX_GROUP_RAW_LEN, MAX_ZSTD_WINDOW_LOG};
use crate::packfile::MAX_FILE_LEN;

/// Default zstd compression level.
pub const DEFAULT_OLEANZ_ZSTD_LEVEL: i32 = 4;
/// Default maximum single compressed frame length (`512 MiB`).
pub const DEFAULT_MAX_FRAME_BYTES: u64 = 512 * 1024 * 1024;
/// Default maximum sealed footer index length (`32 MiB`).
pub const DEFAULT_MAX_INDEX_BYTES: u64 = 32 * 1024 * 1024;

/// Hard safety and memory bounds enforced before allocating or decompressing any frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PackLimits {
    pub max_frame_bytes: u64,
    pub max_segment_bytes: u64,
    pub max_group_bytes: u64,
    pub max_index_bytes: u64,
    pub max_window_log: u32,
}

impl Default for PackLimits {
    fn default() -> Self {
        Self {
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            max_segment_bytes: MAX_FILE_LEN,
            max_group_bytes: MAX_GROUP_RAW_LEN,
            max_index_bytes: DEFAULT_MAX_INDEX_BYTES,
            max_window_log: MAX_ZSTD_WINDOW_LOG,
        }
    }
}

impl PackLimits {
    pub(super) fn bounded(self) -> Self {
        Self {
            max_frame_bytes: self.max_frame_bytes.min(DEFAULT_MAX_FRAME_BYTES),
            max_index_bytes: self.max_index_bytes.min(DEFAULT_MAX_INDEX_BYTES),
            max_segment_bytes: self
                .max_segment_bytes
                .min(MAX_FILE_LEN)
                .min(self.max_group_bytes),
            max_group_bytes: self.max_group_bytes.min(MAX_GROUP_RAW_LEN),
            max_window_log: self.max_window_log.min(MAX_ZSTD_WINDOW_LOG),
        }
    }

    /// Tighter compressed-frame limit for low-RAM machines.
    pub fn constrained_edge() -> Self {
        Self {
            max_frame_bytes: 128 * 1024 * 1024,
            max_segment_bytes: 256 * 1024 * 1024,
            max_group_bytes: 256 * 1024 * 1024,
            max_index_bytes: DEFAULT_MAX_INDEX_BYTES,
            max_window_log: MAX_ZSTD_WINDOW_LOG,
        }
    }

    pub(super) fn decode_limits(self) -> DecodeLimits {
        DecodeLimits {
            max_segment_bytes: self.max_segment_bytes,
            max_group_bytes: self.max_group_bytes,
            max_window_log: self.max_window_log,
        }
    }
}
