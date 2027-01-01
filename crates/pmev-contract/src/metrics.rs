//! Optional observations only. Never part of a signed receipt or verdict.
use crate::edge_v2::MAX_EDGE_TIMEOUT_SECS;
use serde::{Deserialize, Serialize};

/// Advisory header on the final submission only. Older centers ignore it.
pub const COMPILE_HEADER: &str = "x-pmev-compile";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompileStop {
    MemoryLimit,
    Interrupted,
    Other,
}

/// Observed in the target sandbox, not the dependency build or certificate upload.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompileSample {
    pub wall_ms: u64,
    pub peak_bytes: u64,
    pub limit_bytes: u64,
    pub stop: CompileStop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MemorySignal {
    MemoryLimit,
    OomNearLimit,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StatusMetrics {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub queue_wait_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compile_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peak_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_signal: Option<MemorySignal>,
}

/// Retain integer bytes in storage. Convert only on the Host wire, where
/// fractional MiB prevent a peak just below 95% rounding up to a warning.
pub(crate) fn serialize_metrics<S: serde::Serializer>(
    metrics: &Option<StatusMetrics>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeMap;
    let Some(metrics) = metrics else {
        return serializer.serialize_none();
    };
    let mut map = serializer.serialize_map(None)?;
    if let Some(ms) = metrics.queue_wait_ms {
        map.serialize_entry("queue_wait_ms", &ms)?;
    }
    if let Some(ms) = metrics.compile_ms {
        map.serialize_entry("compile_ms", &ms)?;
    }
    if let Some(bytes) = metrics.peak_bytes {
        map.serialize_entry("peak_rss_mb", &(bytes as f64 / 1048576.0))?;
    }
    if let Some(bytes) = metrics.limit_bytes {
        map.serialize_entry("memory_limit_mb", &(bytes as f64 / 1048576.0))?;
    }
    if let Some(signal) = metrics.memory_signal {
        map.serialize_entry("memory_signal", &signal)?;
    }
    map.end()
}

impl CompileSample {
    /// Ignore malformed, unreasonable or unavailable telemetry. Never reject
    /// a verdict over it or count it as evidence about the proof.
    pub fn from_header(bytes: &[u8], elapsed_ms: u64) -> Option<StatusMetrics> {
        if bytes.len() > 192 {
            return None;
        }
        let sample: Self = serde_json::from_slice(bytes).ok()?;
        const MAX_BYTES: u64 = 4 << 40;
        if sample.wall_ms > elapsed_ms.min(u64::from(MAX_EDGE_TIMEOUT_SECS) * 1000)
            || sample.peak_bytes > MAX_BYTES
            || sample.limit_bytes > MAX_BYTES
        {
            return None;
        }
        // Compare before converting to MiB. High usage alone is not a fault.
        let near = sample.limit_bytes > 0 && sample.peak_bytes * 100 >= sample.limit_bytes * 95;
        Some(StatusMetrics {
            queue_wait_ms: None,
            compile_ms: Some(sample.wall_ms),
            peak_bytes: (sample.peak_bytes > 0).then_some(sample.peak_bytes),
            limit_bytes: (sample.limit_bytes > 0).then_some(sample.limit_bytes),
            memory_signal: match sample.stop {
                CompileStop::MemoryLimit => Some(MemorySignal::MemoryLimit),
                CompileStop::Interrupted if near => Some(MemorySignal::OomNearLimit),
                _ => None,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn measured_limits_are_classified_in_bytes_before_rounding() {
        let read = |stop, peak_bytes, limit_bytes| {
            let sample = CompileSample {
                wall_ms: 72,
                peak_bytes,
                limit_bytes,
                stop,
            };
            let bytes = serde_json::to_vec(&sample).unwrap();
            assert!(CompileSample::from_header(&bytes, 71).is_none());
            CompileSample::from_header(&bytes, 80)
        };
        use CompileStop::*;
        let boundary = read(Interrupted, 95, 100).unwrap();
        assert_eq!(boundary.compile_ms, Some(72));
        assert_eq!(boundary.memory_signal, Some(MemorySignal::OomNearLimit));
        assert_eq!(read(Interrupted, 94, 100).unwrap().memory_signal, None);
        assert_eq!(read(Interrupted, 99, 0).unwrap().memory_signal, None);
        assert_eq!(read(Other, 99, 100).unwrap().memory_signal, None);
        assert_eq!(
            read(MemoryLimit, 0, 0).unwrap().memory_signal,
            Some(MemorySignal::MemoryLimit)
        );
        assert!(read(Other, u64::MAX, 100).is_none());
        assert!(CompileSample::from_header(b"?", 100).is_none());
        assert!(CompileSample::from_header(&[b' '; 193], 100).is_none());
    }
}
