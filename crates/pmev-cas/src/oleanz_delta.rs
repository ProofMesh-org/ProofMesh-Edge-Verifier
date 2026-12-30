//! Strict 1-Hop (`v_{prev} -> v_{curr}`) shift-invariant `OleanZ S11` Base-Bump Delta (`PMD1\x01`).
//!
//! "v1" refers to a previous standalone generation, independent of .ltoc version.
//! These codec APIs verify consistency. The distribution layer additionally
//! binds both identities to signed metadata and verifies the target Bao span.
use crate::inflight_gate::InflightRawGate;
use blake3::Hash;
use std::io::{self, Write};

use crate::oleanz::{
    decode_s11_raw_streams, encode_s11_raw_streams, unpack_pmoz_streams, DecodeLimits, OleanzError,
    TransformMode, MAX_GROUP_SEGS, MAX_ZSTD_WINDOW_LOG, NUM_STREAMS,
};
use crate::oleanz_appendpack::{
    AppendPackError, DecodedGroup, DecodedMember, FrameCodec, GroupKind, GroupMemberInput,
    OleanzAppendPack,
};
use crate::packfile::{FileKind, MAX_FILE_LEN, MAX_GROUP_RAW_LEN};

/// 4-byte wire magic for ProofMesh 1-hop `OleanZ S11` delta frames (`PMD1`).
pub const PMD1_MAGIC: [u8; 4] = *b"PMD1";
/// Wire format version.
pub const PMD1_VERSION: u8 = 1;
/// Hard invariant: only single-hop (`v_{prev} -> v_{curr}`) deltas are permitted.
pub const REQUIRED_HOP_COUNT: u8 = 1;

const FLAG_TARGET_HAS_EXCEPTIONS: u8 = 1 << 0;
const FLAGS_KNOWN_MASK: u8 = FLAG_TARGET_HAS_EXCEPTIONS;
const VALID_PATCH_MASK_BITS: u32 = (1u32 << NUM_STREAMS) - 1;

/// Trained zstd dictionary magic (little-endian `0xEC30A437`); raw reference streams
/// accidentally starting with these 4 bytes skip dictionary mode to avoid parser ambiguity.
const ZSTD_TRAINED_DICT_MAGIC: [u8; 4] = [0x37, 0xA4, 0x30, 0xEC];
const DELTA_GROUP_DIGEST_DOMAIN: &[u8] = b"pmev.oleanz_delta.group.v1";

type Member = (FileKind, u64, Hash);

fn check_order(meta: &[Member]) -> Result<()> {
    let family = match meta.first() {
        Some((FileKind::Olean, ..)) => GroupKind::Olean,
        _ => GroupKind::Ir,
    };
    crate::oleanz_appendpack::check_members(family, meta)?;
    Ok(())
}

const STREAM_BUDGET_SLACK: u64 = 4 * 1024 * 1024;
/// Maximum raw reference stream size passed as a zstd dictionary (matches `windowLog = 24`).
pub const DEFAULT_MAX_STREAM_DICT_BYTES: usize = 16 * 1024 * 1024;
/// Default zstd compression level for 1-hop `C2-S11` delta streams.
pub const DEFAULT_DELTA_ZSTD_LEVEL: i32 = 4;

/// Reason why a 1-hop delta could not be applied locally and should fall back to fetching
/// a standalone `OleanzAppendPack` group frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FallbackReason {
    /// Local `v1` pack does not contain the requested `(module, group_kind)`.
    BaseMissing,
    /// Local `v1` group exists, but its canonical `BLAKE3` digest does not match `base_group_blake3`.
    BaseDigestMismatch,
    /// Local `v1` group is stored as `S4` or `RawFallbackGroup` rather than `OleanzS11`.
    BaseNotS11,
}

/// Hard safety and memory bounds enforced BEFORE allocating or decompressing any delta frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeltaLimits {
    pub max_segment_bytes: u64,
    pub max_group_bytes: u64,
    pub max_window_log: u32,
    pub max_stream_dict_bytes: usize,
}

impl Default for DeltaLimits {
    fn default() -> Self {
        Self {
            max_segment_bytes: MAX_FILE_LEN,
            max_group_bytes: MAX_GROUP_RAW_LEN,
            max_window_log: MAX_ZSTD_WINDOW_LOG,
            max_stream_dict_bytes: DEFAULT_MAX_STREAM_DICT_BYTES,
        }
    }
}

impl DeltaLimits {
    fn bounded(self) -> Self {
        Self {
            max_segment_bytes: self.max_segment_bytes.min(MAX_FILE_LEN),
            max_group_bytes: self.max_group_bytes.min(MAX_GROUP_RAW_LEN),
            max_window_log: self.max_window_log.min(MAX_ZSTD_WINDOW_LOG),
            max_stream_dict_bytes: self
                .max_stream_dict_bytes
                .min(DEFAULT_MAX_STREAM_DICT_BYTES),
        }
    }

    /// Default limits for low-RAM volunteer edge nodes (`256 MiB` group cap, `16 MiB` window).
    pub fn constrained_edge() -> Self {
        Self {
            max_segment_bytes: 256 * 1024 * 1024,
            max_group_bytes: 256 * 1024 * 1024,
            max_window_log: MAX_ZSTD_WINDOW_LOG,
            max_stream_dict_bytes: DEFAULT_MAX_STREAM_DICT_BYTES,
        }
    }

    fn decode_limits(self) -> DecodeLimits {
        DecodeLimits {
            max_segment_bytes: self.max_segment_bytes,
            max_group_bytes: self.max_group_bytes,
            max_window_log: self.max_window_log,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum DeltaError {
    #[error("invalid PMD1 delta magic")]
    InvalidMagic,
    #[error("unsupported PMD1 delta version {0}")]
    UnsupportedVersion(u8),
    #[error("multi-hop delta disallowed: hop_count={0} (strictly 1-hop only)")]
    MultiHopDisallowed(u8),
    #[error("invalid PMD1 flags 0x{0:02x}")]
    InvalidFlags(u8),
    #[error("invalid patched_mask 0x{0:08x} (bits above stream 25 set)")]
    InvalidPatchMask(u32),
    #[error("invalid segment count {0} (must be 1..={MAX_GROUP_SEGS})")]
    InvalidSegmentCount(usize),
    #[error("invalid FileKind tag {0}")]
    InvalidFileKind(u8),
    #[error("duplicate FileKind in group")]
    DuplicateFileKind,
    #[error("segment length {len} invalid or exceeds limit {limit}")]
    SegmentTooLarge { len: u64, limit: u64 },
    #[error("group raw length {len} exceeds limit {limit}")]
    GroupTooLarge { len: u64, limit: u64 },
    #[error("declared stream total {declared} exceeds budget {budget}")]
    StreamBudgetExceeded { declared: u64, budget: u64 },
    #[error("decompression bomb on delta stream {stream} (exceeded declared {declared} bytes)")]
    DecompressionBomb { stream: usize, declared: u64 },
    #[error("delta stream {stream} length mismatch: expected {expected}, got {actual}")]
    StreamLengthMismatch {
        stream: usize,
        expected: usize,
        actual: usize,
    },
    #[error("corrupt delta header or stream table: {0}")]
    Corrupt(&'static str),
    #[error("unexpected EOF reading {0}")]
    Truncated(&'static str),
    #[error("{0} trailing bytes after PMD1 frame")]
    TrailingBytes(usize),
    #[error("base miss ({reason:?}): expected base {expected_base}; fall back to standalone pack")]
    DeltaMissFallback {
        expected_base: Hash,
        actual_base: Option<Hash>,
        reason: FallbackReason,
    },
    #[error("reconstructed target BLAKE3 digest mismatch")]
    HashMismatch,
    #[error("oleanz error: {0}")]
    Oleanz(#[from] OleanzError),
    #[error("appendpack error: {0}")]
    AppendPack(#[from] AppendPackError),
    #[error("zstd error: {0}")]
    Zstd(io::Error),
}

pub type Result<T> = std::result::Result<T, DeltaError>;

/// Parsed metadata header of a `PMD1\x01` 1-hop delta frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeltaHeader {
    pub hop_count: u8,
    pub target_has_exceptions: bool,
    pub base_group_blake3: Hash,
    pub target_group_blake3: Hash,
    pub patched_mask: u32,
    pub target_members: Vec<(FileKind, u64, Hash)>,
    pub target_total_raw: u64,
}

/// Telemetry returned by 1-hop delta encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeltaEncodeStats {
    pub delta_bytes: usize,
    pub target_raw_bytes: u64,
    pub patched_streams: u32,
    pub base_group_blake3: Hash,
    pub target_group_blake3: Hash,
}

// ---------------------------------------------------------------- Internal Helpers

fn file_kind_to_u8(kind: FileKind) -> u8 {
    match kind {
        FileKind::Olean => 0,
        FileKind::OleanServer => 1,
        FileKind::OleanPrivate => 2,
        FileKind::Ir => 3,
        FileKind::IrSig => 4,
    }
}

fn file_kind_from_u8(tag: u8) -> Result<FileKind> {
    match tag {
        0 => Ok(FileKind::Olean),
        1 => Ok(FileKind::OleanServer),
        2 => Ok(FileKind::OleanPrivate),
        3 => Ok(FileKind::Ir),
        4 => Ok(FileKind::IrSig),
        other => Err(DeltaError::InvalidFileKind(other)),
    }
}

/// Canonical group digest over ordered `(FileKind, raw_len, member_blake3)` tuples.
pub fn compute_delta_group_digest(members: &[(FileKind, u64, Hash)]) -> Hash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DELTA_GROUP_DIGEST_DOMAIN);
    hasher.update(&[members.len() as u8]);
    for &(fk, len, h) in members {
        hasher.update(&[file_kind_to_u8(fk)]);
        hasher.update(&len.to_le_bytes());
        hasher.update(h.as_bytes());
    }
    hasher.finalize()
}

/// Compute canonical group digest directly from [`GroupMemberInput`] slices.
pub fn compute_delta_group_digest_from_inputs(members: &[GroupMemberInput<'_>]) -> Hash {
    let meta: Vec<(FileKind, u64, Hash)> = members
        .iter()
        .map(|m| (m.file_kind, m.bytes.len() as u64, blake3::hash(m.bytes)))
        .collect();
    compute_delta_group_digest(&meta)
}

fn is_eligible_raw_dict(base_stream: &[u8], max_dict_bytes: usize) -> bool {
    !base_stream.is_empty()
        && base_stream.len() <= max_dict_bytes
        && !base_stream.starts_with(&ZSTD_TRAINED_DICT_MAGIC)
}

fn compress_stream_solo(raw: &[u8], zstd_level: i32, window_log: u32) -> Result<Vec<u8>> {
    let mut enc =
        zstd::stream::write::Encoder::new(Vec::new(), zstd_level).map_err(DeltaError::Zstd)?;
    enc.window_log(window_log).map_err(DeltaError::Zstd)?;
    enc.write_all(raw).map_err(DeltaError::Zstd)?;
    enc.finish().map_err(DeltaError::Zstd)
}

fn compress_stream_patched(
    base_dict: &[u8],
    raw: &[u8],
    zstd_level: i32,
    window_log: u32,
) -> Result<Vec<u8>> {
    let mut enc = zstd::stream::write::Encoder::with_dictionary(Vec::new(), zstd_level, base_dict)
        .map_err(DeltaError::Zstd)?;
    enc.long_distance_matching(true).map_err(DeltaError::Zstd)?;
    enc.window_log(window_log).map_err(DeltaError::Zstd)?;
    enc.write_all(raw).map_err(DeltaError::Zstd)?;
    enc.finish().map_err(DeltaError::Zstd)
}

fn decompress_stream_bounded(
    comp: &[u8],
    base_dict: Option<&[u8]>,
    expected_len: usize,
    stream_idx: usize,
    max_window_log: u32,
) -> Result<Vec<u8>> {
    if comp.get(4).is_none_or(|flags| flags & 0x1b != 0) {
        return Err(DeltaError::Corrupt("invalid zstd flags or dictionary id"));
    }
    let dict = base_dict
        .map(zstd::dict::DecoderDictionary::try_copy)
        .transpose()
        .map_err(DeltaError::Zstd)?;
    let buf = crate::oleanz::decode_zstd_frame(comp, expected_len, max_window_log, dict.as_ref())
        .map_err(DeltaError::Zstd)?;
    if buf.len() > expected_len {
        return Err(DeltaError::DecompressionBomb {
            stream: stream_idx,
            declared: expected_len as u64,
        });
    }
    if buf.len() != expected_len {
        return Err(DeltaError::StreamLengthMismatch {
            stream: stream_idx,
            expected: expected_len,
            actual: buf.len(),
        });
    }
    Ok(buf)
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize, what: &'static str) -> Result<&'a [u8]> {
        let (head, rest) = self
            .0
            .split_at_checked(len)
            .ok_or(DeltaError::Truncated(what))?;
        self.0 = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self, what: &'static str) -> Result<[u8; N]> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N, what)?);
        Ok(out)
    }

    fn u8(&mut self, what: &'static str) -> Result<u8> {
        Ok(self.array::<1>(what)?[0])
    }

    fn u32(&mut self, what: &'static str) -> Result<u32> {
        Ok(u32::from_le_bytes(self.array(what)?))
    }

    fn u64(&mut self, what: &'static str) -> Result<u64> {
        Ok(u64::from_le_bytes(self.array(what)?))
    }

    fn remaining(&self) -> usize {
        self.0.len()
    }
}

struct ParsedDelta<'a> {
    header: DeltaHeader,
    seg_lens_usize: Vec<usize>,
    table: [(usize, usize); NUM_STREAMS],
    stream_bodies: &'a [u8],
}

fn parse_delta_frame<'a>(frame: &'a [u8], limits: DeltaLimits) -> Result<ParsedDelta<'a>> {
    let limits = limits.bounded();
    if frame.len() as u64 > crate::packfile::MAX_LCAS_LEN {
        return Err(DeltaError::Corrupt("oversized PMD1 frame"));
    }
    let mut r = Reader(frame);
    if r.array::<4>("magic")? != PMD1_MAGIC {
        return Err(DeltaError::InvalidMagic);
    }
    let version = r.u8("version")?;
    if version != PMD1_VERSION {
        return Err(DeltaError::UnsupportedVersion(version));
    }
    let hop_count = r.u8("hop_count")?;
    if hop_count != REQUIRED_HOP_COUNT {
        return Err(DeltaError::MultiHopDisallowed(hop_count));
    }
    let flags = r.u8("flags")?;
    if flags & !FLAGS_KNOWN_MASK != 0 {
        return Err(DeltaError::InvalidFlags(flags));
    }
    let target_has_exceptions = (flags & FLAG_TARGET_HAS_EXCEPTIONS) != 0;
    let n_segs = usize::from(r.u8("n_target_segs")?);
    if n_segs == 0 || n_segs > MAX_GROUP_SEGS {
        return Err(DeltaError::InvalidSegmentCount(n_segs));
    }
    let base_group_blake3 = Hash::from_bytes(r.array::<32>("base_group_blake3")?);
    let target_group_blake3 = Hash::from_bytes(r.array::<32>("target_group_blake3")?);
    let patched_mask = r.u32("patched_mask")?;
    if patched_mask & !VALID_PATCH_MASK_BITS != 0 {
        return Err(DeltaError::InvalidPatchMask(patched_mask));
    }

    let mut target_members = Vec::with_capacity(n_segs);
    let mut seg_lens_usize = Vec::with_capacity(n_segs);
    let mut total_raw = 0u64;
    for _ in 0..n_segs {
        let fk = file_kind_from_u8(r.u8("member.file_kind")?)?;
        if target_members
            .iter()
            .any(|&(existing, _, _)| existing == fk)
        {
            return Err(DeltaError::DuplicateFileKind);
        }
        let raw_len = r.u64("member.raw_len")?;
        if raw_len == 0 || raw_len & 7 != 0 || raw_len > limits.max_segment_bytes {
            return Err(DeltaError::SegmentTooLarge {
                len: raw_len,
                limit: limits.max_segment_bytes,
            });
        }
        total_raw = total_raw
            .checked_add(raw_len)
            .ok_or(DeltaError::GroupTooLarge {
                len: u64::MAX,
                limit: limits.max_group_bytes,
            })?;
        if total_raw > limits.max_group_bytes {
            return Err(DeltaError::GroupTooLarge {
                len: total_raw,
                limit: limits.max_group_bytes,
            });
        }
        let len_usize = usize::try_from(raw_len).map_err(|_| DeltaError::SegmentTooLarge {
            len: raw_len,
            limit: usize::MAX as u64,
        })?;
        let hash = Hash::from_bytes(r.array::<32>("member.blake3")?);
        target_members.push((fk, raw_len, hash));
        seg_lens_usize.push(len_usize);
    }

    check_order(&target_members)?;
    if compute_delta_group_digest(&target_members) != target_group_blake3 {
        return Err(DeltaError::HashMismatch);
    }
    // Stream expansion budget matches `oleanz::unpack_pmoz_streams` (`2 * raw + 4 MiB`).
    let stream_budget = total_raw
        .saturating_mul(2)
        .saturating_add(STREAM_BUDGET_SLACK);
    let mut table = [(0usize, 0usize); NUM_STREAMS];
    let mut total_cl = 0usize;
    let mut total_ol = 0u64;
    for (k, slot) in table.iter_mut().enumerate() {
        let cl = usize::try_from(r.u32("stream.cl")?)
            .map_err(|_| DeltaError::Corrupt("stream cl > usize"))?;
        let ol = usize::try_from(r.u32("stream.ol")?)
            .map_err(|_| DeltaError::Corrupt("stream ol > usize"))?;
        let is_patched = ((patched_mask >> k) & 1) != 0;
        if ol == 0 {
            if cl != 0 || is_patched {
                return Err(DeltaError::Corrupt(
                    "empty stream must have cl=0 and patched_mask bit=0",
                ));
            }
        } else if cl == 0 {
            return Err(DeltaError::Corrupt("non-empty stream has cl=0"));
        }
        total_cl = total_cl
            .checked_add(cl)
            .ok_or(DeltaError::Corrupt("stream cl sum overflow"))?;
        total_ol = total_ol
            .checked_add(ol as u64)
            .ok_or(DeltaError::StreamBudgetExceeded {
                declared: u64::MAX,
                budget: stream_budget,
            })?;
        if total_ol > stream_budget {
            return Err(DeltaError::StreamBudgetExceeded {
                declared: total_ol,
                budget: stream_budget,
            });
        }
        *slot = (cl, ol);
    }

    if total_cl != r.remaining() {
        return if total_cl > r.remaining() {
            Err(DeltaError::Truncated("stream_bodies"))
        } else {
            Err(DeltaError::TrailingBytes(r.remaining() - total_cl))
        };
    }

    Ok(ParsedDelta {
        header: DeltaHeader {
            hop_count,
            target_has_exceptions,
            base_group_blake3,
            target_group_blake3,
            patched_mask,
            target_members,
            target_total_raw: total_raw,
        },
        seg_lens_usize,
        table,
        stream_bodies: r.0,
    })
}

/// Inspect a `PMD1\x01` delta header without allocating or decompressing stream payloads.
pub fn inspect_delta_header(frame: &[u8], limits: DeltaLimits) -> Result<DeltaHeader> {
    Ok(parse_delta_frame(frame, limits)?.header)
}

fn validate_member_inputs(
    members: &[GroupMemberInput<'_>],
    limits: DeltaLimits,
) -> Result<(Vec<Member>, u64)> {
    let limits = limits.bounded();
    if members.is_empty() || members.len() > MAX_GROUP_SEGS {
        return Err(DeltaError::InvalidSegmentCount(members.len()));
    }
    let mut meta = Vec::with_capacity(members.len());
    let mut total_raw = 0u64;
    for m in members {
        if meta.iter().any(|&(fk, _, _)| fk == m.file_kind) {
            return Err(DeltaError::DuplicateFileKind);
        }
        let len = m.bytes.len() as u64;
        if len == 0 || len & 7 != 0 || len > limits.max_segment_bytes {
            return Err(DeltaError::SegmentTooLarge {
                len,
                limit: limits.max_segment_bytes,
            });
        }
        total_raw = total_raw
            .checked_add(len)
            .ok_or(DeltaError::GroupTooLarge {
                len: u64::MAX,
                limit: limits.max_group_bytes,
            })?;
        if total_raw > limits.max_group_bytes {
            return Err(DeltaError::GroupTooLarge {
                len: total_raw,
                limit: limits.max_group_bytes,
            });
        }
        meta.push((m.file_kind, len, blake3::hash(m.bytes)));
    }
    check_order(&meta)?;
    Ok((meta, total_raw))
}

struct DeltaEncodeTarget<'a> {
    meta: &'a [(FileKind, u64, Hash)],
    total_raw: u64,
    has_exceptions: bool,
    streams: &'a [Vec<u8>; NUM_STREAMS],
}

fn encode_delta_streams(
    base_group_blake3: Hash,
    base_streams: &[Vec<u8>; NUM_STREAMS],
    target: DeltaEncodeTarget<'_>,
    zstd_level: i32,
    limits: DeltaLimits,
) -> Result<(Vec<u8>, DeltaEncodeStats)> {
    let limits = limits.bounded();
    let target_meta = target.meta;
    let target_total_raw = target.total_raw;
    let target_has_exceptions = target.has_exceptions;
    let target_streams = target.streams;
    let target_group_blake3 = compute_delta_group_digest(target_meta);
    let window_log = limits.max_window_log.min(MAX_ZSTD_WINDOW_LOG);

    let mut comp_streams: [Vec<u8>; NUM_STREAMS] = std::array::from_fn(|_| Vec::new());
    let mut patched_mask = 0u32;
    let mut total_body = 0usize;

    for k in 0..NUM_STREAMS {
        let raw = &target_streams[k];
        if raw.is_empty() {
            continue;
        }
        let solo = compress_stream_solo(raw, zstd_level, window_log)?;
        let chosen = if is_eligible_raw_dict(&base_streams[k], limits.max_stream_dict_bytes) {
            let pat = compress_stream_patched(&base_streams[k], raw, zstd_level, window_log)?;
            if pat.len() < solo.len() {
                patched_mask |= 1u32 << k;
                pat
            } else {
                solo
            }
        } else {
            solo
        };
        total_body = total_body.saturating_add(chosen.len());
        comp_streams[k] = chosen;
    }

    let hdr_cap = 4 + 4 + 64 + 4 + target_meta.len() * 41 + NUM_STREAMS * 8;
    if hdr_cap + total_body > crate::packfile::MAX_LCAS_LEN as usize {
        return Err(DeltaError::Corrupt("oversized PMD1 frame"));
    }
    let mut out = crate::oleanz::reserved(hdr_cap + total_body)?;
    out.extend_from_slice(&PMD1_MAGIC);
    out.push(PMD1_VERSION);
    out.push(REQUIRED_HOP_COUNT);
    out.push(if target_has_exceptions {
        FLAG_TARGET_HAS_EXCEPTIONS
    } else {
        0
    });
    out.push(target_meta.len() as u8);
    out.extend_from_slice(base_group_blake3.as_bytes());
    out.extend_from_slice(target_group_blake3.as_bytes());
    out.extend_from_slice(&patched_mask.to_le_bytes());

    for &(fk, raw_len, hash) in target_meta {
        out.push(file_kind_to_u8(fk));
        out.extend_from_slice(&raw_len.to_le_bytes());
        out.extend_from_slice(hash.as_bytes());
    }
    for k in 0..NUM_STREAMS {
        let cl = u32::try_from(comp_streams[k].len())
            .map_err(|_| DeltaError::Corrupt("compressed stream exceeds u32"))?;
        let ol = u32::try_from(target_streams[k].len())
            .map_err(|_| DeltaError::Corrupt("raw stream exceeds u32"))?;
        out.extend_from_slice(&cl.to_le_bytes());
        out.extend_from_slice(&ol.to_le_bytes());
    }
    for c in &comp_streams {
        out.extend_from_slice(c);
    }

    let stats = DeltaEncodeStats {
        delta_bytes: out.len(),
        target_raw_bytes: target_total_raw,
        patched_streams: patched_mask.count_ones(),
        base_group_blake3,
        target_group_blake3,
    };
    Ok((out, stats))
}

/// Encode a strict 1-hop `C2-S11` delta (`v1 -> v2`) from raw `v1` and `v2` module-group slices.
///
/// Returns `Ok(None)` when `v1` or `v2` is rejected by the O(1) structural pre-filter
/// (`(MPZ + SARR) > 50% || raw < 1024`) or is not a valid Lean compacted region; callers
/// should then publish a standalone `OleanzAppendPack` group frame instead.
pub fn encode_delta_from_raw(
    base_members: &[GroupMemberInput<'_>],
    target_members: &[GroupMemberInput<'_>],
    zstd_level: i32,
    limits: DeltaLimits,
) -> Result<Option<(Vec<u8>, DeltaEncodeStats)>> {
    let (base_meta, _) = validate_member_inputs(base_members, limits)?;
    let (target_meta, target_total_raw) = validate_member_inputs(target_members, limits)?;
    let base_slices: Vec<&[u8]> = base_members.iter().map(|m| m.bytes).collect();
    let target_slices: Vec<&[u8]> = target_members.iter().map(|m| m.bytes).collect();

    // Base segments NEVER trigger pre-filter early-abort (Red Line #1); target does.
    let Some((_, base_streams)) = encode_s11_raw_streams(&base_slices, false)? else {
        return Ok(None);
    };
    let Some((target_has_exc, target_streams)) = encode_s11_raw_streams(&target_slices, true)?
    else {
        return Ok(None);
    };
    let base_group_blake3 = compute_delta_group_digest(&base_meta);
    let encoded = encode_delta_streams(
        base_group_blake3,
        &base_streams,
        DeltaEncodeTarget {
            meta: &target_meta,
            total_raw: target_total_raw,
            has_exceptions: target_has_exc,
            streams: &target_streams,
        },
        zstd_level,
        limits,
    )?;
    Ok(Some(encoded))
}

fn verified_streams(
    frame: &[u8],
    members: &[Member],
    limits: DeltaLimits,
) -> Result<crate::oleanz::UnpackedPmozStreams> {
    if frame.starts_with(&PMD1_MAGIC) {
        return Err(DeltaError::MultiHopDisallowed(2));
    }
    check_order(members)?;
    let lengths: Vec<_> = members.iter().map(|m| m.1).collect();
    let unpacked = unpack_pmoz_streams(
        frame,
        Some(TransformMode::S11),
        Some(&lengths),
        limits.decode_limits(),
    )?;
    let raw = decode_s11_raw_streams(
        &unpacked.streams,
        &unpacked.seg_lens,
        unpacked.has_exceptions,
    )?;
    if raw.len() != members.len()
        || raw
            .iter()
            .zip(members)
            .any(|(b, m)| b.len() as u64 != m.1 || blake3::hash(b) != m.2)
    {
        return Err(DeltaError::HashMismatch);
    }
    Ok(unpacked)
}

/// Encode a strict 1-hop C2-S11 delta directly from a cached `v1` `PMOZ\x01`
/// (`OleanZ S11`) frame WITHOUT running `transform::encode(v1)`.
pub fn encode_delta_from_pmoz_v1(
    base_members: &[Member],
    base_pmoz_v1: &[u8],
    target_members: &[GroupMemberInput<'_>],
    zstd_level: i32,
    limits: DeltaLimits,
) -> Result<Option<(Vec<u8>, DeltaEncodeStats)>> {
    let (target_meta, target_total_raw) = validate_member_inputs(target_members, limits)?;
    let target_slices: Vec<&[u8]> = target_members.iter().map(|m| m.bytes).collect();
    let unpacked_v1 = verified_streams(base_pmoz_v1, base_members, limits)?;
    let base_group_blake3 = compute_delta_group_digest(base_members);
    let Some((target_has_exc, target_streams)) = encode_s11_raw_streams(&target_slices, true)?
    else {
        return Ok(None);
    };
    let encoded = encode_delta_streams(
        base_group_blake3,
        &unpacked_v1.streams,
        DeltaEncodeTarget {
            meta: &target_meta,
            total_raw: target_total_raw,
            has_exceptions: target_has_exc,
            streams: &target_streams,
        },
        zstd_level,
        limits,
    )?;
    Ok(Some(encoded))
}

fn apply_delta_with_base_streams(
    parsed: &ParsedDelta<'_>,
    base_streams: [Vec<u8>; NUM_STREAMS],
    limits: DeltaLimits,
) -> Result<Vec<DecodedMember>> {
    let limits = limits.bounded();
    let mut target_streams: [Vec<u8>; NUM_STREAMS] = std::array::from_fn(|_| Vec::new());
    let mut pos = 0usize;

    for (k, &(cl, ol)) in parsed.table.iter().enumerate() {
        if ol == 0 {
            continue;
        }
        let end = pos
            .checked_add(cl)
            .ok_or(DeltaError::Truncated("stream_body_offset"))?;
        let comp = parsed
            .stream_bodies
            .get(pos..end)
            .ok_or(DeltaError::Truncated("stream_body_slice"))?;
        pos = end;

        let is_patched = ((parsed.header.patched_mask >> k) & 1) != 0;
        let dict = if is_patched {
            let bs = &base_streams[k];
            if !is_eligible_raw_dict(bs, limits.max_stream_dict_bytes) {
                return Err(DeltaError::Corrupt(
                    "patched stream references empty, oversized, or magic-colliding base stream",
                ));
            }
            Some(bs.as_slice())
        } else {
            None
        };
        target_streams[k] = decompress_stream_bounded(comp, dict, ol, k, limits.max_window_log)?;
    }
    // Free all 26 `v1` stream buffers BEFORE `decode_s11_raw_streams` allocates `v2` outputs.
    drop(base_streams);

    let raw_segs = decode_s11_raw_streams(
        &target_streams,
        &parsed.seg_lens_usize,
        parsed.header.target_has_exceptions,
    )?;
    drop(target_streams);
    if raw_segs.len() != parsed.header.target_members.len() {
        return Err(DeltaError::InvalidSegmentCount(raw_segs.len()));
    }

    // Mandatory cryptographic verification of EVERY member + whole-group target digest.
    let mut verified_meta = Vec::with_capacity(raw_segs.len());
    let mut out = Vec::with_capacity(raw_segs.len());
    for (&(fk, exp_len, exp_hash), bytes) in parsed.header.target_members.iter().zip(raw_segs) {
        if bytes.len() as u64 != exp_len {
            return Err(DeltaError::Corrupt(
                "decoded target segment length mismatch",
            ));
        }
        let actual = blake3::hash(&bytes);
        if actual != exp_hash {
            return Err(DeltaError::HashMismatch);
        }
        verified_meta.push((fk, exp_len, actual));
        out.push(DecodedMember {
            file_kind: fk,
            bytes,
            hash: actual,
        });
    }
    if compute_delta_group_digest(&verified_meta) != parsed.header.target_group_blake3 {
        return Err(DeltaError::HashMismatch);
    }
    Ok(out)
}

/// Verify a standalone S11 base and use its streams without re-encoding.
pub fn apply_delta_from_pmoz_v1(
    delta_frame: &[u8],
    base_members: &[Member],
    base_pmoz_v1: &[u8],
    limits: DeltaLimits,
) -> Result<Vec<DecodedMember>> {
    let parsed = parse_delta_frame(delta_frame, limits)?;
    if base_pmoz_v1.starts_with(&PMD1_MAGIC) {
        return Err(DeltaError::MultiHopDisallowed(2));
    }
    if base_members.is_empty() || base_pmoz_v1.is_empty() {
        return Err(DeltaError::DeltaMissFallback {
            expected_base: parsed.header.base_group_blake3,
            actual_base: None,
            reason: FallbackReason::BaseMissing,
        });
    }
    check_order(base_members)?;
    let actual_base_group_blake3 = compute_delta_group_digest(base_members);
    if actual_base_group_blake3 != parsed.header.base_group_blake3 {
        return Err(DeltaError::DeltaMissFallback {
            expected_base: parsed.header.base_group_blake3,
            actual_base: Some(actual_base_group_blake3),
            reason: FallbackReason::BaseDigestMismatch,
        });
    }
    let unpacked_v1 = verified_streams(base_pmoz_v1, base_members, limits).map_err(|err| {
        if matches!(err, DeltaError::Oleanz(OleanzError::Allocation)) {
            return err;
        }
        DeltaError::DeltaMissFallback {
            expected_base: parsed.header.base_group_blake3,
            actual_base: None,
            reason: match err {
                DeltaError::Oleanz(OleanzError::ModeMismatch { .. }) => FallbackReason::BaseNotS11,
                _ => FallbackReason::BaseDigestMismatch,
            },
        }
    })?;
    apply_delta_with_base_streams(&parsed, unpacked_v1.streams, limits)
}

/// Apply a 1-hop `C2-S11` delta when `v1` is held as raw uncompressed slices in hot CAS.
pub fn apply_delta_from_raw_v1(
    delta_frame: &[u8],
    base_members: &[GroupMemberInput<'_>],
    limits: DeltaLimits,
) -> Result<Vec<DecodedMember>> {
    let parsed = parse_delta_frame(delta_frame, limits)?;
    if base_members.is_empty() {
        return Err(DeltaError::DeltaMissFallback {
            expected_base: parsed.header.base_group_blake3,
            actual_base: None,
            reason: FallbackReason::BaseMissing,
        });
    }
    let (base_meta, _) = validate_member_inputs(base_members, limits)?;
    let actual_base = compute_delta_group_digest(&base_meta);
    if actual_base != parsed.header.base_group_blake3 {
        return Err(DeltaError::DeltaMissFallback {
            expected_base: parsed.header.base_group_blake3,
            actual_base: Some(actual_base),
            reason: FallbackReason::BaseDigestMismatch,
        });
    }
    let base_slices: Vec<&[u8]> = base_members.iter().map(|m| m.bytes).collect();
    let Some((_, base_streams)) = encode_s11_raw_streams(&base_slices, false)? else {
        return Err(DeltaError::DeltaMissFallback {
            expected_base: parsed.header.base_group_blake3,
            actual_base: Some(actual_base),
            reason: FallbackReason::BaseNotS11,
        });
    };
    apply_delta_with_base_streams(&parsed, base_streams, limits)
}

/// Read just one standalone base from an AppendPack under shared admission.
pub fn apply_delta_from_appendpack(
    delta_frame: &[u8],
    v1_pack: &OleanzAppendPack,
    module: &str,
    group_kind: GroupKind,
    limits: DeltaLimits,
    gate: &InflightRawGate,
) -> Result<DecodedGroup> {
    let pack_limits = v1_pack.limits();
    let limits = DeltaLimits {
        max_group_bytes: limits.max_group_bytes.min(pack_limits.max_group_bytes),
        max_segment_bytes: limits.max_segment_bytes.min(pack_limits.max_segment_bytes),
        max_window_log: limits.max_window_log.min(pack_limits.max_window_log),
        ..limits
    };
    let header = inspect_delta_header(delta_frame, limits)?;
    crate::oleanz_appendpack::check_members(group_kind, &header.target_members)?;
    let miss = |reason| DeltaError::DeltaMissFallback {
        reason,
        expected_base: header.base_group_blake3,
        actual_base: None,
    };
    let (base, _permit) = match v1_pack.read_group_pmoz_bytes(
        module,
        group_kind,
        gate,
        header.target_total_raw,
        delta_frame.len() as u64,
    ) {
        Ok(pair) => pair,
        Err(AppendPackError::GroupNotFound { .. }) => {
            return Err(miss(FallbackReason::BaseMissing))
        }
        Err(AppendPackError::CrcMismatch { .. } | AppendPackError::HashMismatch) => {
            return Err(miss(FallbackReason::BaseDigestMismatch))
        }
        Err(err) => return Err(err.into()),
    };
    if base.frame.is_empty() {
        return Err(miss(FallbackReason::BaseNotS11));
    }
    let members = apply_delta_from_pmoz_v1(delta_frame, &base.members, &base.frame, limits)?;
    Ok(DecodedGroup {
        module: module.to_owned(),
        group_kind,
        codec: FrameCodec::OleanzS11,
        members,
        disk_bytes_read: base.disk_bytes,
        raw_bytes: header.target_total_raw,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oleanz::compress_group;
    use crate::oleanz_appendpack::PackLimits;
    use tempfile::tempdir;

    /// Build a synthetic Lean 4 v2 `.olean` with `n_ctors` linked constructor nodes.
    /// When `insert_extra_at_start` is true, inserts 3 extra constructor nodes right at the
    /// start — shifting EVERY subsequent shared object ID (exact stress test for S11 shift invariance!).
    fn make_shifted_olean(
        base_addr: u64,
        n_ctors: usize,
        insert_extra_at_start: bool,
        sarr_bytes: usize,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"olean\x02\x01");
        out.resize(80, 0);
        out.extend_from_slice(&base_addr.to_le_bytes());
        out.extend_from_slice(&0u64.to_le_bytes());

        let mut prev_addr = 1u64;
        let push_node = |out: &mut Vec<u8>, salt: u64, prev: &mut u64| {
            let at = out.len();
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&32u16.to_le_bytes());
            out.push(2);
            out.push(5);
            out.extend_from_slice(&(*prev).to_le_bytes());
            out.extend_from_slice(&(((salt & 7) << 1) | 1).to_le_bytes());
            out.extend_from_slice(&(salt.wrapping_mul(0x9e37_79b9)).to_le_bytes());
            *prev = base_addr + at as u64;
        };

        if insert_extra_at_start {
            for e in 0..3u64 {
                push_node(&mut out, 999_000 + e, &mut prev_addr);
            }
        }
        for i in 0..n_ctors {
            push_node(&mut out, i as u64, &mut prev_addr);
        }
        if sarr_bytes > 0 {
            let at = out.len();
            out.extend_from_slice(&[0, 0, 0, 0, 1, 0, 1, 248]);
            out.extend_from_slice(&(sarr_bytes as u64).to_le_bytes());
            out.extend_from_slice(&(sarr_bytes as u64).to_le_bytes());
            for j in 0..sarr_bytes {
                out.push(((j.wrapping_mul(131) ^ (j >> 5)) & 0xff) as u8);
            }
            while out.len() & 7 != 0 {
                out.push(0);
            }
            prev_addr = base_addr + at as u64;
        }
        out[88..96].copy_from_slice(&prev_addr.to_le_bytes());
        out
    }

    #[test]
    fn delta_s11_1hop_roundtrip_beats_standalone_and_zero_reencode_from_appendpack() {
        let base_a = 0x10_0000_0000u64;
        let base_b = 0x10_0200_0000u64;
        let v1_olean = make_shifted_olean(base_a, 2400, false, 0);
        let v1_priv = make_shifted_olean(base_b, 1800, false, 0);
        // Edit at START of BOTH segments (shifts all offsets & shared IDs!)
        let v2_olean = make_shifted_olean(base_a, 2400, true, 0);
        let v2_priv = make_shifted_olean(base_b, 1800, true, 0);

        let v1_in = [
            GroupMemberInput {
                file_kind: FileKind::Olean,
                bytes: &v1_olean,
            },
            GroupMemberInput {
                file_kind: FileKind::OleanServer,
                bytes: &v1_priv,
            },
        ];
        let v2_in = [
            GroupMemberInput {
                file_kind: FileKind::Olean,
                bytes: &v2_olean,
            },
            GroupMemberInput {
                file_kind: FileKind::OleanServer,
                bytes: &v2_priv,
            },
        ];

        let (delta, stats) = encode_delta_from_raw(
            &v1_in,
            &v2_in,
            DEFAULT_DELTA_ZSTD_LEVEL,
            DeltaLimits::default(),
        )
        .unwrap()
        .expect("valid S11 delta");
        let standalone = compress_group(
            &[&v2_olean, &v2_priv],
            &[],
            TransformMode::S11,
            DEFAULT_DELTA_ZSTD_LEVEL,
            true,
        )
        .unwrap()
        .unwrap();
        assert!(
            stats.delta_bytes < standalone.len(),
            "1-hop S11 delta ({}) must shrink vs standalone S11 ({})",
            stats.delta_bytes,
            standalone.len()
        );
        assert!(stats.patched_streams > 0);

        // Store v1 in OleanzAppendPack (OleanzS11) and apply delta with zero re-encode of v1!
        let dir = tempdir().unwrap();
        let pack_path = dir.path().join("base_v1.pmap");
        let v1_pack = OleanzAppendPack::create(&pack_path, PackLimits::default()).unwrap();
        v1_pack
            .append_module_group(
                "Mathlib.Delta.Mod0",
                GroupKind::Olean,
                &v1_in,
                TransformMode::S11,
                DEFAULT_DELTA_ZSTD_LEVEL,
            )
            .unwrap();
        v1_pack.seal_index().unwrap();

        let ro_v1 = OleanzAppendPack::open_readonly(&pack_path, PackLimits::default()).unwrap();
        let gate = InflightRawGate::default_gate();
        let decoded = apply_delta_from_appendpack(
            &delta,
            &ro_v1,
            "Mathlib.Delta.Mod0",
            GroupKind::Olean,
            DeltaLimits::default(),
            &gate,
        )
        .unwrap();
        assert_eq!(decoded.members.len(), 2);
        assert_eq!(decoded.members[0].bytes, v2_olean);
        assert_eq!(decoded.members[1].bytes, v2_priv);
        assert_eq!(gate.inflight_bytes(), 0);
    }

    #[test]
    fn delta_apply_from_raw_v1_roundtrip_bit_exact() {
        let v1 = make_shifted_olean(0x12_0000_0000, 1200, false, 0);
        let v2 = make_shifted_olean(0x12_0000_0000, 1200, true, 0);
        let v1_in = [GroupMemberInput {
            file_kind: FileKind::Olean,
            bytes: &v1,
        }];
        let v2_in = [GroupMemberInput {
            file_kind: FileKind::Olean,
            bytes: &v2,
        }];
        let (delta, _) = encode_delta_from_raw(
            &v1_in,
            &v2_in,
            DEFAULT_DELTA_ZSTD_LEVEL,
            DeltaLimits::default(),
        )
        .unwrap()
        .unwrap();
        let out = apply_delta_from_raw_v1(&delta, &v1_in, DeltaLimits::default()).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].bytes, v2);
        assert_eq!(out[0].hash, blake3::hash(&v2));
    }

    #[test]
    fn dictionary_and_plain_streams_require_exactly_one_window_bounded_frame() {
        let dict = b"previous bytes of the same column";
        for reference in [Some(&dict[..]), None] {
            let compress = |window| match reference {
                Some(d) => compress_stream_patched(d, dict, 4, window).unwrap(),
                None => compress_stream_solo(dict, 4, window).unwrap(),
            };
            let decode =
                |data: &[u8]| decompress_stream_bounded(data, reference, dict.len(), 0, 31);
            let valid = compress(24);
            assert_eq!(decode(&valid).unwrap(), dict);
            assert!(decode(&compress(25)).is_err());
            assert!(
                decode(&[valid.as_slice(), &zstd::bulk::compress(&[], 3).unwrap()].concat())
                    .is_err()
            );
            assert!(decode(&valid[..valid.len() - 1]).is_err());
            assert!(decode(&[valid.as_slice(), &[7]].concat()).is_err());
        }
    }

    #[test]
    fn multi_hop_count_rejected_strictly() {
        let v1 = make_shifted_olean(0x10_0000_0000, 600, false, 0);
        let v2 = make_shifted_olean(0x10_0000_0000, 600, true, 0);
        let (delta, _) = encode_delta_from_raw(
            &[GroupMemberInput {
                file_kind: FileKind::Olean,
                bytes: &v1,
            }],
            &[GroupMemberInput {
                file_kind: FileKind::Olean,
                bytes: &v2,
            }],
            3,
            DeltaLimits::default(),
        )
        .unwrap()
        .unwrap();

        for bad_hop in (0..=u8::MAX).filter(|&h| h != REQUIRED_HOP_COUNT) {
            let mut mutated = delta.clone();
            mutated[5] = bad_hop;
            assert!(matches!(
                inspect_delta_header(&mutated, DeltaLimits::default()),
                Err(DeltaError::MultiHopDisallowed(h)) if h == bad_hop
            ));
        }
    }

    #[test]
    fn missing_base_wrong_digest_and_non_s11_trigger_clean_fallback() {
        let v1 = make_shifted_olean(0x10_0000_0000, 800, false, 0);
        let v2 = make_shifted_olean(0x10_0000_0000, 800, true, 0);
        let wrong_v1 = make_shifted_olean(0x10_0000_0000, 810, false, 0);
        let v1_in = [GroupMemberInput {
            file_kind: FileKind::Olean,
            bytes: &v1,
        }];
        let v2_in = [GroupMemberInput {
            file_kind: FileKind::Olean,
            bytes: &v2,
        }];
        let (delta, _) = encode_delta_from_raw(&v1_in, &v2_in, 3, DeltaLimits::default())
            .unwrap()
            .unwrap();

        let dir = tempdir().unwrap();
        let pack_path = dir.path().join("fallback_cases.pmap");
        let pack = OleanzAppendPack::create(&pack_path, PackLimits::default()).unwrap();
        // 1. Missing module -> BaseMissing
        assert!(matches!(
            apply_delta_from_appendpack(
                &delta,
                &pack,
                "Absent.Mod",
                GroupKind::Olean,
                DeltaLimits::default(),
                &InflightRawGate::default_gate()
            ),
            Err(DeltaError::DeltaMissFallback {
                reason: FallbackReason::BaseMissing,
                ..
            })
        ));
        // 2. Wrong base version digest -> BaseDigestMismatch
        pack.append_module_group(
            "WrongVer.Mod",
            GroupKind::Olean,
            &[GroupMemberInput {
                file_kind: FileKind::Olean,
                bytes: &wrong_v1,
            }],
            TransformMode::S11,
            3,
        )
        .unwrap();
        assert!(matches!(
            apply_delta_from_appendpack(
                &delta,
                &pack,
                "WrongVer.Mod",
                GroupKind::Olean,
                DeltaLimits::default(),
                &InflightRawGate::default_gate()
            ),
            Err(DeltaError::DeltaMissFallback {
                reason: FallbackReason::BaseDigestMismatch,
                ..
            })
        ));
        // 3. Correct v1 bytes, but stored as S4 instead of S11 -> BaseNotS11
        pack.append_module_group("S4Only.Mod", GroupKind::Olean, &v1_in, TransformMode::S4, 3)
            .unwrap();
        assert!(matches!(
            apply_delta_from_appendpack(
                &delta,
                &pack,
                "S4Only.Mod",
                GroupKind::Olean,
                DeltaLimits::default(),
                &InflightRawGate::default_gate()
            ),
            Err(DeltaError::DeltaMissFallback {
                reason: FallbackReason::BaseNotS11,
                ..
            })
        ));
    }

    #[test]
    fn decompression_bomb_stream_budget_and_window_log_27_rejected() {
        let v1 = make_shifted_olean(0x10_0000_0000, 600, false, 0);
        let v1_in = [GroupMemberInput {
            file_kind: FileKind::Olean,
            bytes: &v1,
        }];
        let base_digest = compute_delta_group_digest_from_inputs(&v1_in);
        let dummy_target_hash = blake3::hash(b"dummy");
        let build_hostile = |cl: u32, ol: u32, payload: &[u8]| -> Vec<u8> {
            let mut f = Vec::new();
            f.extend_from_slice(&PMD1_MAGIC);
            f.push(PMD1_VERSION);
            f.push(REQUIRED_HOP_COUNT);
            f.push(0);
            f.push(1);
            f.extend_from_slice(base_digest.as_bytes());
            f.extend_from_slice(
                compute_delta_group_digest(&[(FileKind::Olean, 65536, dummy_target_hash)])
                    .as_bytes(),
            );
            f.extend_from_slice(&0u32.to_le_bytes()); // solo stream 0
            f.push(0); // FileKind::Olean
            f.extend_from_slice(&(64 * 1024u64).to_le_bytes());
            f.extend_from_slice(dummy_target_hash.as_bytes());
            f.extend_from_slice(&cl.to_le_bytes());
            f.extend_from_slice(&ol.to_le_bytes());
            for _ in 1..NUM_STREAMS {
                f.extend_from_slice(&0u32.to_le_bytes());
                f.extend_from_slice(&0u32.to_le_bytes());
            }
            f.extend_from_slice(payload);
            f
        };

        // 1. 1 MiB zero bomb claiming ol = 4096
        let bomb_zst = zstd::bulk::compress(&vec![0u8; 1024 * 1024], 3).unwrap();
        let bomb_frame = build_hostile(bomb_zst.len() as u32, 4096, &bomb_zst);
        assert!(matches!(
            apply_delta_from_raw_v1(&bomb_frame, &v1_in, DeltaLimits::default()),
            Err(DeltaError::DecompressionBomb {
                stream: 0,
                declared: 4096
            })
        ));

        // 2. Forged ol exceeding stream budget (2 * 64K + 4M)
        let budget_frame = build_hostile(bomb_zst.len() as u32, 32 * 1024 * 1024, &bomb_zst);
        assert!(matches!(
            inspect_delta_header(&budget_frame, DeltaLimits::default()),
            Err(DeltaError::StreamBudgetExceeded { .. })
        ));

        // 3. Hostile window_log = 27 (> MAX_ZSTD_WINDOW_LOG = 24)
        let plain = vec![0x42u8; 4096];
        let mut enc = zstd::stream::write::Encoder::new(Vec::new(), 3).unwrap();
        enc.window_log(27).unwrap();
        enc.write_all(&plain).unwrap();
        let hostile_win = enc.finish().unwrap();
        let win_frame = build_hostile(hostile_win.len() as u32, plain.len() as u32, &hostile_win);
        assert!(matches!(
            apply_delta_from_raw_v1(&win_frame, &v1_in, DeltaLimits::default()),
            Err(DeltaError::Zstd(_))
        ));
    }

    #[test]
    fn tampered_target_hash_truncated_and_trailing_rejected() {
        let v1 = make_shifted_olean(0x10_0000_0000, 600, false, 0);
        let v2 = make_shifted_olean(0x10_0000_0000, 600, true, 0);
        let v1_in = [GroupMemberInput {
            file_kind: FileKind::Olean,
            bytes: &v1,
        }];
        let v2_in = [GroupMemberInput {
            file_kind: FileKind::Olean,
            bytes: &v2,
        }];
        let (delta, _) = encode_delta_from_raw(&v1_in, &v2_in, 3, DeltaLimits::default())
            .unwrap()
            .unwrap();

        // 1. Flip a bit in target_group_blake3 (offset 40..72) -> HashMismatch
        let mut bad_group_hash = delta.clone();
        bad_group_hash[40] ^= 0x01;
        assert!(matches!(
            apply_delta_from_raw_v1(&bad_group_hash, &v1_in, DeltaLimits::default()),
            Err(DeltaError::HashMismatch)
        ));

        // 2. Flip a bit in member 0 blake3 (offset 76 + 9..76 + 41) -> HashMismatch
        let mut bad_mem_hash = delta.clone();
        bad_mem_hash[76 + 9] ^= 0x80;
        assert!(matches!(
            apply_delta_from_raw_v1(&bad_mem_hash, &v1_in, DeltaLimits::default()),
            Err(DeltaError::HashMismatch)
        ));

        // 3. Truncated & trailing garbage rejected cleanly
        assert!(matches!(
            inspect_delta_header(&delta[..delta.len() - 1], DeltaLimits::default()),
            Err(DeltaError::Truncated(_))
        ));
        let mut with_tail = delta.clone();
        with_tail.push(0xAA);
        assert!(matches!(
            inspect_delta_header(&with_tail, DeltaLimits::default()),
            Err(DeltaError::TrailingBytes(1))
        ));
    }

    #[test]
    fn zstd_trained_dict_magic_in_base_stream_and_prefilter_handled_safely() {
        let magic_collision = [0x37u8, 0xA4, 0x30, 0xEC, 1, 2, 3, 4];
        assert!(!is_eligible_raw_dict(
            &magic_collision,
            DEFAULT_MAX_STREAM_DICT_BYTES
        ));
        assert!(!is_eligible_raw_dict(&[], DEFAULT_MAX_STREAM_DICT_BYTES));
        assert!(is_eligible_raw_dict(
            b"normal-s11-stream-bytes",
            DEFAULT_MAX_STREAM_DICT_BYTES
        ));

        // Giant opaque ScalarArray target -> pre-filter returns Ok(None) for standalone fallback
        let v1 = make_shifted_olean(0x10_0000_0000, 400, false, 0);
        let opaque_v2 = make_shifted_olean(0x10_0000_0000, 10, false, 64 * 1024);
        assert!(encode_delta_from_raw(
            &[GroupMemberInput {
                file_kind: FileKind::Olean,
                bytes: &v1,
            }],
            &[GroupMemberInput {
                file_kind: FileKind::Olean,
                bytes: &opaque_v2,
            }],
            3,
            DeltaLimits::default(),
        )
        .unwrap()
        .is_none());

        // Constrained edge limit rejects oversized target before allocation
        let mut tight = DeltaLimits::constrained_edge();
        tight.max_segment_bytes = 2048;
        tight.max_group_bytes = 2048;
        assert!(matches!(
            encode_delta_from_raw(
                &[GroupMemberInput {
                    file_kind: FileKind::Olean,
                    bytes: &v1,
                }],
                &[GroupMemberInput {
                    file_kind: FileKind::Olean,
                    bytes: &v1,
                }],
                3,
                tight,
            ),
            Err(DeltaError::SegmentTooLarge { .. })
        ));
    }
}
