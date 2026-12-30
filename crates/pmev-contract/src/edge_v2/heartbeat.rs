use super::dependencies::validate_packs;
use super::validation::{is_base64, is_hex, is_valid_artifact_url};
use super::*;
use crate::pm_v1::{is_valid_identifier, is_valid_lean_toolchain};
use crate::tier::MemoryTier;
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NatType {
    PublicV6,
    PublicV4,
    Cone,
    Symmetric,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustState {
    Probation,
    Active,
    HighTrust,
    Quarantined,
}

/// Slowly changing facts about a node. Sent with the first heartbeat, after a
/// change, and whenever the server sets `need_profile`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeProfile {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    pub client_version: String,
    pub memory_tier: MemoryTier,
    pub total_ram_mb: u32,
    pub sandbox_cap_ram_mb: u32,
    pub zram_cap_mb: u32,
    pub cpu_logical_cores: u16,
    /// For example `CN-East-CT`; used to prefer nearby peers.
    pub isp_region_tag: String,
}

impl NodeProfile {
    pub(super) fn validate(&self) -> Result<(), ProtocolError> {
        check(
            self.display_name.as_ref().is_none_or(|name| {
                (1..=64).contains(&name.len()) && !name.chars().any(char::is_control)
            }),
            "invalid display_name",
        )?;
        check(
            (1..=64).contains(&self.client_version.len())
                && self
                    .client_version
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-_+".contains(&b)),
            "invalid client_version",
        )?;
        check(
            self.total_ram_mb <= MAX_MEMORY_MB
                && MemoryTier::from_total_ram_mb(self.total_ram_mb)
                    .is_some_and(|tier| self.memory_tier <= tier),
            "memory_tier exceeds installed memory",
        )?;
        // Volunteer machines keep half of their memory. The top tier is
        // dedicated hardware and only has to stay below the installed size.
        let cap = if self.memory_tier == MemoryTier::T4_128G {
            self.total_ram_mb
        } else {
            self.total_ram_mb / 2
        };
        check(
            (1..=cap).contains(&self.sandbox_cap_ram_mb),
            "sandbox_cap_ram_mb exceeds the host limit",
        )?;
        check(self.zram_cap_mb <= MAX_MEMORY_MB, "invalid zram_cap_mb")?;
        check(
            (1..=4_096).contains(&self.cpu_logical_cores),
            "invalid cpu_logical_cores",
        )?;
        check(
            self.isp_region_tag.len() <= 64 && is_valid_identifier(&self.isp_region_tag),
            "invalid isp_region_tag",
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct P2pStatus {
    /// Ed25519 endpoint identifier, 64 lowercase hex. `None` disables P2P.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iroh_node_id: Option<String>,
    /// UDP port the opted-in node listens on for P2P uploads (D37).
    /// Must be `None` when P2P is disabled or download-only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_port: Option<u16>,
    pub nat_type: NatType,
    pub uplink_kbps: u32,
    /// Self-imposed upload limit; at most a fifth of the uplink. Zero means the
    /// node only downloads.
    pub upload_limit_kbps: u32,
}

impl P2pStatus {
    fn validate(&self) -> Result<(), ProtocolError> {
        check(
            self.iroh_node_id.as_ref().is_none_or(|id| is_hex(id, 64)),
            "invalid iroh_node_id",
        )?;
        check(
            self.listen_port.is_none_or(|port| port != 0),
            "invalid listen_port",
        )?;
        check(
            self.iroh_node_id.is_some() || self.listen_port.is_none(),
            "listen_port requires iroh_node_id",
        )?;
        check(
            self.upload_limit_kbps > 0 || self.listen_port.is_none(),
            "listen_port requires upload_limit_kbps > 0",
        )?;
        check(
            self.upload_limit_kbps <= self.uplink_kbps / 5,
            "upload limit exceeds 20% of the uplink",
        )
    }
}

/// Full cache snapshot. The filter bytes are opaque here; the scheduler's digest
/// module defines and checks them. Fingerprints do not compress, so they are sent
/// uncompressed and the receiver has no decompression to bound.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineDigest {
    /// Grows with every snapshot of the same incarnation.
    pub generation: u64,
    /// Last delta already folded into the filter.
    pub covers_seq: u64,
    pub filter_b64: String,
}

/// Cache changes since the previous heartbeat. A heartbeat with a baseline is
/// applied baseline first.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CacheReport {
    /// Grows whenever the node restarts its delta sequence.
    pub incarnation: u64,
    /// Sequence number of the delta in this message, without gaps. Zero means the
    /// message carries no delta.
    pub delta_seq: u64,
    /// Pack and file keys as produced by [`module_key64`].
    #[serde(default)]
    pub delta_added: Vec<u64>,
    #[serde(default)]
    pub delta_evicted: Vec<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline: Option<BaselineDigest>,
}

impl CacheReport {
    fn validate(&self) -> Result<(), ProtocolError> {
        check(
            self.delta_added
                .len()
                .saturating_add(self.delta_evicted.len())
                <= MAX_DELTA_KEYS,
            "too many cache delta keys; send a baseline",
        )?;
        check(
            self.delta_seq != 0 || (self.delta_added.is_empty() && self.delta_evicted.is_empty()),
            "cache delta without a sequence number",
        )?;
        let added: BTreeSet<u64> = self.delta_added.iter().copied().collect();
        check(
            !self.delta_evicted.iter().any(|key| added.contains(key)),
            "cache key both added and evicted",
        )?;
        check(
            self.baseline
                .as_ref()
                .is_none_or(|b| is_base64(&b.filter_b64, MAX_BASELINE_FILTER_BYTES)),
            "invalid baseline filter",
        )
    }
}

/// Compact cache key: the first eight bytes of a 64 digit hex hash, little endian.
///
/// Two kinds of hashes are reported. A completely held pack is reported once by its
/// `bao_root` and its files are not listed; any other file is reported by its own
/// BLAKE3.
pub fn module_key64(hash: &str) -> Option<u64> {
    if !is_hex(hash, 64) {
        return None;
    }
    let high = u64::from_str_radix(hash.get(..16)?, 16).ok()?;
    Some(high.swap_bytes())
}

/// Asks a node to prove it holds one cached file. The expected digest is
/// `BLAKE3(nonce || file[byte_offset .. min(byte_offset + 4096, len)])`, with
/// `nonce` being the 32 decoded bytes. The issuer keeps `byte_offset < len`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustodyChallenge {
    /// BLAKE3 of the uncompressed file, which is its key in the local store. A
    /// module consists of several files, so a module key would be ambiguous.
    pub file_blake3: String,
    pub byte_offset: u64,
    /// 64 lowercase hex characters, never reused. Also identifies the challenge.
    pub nonce: String,
}

impl CustodyChallenge {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        check(is_hex(&self.file_blake3, 64), "invalid custody file_blake3")?;
        check(is_hex(&self.nonce, 64), "invalid custody nonce")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustodyResponse {
    /// Nonce of the challenge being answered.
    pub nonce: String,
    /// `None` states that the file is no longer cached.
    pub digest: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeartbeatRequest {
    pub protocol_version: u16,
    pub worker_id: String,
    pub free_ram_mb: u32,
    pub sandbox_slots_free: u16,
    pub p2p: P2pStatus,
    pub cache: CacheReport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<NodeProfile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custody_response: Option<CustodyResponse>,
    /// Current pack trust root version held by the node, when configured (O1 / D42).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_root_version: Option<u64>,
}

edge_message!(HeartbeatRequest, 2 * 1024 * 1024, |m| {
    check(is_valid_edge_worker_id(&m.worker_id), "invalid worker_id")?;
    check(m.free_ram_mb <= MAX_MEMORY_MB, "invalid free_ram_mb")?;
    check(m.sandbox_slots_free <= 1_024, "invalid sandbox_slots_free")?;
    m.p2p.validate()?;
    m.cache.validate()?;
    if let Some(profile) = &m.profile {
        profile.validate()?;
    }
    check(
        m.custody_response.as_ref().is_none_or(|r| {
            is_hex(&r.nonce, 64) && r.digest.as_ref().is_none_or(|d| is_hex(d, 64))
        }),
        "invalid custody_response",
    )?;
    check(
        m.trust_root_version.is_none_or(|v| v >= 1),
        "trust_root_version must be >= 1",
    )
});

/// Optional, negotiated capacity extension carried on the heartbeat request
/// header so older strict JSON decoders continue to accept the base message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapacityReport {
    /// The worker's configured slot ceiling before CPU and runtime limits.
    pub configured_slots: u16,
    /// Slots the running worker can actually schedule concurrently.
    pub effective_slots: u16,
    /// Locally running tasks at the same snapshot as `available_slots`.
    pub active_slots: u16,
    /// Slots currently free under the same local admission and memory budget.
    pub available_slots: u16,
    /// Capabilities the engine can execute now.
    pub capabilities: BTreeSet<String>,
    /// Ready Lean toolchains, in the same format as [`ClaimRequest::toolchains`].
    pub toolchains: BTreeSet<String>,
    /// Whether the worker can use negotiated private-pack grants.
    pub private_packs: bool,
    /// Why local capacity is zero or available (`ok` when available).
    pub capacity_reason: String,
}

impl CapacityReport {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        check(
            (1..=1_024).contains(&self.configured_slots)
                && (1..=1_024).contains(&self.effective_slots)
                && self.effective_slots <= self.configured_slots
                && self.active_slots <= self.effective_slots
                && self.available_slots <= self.effective_slots - self.active_slots,
            "invalid capacity slots",
        )?;
        check(
            self.capabilities.len() <= 16
                && self.capabilities.iter().all(|c| is_valid_identifier(c)),
            "invalid capacity capabilities",
        )?;
        check(
            self.toolchains.len() <= MAX_CLAIM_TOOLCHAINS
                && self.toolchains.iter().all(|t| is_valid_lean_toolchain(t)),
            "invalid capacity toolchains",
        )?;
        check(
            !self.capacity_reason.is_empty()
                && self.capacity_reason.len() <= 64
                && is_valid_identifier(&self.capacity_reason),
            "invalid capacity reason",
        )
    }
}

/// Canonical URL for the signed trust root rotation document of `version`.
pub fn trust_root_rotation_url(base_url: &str, version: u64) -> String {
    format!("{}/v{version}.pmroot", base_url.trim_end_matches('/'))
}

fn is_valid_trust_root_base_url(value: &str) -> bool {
    is_valid_artifact_url(value) && !value.contains(['?', '#'])
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// Carries no reputation: a change would reveal afterwards which job was a canary.
pub struct HeartbeatResponse {
    pub protocol_version: u16,
    /// Finish running work and claim nothing new.
    pub drain: bool,
    pub next_heartbeat_secs: u16,
    pub need_profile: bool,
    pub need_baseline: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custody_challenge: Option<CustodyChallenge>,
    /// Packs worth fetching while idle.
    #[serde(default)]
    pub prewarm_packs: Vec<PackRef>,
    /// Minimum pack trust root version required by the center (O1 / D42).
    /// A node holding a lower version must rotate or stop accepting pack jobs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_trust_root_version: Option<u64>,
    /// Base URL where signed rotation documents (`v<N>.pmroot`) can be fetched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_root_base_url: Option<String>,
}

edge_message!(HeartbeatResponse, 1024 * 1024, |m| {
    check(
        (1..=300).contains(&m.next_heartbeat_secs),
        "invalid next_heartbeat_secs",
    )?;
    if let Some(challenge) = &m.custody_challenge {
        challenge.validate()?;
    }
    check(
        m.prewarm_packs.len() <= MAX_PREWARM_PACKS,
        "too many prewarm packs",
    )?;
    validate_packs(&m.prewarm_packs)?;
    check(
        m.min_trust_root_version.is_none_or(|v| v >= 1),
        "min_trust_root_version must be >= 1",
    )?;
    check(
        m.trust_root_base_url
            .as_deref()
            .is_none_or(is_valid_trust_root_base_url),
        "invalid trust_root_base_url",
    )?;
    check(
        m.trust_root_base_url.is_none() || m.min_trust_root_version.is_some(),
        "trust_root_base_url requires min_trust_root_version",
    )
});
