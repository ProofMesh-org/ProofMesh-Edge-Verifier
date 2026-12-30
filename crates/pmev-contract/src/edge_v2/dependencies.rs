use super::validation::{all_unique, is_base64, is_hex, is_valid_artifact_url};
use super::*;
use crate::lane::valid_module_name;
use crate::pm_v1::is_valid_identifier;
use std::{collections::BTreeSet, fmt};

/// Where to fetch a pack. Nothing here is a trust decision: the signed manifest
/// (`.ltoc`) names the pack, its Bao root, its toolchain, and every file
/// of every module together with the module layout.
///
/// A node checks in this order and reports an environment fault at the first
/// mismatch, see decision D13:
///
/// 1. download the manifest, stopping at `manifest_size` bytes;
/// 2. verify its signatures against the trust root;
/// 3. compare `pack_id`, `bao_root` and `size` with this reference and the
///    toolchain with [`ExecutionSpec::toolchain`], and find the needed modules;
/// 4. only then download the pack, verifying each 16 KiB group.
///
/// A correctly signed pack other than the one named here is refused as well.
/// Candidate P2P peer for a pack, handed out only to opted-in authenticated nodes (D37).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct P2pPeer {
    /// Ed25519 endpoint identifier, 64 lowercase hex.
    pub node_id: String,
    /// Direct UDP socket addresses (`ip:port` or `[ipv6]:port`), derived by the server
    /// from the authenticated connection and the peer's reported `listen_port`.
    pub addrs: Vec<String>,
}

impl P2pPeer {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        check(is_hex(&self.node_id, 64), "invalid p2p_peers")?;
        check(
            (1..=MAX_P2P_PEER_ADDRS).contains(&self.addrs.len()),
            "invalid p2p_peers",
        )?;
        let mut seen = BTreeSet::new();
        for addr in &self.addrs {
            check(
                addr.len() <= 64 && seen.insert(addr.as_str()),
                "invalid p2p_peers",
            )?;
            let parsed = addr
                .parse::<std::net::SocketAddr>()
                .map_err(|_| ProtocolError::new("invalid p2p_peers"))?;
            check(parsed.port() != 0, "invalid p2p_peers")?;
        }
        Ok(())
    }

    pub fn socket_addrs(&self) -> Vec<std::net::SocketAddr> {
        self.addrs
            .iter()
            .filter_map(|addr| addr.parse::<std::net::SocketAddr>().ok())
            .filter(|addr| addr.port() != 0)
            .collect()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackRef {
    pub pack_id: String,
    pub bao_root: String,
    pub size: u64,
    pub r2_url: String,
    pub manifest_url: String,
    pub manifest_size: u32,
    /// Bao hash tree of the pack.
    pub outboard_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dictionary_url: Option<String>,
    #[serde(default)]
    pub p2p_peers: Vec<P2pPeer>,
}

// Presigned URLs are temporary bearer credentials. Even a malformed URL may
// carry a credential. Do not try to redact it by parsing it.
impl fmt::Debug for PackRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PackRef")
            .field("pack_id", &self.pack_id)
            .field("bao_root", &self.bao_root)
            .field("size", &self.size)
            .field("manifest_size", &self.manifest_size)
            .finish_non_exhaustive()
    }
}

impl PackRef {
    fn validate(&self) -> Result<(), ProtocolError> {
        check(is_valid_identifier(&self.pack_id), "invalid pack_id")?;
        check(is_hex(&self.bao_root, 64), "invalid pack bao_root")?;
        check(
            (1..=MAX_PACK_BYTES).contains(&self.size)
                && (1..=MAX_PACK_MANIFEST_BYTES).contains(&self.manifest_size),
            "invalid pack size",
        )?;
        check(
            [&self.r2_url, &self.manifest_url, &self.outboard_url]
                .into_iter()
                .chain(&self.dictionary_url)
                .all(|url| is_valid_artifact_url(url)),
            "invalid pack url",
        )?;
        validate_peers(&self.p2p_peers)
    }
}

fn validate_peers(peers: &[P2pPeer]) -> Result<(), ProtocolError> {
    check(peers.len() <= MAX_P2P_PEERS, "invalid p2p_peers")?;
    let mut seen_ids = BTreeSet::new();
    for peer in peers {
        peer.validate()?;
        check(seen_ids.insert(peer.node_id.as_str()), "invalid p2p_peers")?;
    }
    Ok(())
}

pub(super) fn validate_packs(packs: &[PackRef]) -> Result<(), ProtocolError> {
    check(packs.len() <= MAX_PACKS, "too many packs")?;
    check(
        all_unique(packs.iter().map(|p| p.pack_id.as_str())),
        "duplicate pack_id",
    )?;
    packs.iter().try_for_each(PackRef::validate)
}

/// A dependency delivered compiled. Which files it consists of, and whether it has
/// `.olean.server` and `.olean.private` sidecars, comes only from the signed pack
/// manifest. A node that cannot obtain all listed files reports an environment
/// fault, see decision D7.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrecompiledModule {
    pub module: String,
    /// Pack containing the module. Several modules may name the same pack.
    pub pack: PackRef,
}

impl PrecompiledModule {
    fn validate(&self) -> Result<(), ProtocolError> {
        check(valid_module_name(&self.module), "invalid module name")?;
        self.pack.validate()
    }
}

/// A dependency cheaper to compile than to download.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceModule {
    pub module: String,
    pub source_zst_b64: String,
    pub expected_public_olean_blake3: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DependencyPlan {
    #[serde(default)]
    pub base_packs: Vec<PackRef>,
    #[serde(default)]
    pub precompiled_modules: Vec<PrecompiledModule>,
    /// Ordered so that each module only imports earlier ones.
    #[serde(default)]
    pub compile_from_source_modules: Vec<SourceModule>,
}

impl DependencyPlan {
    pub(super) fn validate(&self) -> Result<(), ProtocolError> {
        validate_packs(&self.base_packs)?;
        check(
            self.precompiled_modules.len() <= MAX_PRECOMPILED_MODULES
                && self.compile_from_source_modules.len() <= MAX_SOURCE_MODULES,
            "too many dependency modules",
        )?;
        self.precompiled_modules
            .iter()
            .try_for_each(PrecompiledModule::validate)?;
        for module in &self.compile_from_source_modules {
            check(valid_module_name(&module.module), "invalid module name")?;
            check(
                is_base64(&module.source_zst_b64, MAX_EDGE_SOURCE_BYTES),
                "invalid module source",
            )?;
            check(
                is_hex(&module.expected_public_olean_blake3, 64),
                "invalid expected_public_olean_blake3",
            )?;
        }
        let precompiled = self.precompiled_modules.iter().map(|m| m.module.as_str());
        let sources = self
            .compile_from_source_modules
            .iter()
            .map(|m| m.module.as_str());
        check(
            all_unique(precompiled.chain(sources)),
            "duplicate dependency module",
        )
    }
}
