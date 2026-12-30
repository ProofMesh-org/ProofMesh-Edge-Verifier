use super::{P2pDirectory, MAX_PEERS_PER_PACK};
use crate::edge_api::limits::p2p_source_ip;
use axum::http::HeaderMap;
use pmev_contract::edge_v2::{
    module_key64, DependencyPlan, NatType, P2pPeer, P2pStatus, PackRef, PrecompiledModule,
};
use std::collections::HashSet;
use std::net::IpAddr;

fn hex64(byte: u8) -> String {
    format!("{byte:02x}").repeat(32)
}

fn worker_id(n: u32) -> String {
    format!("draft-{n:012x}")
}

fn seeder_status(node_byte: u8, port: u16, upload_limit_kbps: u32) -> P2pStatus {
    P2pStatus {
        iroh_node_id: Some(hex64(node_byte)),
        listen_port: Some(port),
        nat_type: NatType::PublicV4,
        uplink_kbps: 100_000,
        upload_limit_kbps,
    }
}

fn seeder_status_v6(node_byte: u8, port: u16, upload_limit_kbps: u32) -> P2pStatus {
    P2pStatus {
        iroh_node_id: Some(hex64(node_byte)),
        listen_port: Some(port),
        nat_type: NatType::PublicV6,
        uplink_kbps: 100_000,
        upload_limit_kbps,
    }
}

fn download_only_status(node_byte: u8) -> P2pStatus {
    P2pStatus {
        iroh_node_id: Some(hex64(node_byte)),
        listen_port: None,
        nat_type: NatType::Symmetric,
        uplink_kbps: 0,
        upload_limit_kbps: 0,
    }
}

fn disabled_status() -> P2pStatus {
    P2pStatus {
        iroh_node_id: None,
        listen_port: None,
        nat_type: NatType::Symmetric,
        uplink_kbps: 0,
        upload_limit_kbps: 0,
    }
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn sample_pack(root_byte: u8) -> PackRef {
    PackRef {
        pack_id: format!("pack-{root_byte}"),
        bao_root: hex64(root_byte),
        size: 1024,
        r2_url: "https://cdn.example.org/p.lcas".into(),
        manifest_url: "https://cdn.example.org/p.ltoc".into(),
        manifest_size: 256,
        outboard_url: "https://cdn.example.org/p.obao".into(),
        dictionary_url: None,
        p2p_peers: Vec::new(),
    }
}

// Keep the original p2p_directory::tests::<name> paths for test filters.
include!("privacy.rs");
include!("selection.rs");
