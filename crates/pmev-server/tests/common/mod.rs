//! Shared by the end-to-end tests: a server on real sockets, a client that behaves
//! like the Host, and an edge worker that talks to the store directly.
#![allow(dead_code)]

mod edge;
mod host;
mod process;
mod server;
mod worker;

// Each integration test binary uses a different subset of these helpers.
#[allow(unused_imports)]
pub use self::{
    edge::{
        claim_request, edge_vars, first_heartbeat, identity_host, identity_host_with_role,
        node_profile, unused_pack,
    },
    host::{axioms_payload, error, mac_is_valid, payload, payload_for, raw, read_all, Host},
    process::{real_server_binary, Process},
    server::{
        config, vars, Running, Vars, ADMIN, AX_RECEIPT, AX_SUBMIT, CALLBACK, RECEIPT, SECRETS,
        SUBMIT,
    },
    worker::{register, run_job, submit},
};
