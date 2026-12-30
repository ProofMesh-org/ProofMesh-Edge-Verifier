use super::*;
use crate::config::Env;

const ORIGIN: &str = "https://11111111111111111111111111111111.r2.cloudflarestorage.com";
const ID: &str = "0123456789abcdef0123456789abcdef";
const KEY: &str = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
const SHA256_ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const PACK: &str = "lean-4.36/a_0.lcas";
const CERT: &str = "lease-a/proof.kpz2";

fn secret(value: &str) -> Secret {
    Secret::new(value).unwrap()
}

fn signer(origin: &str) -> R2Signer {
    R2Signer::new(
        origin,
        "pm-test",
        "packs",
        "certificates",
        secret(ID),
        secret(KEY),
        900,
    )
    .unwrap()
}

// Keep the original r2::tests::<name> paths for libtest filters.
include!("signing.rs");
include!("paths.rs");
include!("config.rs");
