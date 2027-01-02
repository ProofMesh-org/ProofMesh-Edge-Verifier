//! Read-only inspection of an offline release. Never publish or fall back.
#![forbid(unsafe_code)]

use pmev_cas::{packfile::audit::audit, Hash};
use std::ffi::OsString;
use std::process::ExitCode;

const USAGE: &str = "pmev-delta-audit inspect TRUST_ROOT V1 BASE TARGET DELTAS
pmev-delta-audit verify APPROVED_BLAKE3 TRUST_ROOT V1 BASE TARGET DELTAS
Use a trusted root and three separate complete packs.tsv directories.
Use inspect on the approved source. Verify an independent copy against that
fingerprint. Inputs must be closed snapshots, without links or dictionaries.
Use deploy/scripts/phase2_audit.py check --help for the offline rollback
and fleet checks. Neither command authorizes deployment.";

fn run(args: &[OsString]) -> Result<(), &'static str> {
    let (pin, paths) = match args {
        [flag] if flag == "--help" => {
            println!("{USAGE}");
            return Ok(());
        }
        [mode, rest @ ..] if mode == "inspect" => (None, rest),
        [mode, digest, rest @ ..] if mode == "verify" => {
            let value = digest.to_str().ok_or("invalid fingerprint")?;
            let hash = Hash::from_hex(value).map_err(|_| "invalid fingerprint")?;
            if value != hash.to_hex().as_str() {
                return Err("invalid fingerprint");
            }
            (Some(hash), rest)
        }
        _ => return Err("usage: pmev-delta-audit --help"),
    };
    let [root, v1, base, target, updates] = paths else {
        return Err("expected five paths");
    };
    let r = audit(
        root.as_ref(),
        v1.as_ref(),
        base.as_ref(),
        target.as_ref(),
        updates.as_ref(),
        pin,
    )?;
    println!(
        "{{\"pinned\":{},\"fingerprint\":\"{}\",\"v1_epoch\":{},\"base_epoch\":{},\"target_epoch\":{},\"v1_files\":{},\"packs\":{},\"delta_groups\":{},\"patch_bytes\":{}}}",
        pin.is_some(),
        r.fingerprint,
        r.rollback_epoch,
        r.base_epoch,
        r.target_epoch,
        r.rollback_files,
        r.checked_packs,
        r.delta_groups,
        r.delta_bytes
    );
    Ok(())
}

fn main() -> ExitCode {
    match run(&std::env::args_os().skip(1).collect::<Vec<_>>()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(reason) => {
            eprintln!("HOLD: {reason}");
            ExitCode::FAILURE
        }
    }
}
