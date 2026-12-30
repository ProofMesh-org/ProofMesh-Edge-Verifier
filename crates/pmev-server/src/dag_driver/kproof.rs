//! Module naming, seal generation and verification of exported declarations.

use super::CompileError;

use pmev_contract::kproof_meta::dag::{Constant, KproofDag, Name};
use pmev_contract::lane::valid_module_name;
use pmev_contract::pm_v1::is_valid_sha256_hex;
use std::collections::{BTreeMap, BTreeSet, HashSet};

/// Converts a validated Lean module name (`Big.A.Sub`) to its slash-separated relative stem
/// (`Big/A/Sub`).
pub fn module_relative_base(module_name: &str) -> Result<String, CompileError> {
    if !valid_module_name(module_name) {
        return Err(CompileError::Inconclusive(format!(
            "invalid module name: {module_name}"
        )));
    }
    Ok(module_name.replace('.', "/"))
}

/// Extracts the fully-qualified theorem constant name from a manifest signature.
pub fn signature_constant_name(signature: &str) -> Option<&str> {
    let rest = signature.strip_prefix("theorem ")?.trim_start();
    let end = rest.find(|c: char| c.is_whitespace() || "({[⦃:".contains(c))?;
    let name = &rest[..end];
    let valid = name.len() <= 256
        && name.split('.').all(|part| {
            let mut bytes = part.bytes();
            bytes
                .next()
                .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
                && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'\'')
        });
    valid.then_some(name)
}

/// Generates an `axiom`-only seal Lean source for a verified proof module (`docs/DAG_L2.md`).
pub fn generate_seal_source(
    imports: &BTreeSet<String>,
    deps: &[String],
    signatures: &[String],
) -> Result<String, CompileError> {
    let mut header_names = BTreeSet::new();
    for name in imports.iter().chain(deps) {
        if !valid_module_name(name) {
            return Err(CompileError::Inconclusive(format!(
                "invalid import in seal module: {name}"
            )));
        }
        header_names.insert(name.as_str());
    }
    if header_names.is_empty() {
        return Err(CompileError::Inconclusive(
            "seal module has no imports or dependencies".into(),
        ));
    }
    if signatures.is_empty() {
        return Err(CompileError::Inconclusive(
            "seal module has no signatures".into(),
        ));
    }
    let mut out = String::new();
    for name in header_names {
        out.push_str("import ");
        out.push_str(name);
        out.push('\n');
    }
    for sig in signatures {
        let Some(rest) = sig.strip_prefix("theorem ") else {
            return Err(CompileError::Inconclusive(
                "seal signature does not start with theorem".into(),
            ));
        };
        if signature_constant_name(sig).is_none() {
            return Err(CompileError::Inconclusive(
                "seal signature has an invalid theorem name".into(),
            ));
        }
        out.push_str("axiom ");
        out.push_str(rest);
        out.push('\n');
    }
    Ok(out)
}

/// Verifies that a compiled `definitions` `.kproof` has no axioms, unsafe declarations, or `sorry`.
pub(super) fn verify_definitions_kproof(bytes: &[u8]) -> Result<(), CompileError> {
    let dag = KproofDag::parse(bytes)
        .map_err(|err| CompileError::Inconclusive(format!("definitions .kproof invalid: {err}")))?;
    for constant in dag.constants() {
        if constant.is_axiom() {
            return Err(CompileError::SourceRejected(format!(
                "definitions module declares axiom {}",
                dag.display(constant.name)
            )));
        }
        if !constant.is_safe() {
            return Err(CompileError::SourceRejected(format!(
                "definitions module declares unsafe or partial {}",
                dag.display(constant.name)
            )));
        }
    }
    if let Some(sorry) = dag.find_name(&[Name::Str(0, "sorryAx")]) {
        if dag.referenced_names().contains(&sorry) {
            return Err(CompileError::SourceRejected(
                "definitions module uses sorry".into(),
            ));
        }
    }
    Ok(())
}

/// Verifies that a compiled seal `.kproof` declares every expected theorem as a safe `axiom`
/// with the exact signature digest produced by D39 review (and declares no extra axioms).
pub fn verify_seal_kproof(
    seal_kproof_bytes: &[u8],
    expected_digests: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, CompileError> {
    if expected_digests.is_empty() {
        return Err(CompileError::Inconclusive(
            "seal verification requires at least one expected theorem digest".into(),
        ));
    }
    let dag = KproofDag::parse(seal_kproof_bytes)
        .map_err(|err| CompileError::Inconclusive(format!("seal .kproof invalid: {err}")))?;
    if let Some(sorry) = dag.find_name(&[Name::Str(0, "sorryAx")]) {
        if dag.referenced_names().contains(&sorry) {
            return Err(CompileError::Inconclusive(
                "compiled seal unexpectedly references sorryAx".into(),
            ));
        }
    }
    let digests = dag.digests();
    let mut matched_names = HashSet::new();
    let mut verified = BTreeMap::new();
    for (theorem, expected) in expected_digests {
        if !is_valid_sha256_hex(expected) {
            return Err(CompileError::Inconclusive(format!(
                "invalid expected digest for theorem {theorem}"
            )));
        }
        let Some(constant) = find_exact_constant(&dag, theorem) else {
            return Err(CompileError::Inconclusive(format!(
                "compiled seal is missing axiom {theorem}"
            )));
        };
        if !constant.is_axiom() || !constant.is_safe() {
            return Err(CompileError::Inconclusive(format!(
                "compiled seal declaration {theorem} is not a safe axiom"
            )));
        }
        let actual = hex::encode(digests.signature(constant));
        if actual != *expected {
            return Err(CompileError::Inconclusive(format!(
                "compiled seal type digest mismatch for {theorem}"
            )));
        }
        matched_names.insert(constant.name);
        verified.insert(theorem.clone(), actual);
    }
    for constant in dag.constants() {
        if !constant.is_safe() {
            return Err(CompileError::Inconclusive(format!(
                "compiled seal contains unsafe declaration {}",
                dag.display(constant.name)
            )));
        }
        if constant.is_axiom() && !matched_names.contains(&constant.name) {
            return Err(CompileError::Inconclusive(format!(
                "compiled seal contains unexpected axiom {}",
                dag.display(constant.name)
            )));
        }
    }
    Ok(verified)
}

pub(super) fn find_exact_constant<'a>(
    dag: &'a KproofDag<'_>,
    dotted: &str,
) -> Option<&'a Constant> {
    let parts: Vec<Name<'_>> = dotted.split('.').map(|part| Name::Str(0, part)).collect();
    let id = dag.find_name(&parts)?;
    dag.constants().iter().find(|c| c.name == id)
}

/// Extracts signature digests for all `targets` from a kernel-verified `.kproof`, confirming
/// that every target is a `Theorem` (never an `Axiom`).
pub fn extract_theorem_digests(
    kproof_bytes: &[u8],
    targets: &[String],
) -> Result<BTreeMap<String, String>, String> {
    let dag =
        KproofDag::parse(kproof_bytes).map_err(|err| format!("cannot parse closure: {err}"))?;
    let digests = dag.digests();
    let mut out = BTreeMap::new();
    for target in targets {
        let Some(constant) = find_exact_constant(&dag, target) else {
            return Err(format!("verified closure is missing target {target}"));
        };
        if !constant.is_theorem() {
            return Err(format!("verified closure target {target} is not a theorem"));
        }
        out.insert(target.clone(), hex::encode(digests.signature(constant)));
    }
    Ok(out)
}
