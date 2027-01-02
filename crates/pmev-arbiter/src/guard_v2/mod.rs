//! Text guard in front of the compiler: import header, token rules, frozen
//! signature match, expected-type injection and axiom report parsing.
//!
//! **This is a pre-filter and never evidence of soundness.** It reads text, not
//! kernel terms. The compile it prepares runs on an edge machine that may be
//! compromised, so its diagnostics, axiom reports included, can be forged, and an
//! imported module can hold a declaration the kernel never checked. A formal
//! `passed` must come from the central kernel and the statement lock. Passing the
//! guard means only that the job is worth compiling. [`GuardedSource::frozen_statement`]
//! gives the statement lock its input: a file the center compiles itself.
//!
//! Accept and reject decisions, failure classes, the assembled source and the
//! detail text follow ProofMesh-Verifier `8326f0f` (`pm-domain/src/lean_guard.rs`,
//! `pm-executor/src/{guard,scope,probe,verification}.rs`), with the axiom report
//! parser of `42d4ff0`. The intentional differences, which a shadow run reports as
//! diverging verdicts:
//!
//! 1. Comments that Lean and the old text mask delimit differently are
//!    `proof_rejected`. The old mask starts a comment inside the tokens of
//!    [`header::ABSORBING_TOKENS`] when `-` follows, reads the character after `/-` that Lean skips, and
//!    treats `/--/` as closed. Code hidden that way escaped every scope check.
//! 2. The reserved name `proofMeshExecutorExpectedType` is refused anywhere in the
//!    source, comments included. The old guard searched only the masked text.
//! 3. Axiom audits refuse diagnostics above [`MAX_DIAGNOSTIC_BYTES`].
//! 4. Token checks operate on agreed, comment-masked code. Denied identifier
//!    families are anchored to a name component, not arbitrary substrings.
//!
//! Known false rejections are kept for parity: theorem names containing `'` or
//! starting with `_`, and signatures using `Type _`.

mod diagnostics;
mod frozen;
mod header;
mod tokens;

pub use diagnostics::{audit_axiom_reports, parse_axiom_reports};
use frozen::{binding_position, match_frozen_signatures, resolve_scope};
use header::{
    check_import_header, is_listed, is_mathlib, mask_comments_like_lean, opens_shared_block,
};
use tokens::{mask_placeholders, strict_lean_tokens};

use pmev_contract::pm_v1::{
    valid_signature_sizes, FailureClass, LeanPayload, MAX_DETAIL_LEN, MAX_SIGNATURES,
};
use std::{collections::BTreeSet, fmt};

pub const MAX_COMMUNITY_IMPORTS: usize = 32;
/// The old executor stopped at 64 KiB of output; anything near this is not a report.
pub const MAX_DIAGNOSTIC_BYTES: usize = 1024 * 1024;
pub const ALLOWED_AXIOMS: [&str; 3] = ["propext", "Classical.choice", "Quot.sound"];
/// Options the assembled source must be compiled with, next to `-M`, `-j` and `--stdin`.
pub const LEAN_OPTIONS: [&str; 2] = ["-DmaxHeartbeats=400000", "-DautoImplicit=false"];

const EXPECTED_TYPE: &str = "proofMeshExecutorExpectedType";
const VERSION_MARKER: &str = "ProofMeshSelfcheckLean:";
const TEMPLATE_MARKER: &str = "ProofMeshBenchmarkLeanStarted";
const QUIET_SECTION: &str =
    "section\nset_option linter.unusedVariables false\nset_option linter.deprecated false\n";

/// `class` is `ProofRejected` when the submission is at fault and `Environment`
/// when the job cannot be judged. `detail` fits the receipt field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardRejection {
    pub class: FailureClass,
    pub detail: String,
}

impl GuardRejection {
    fn new(class: FailureClass, message: &str) -> Self {
        Self {
            class,
            detail: bounded_detail(message),
        }
    }
    fn proof(message: &str) -> Self {
        Self::new(FailureClass::ProofRejected, message)
    }
    fn environment(message: &str) -> Self {
        Self::new(FailureClass::Environment, message)
    }
}

impl fmt::Display for GuardRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.detail)
    }
}

impl std::error::Error for GuardRejection {}

#[derive(Debug, Clone, Copy)]
pub struct GuardInput<'a> {
    pub capability: &'a str,
    pub source: &'a str,
    /// Frozen declarations from the Host, without the assignment.
    pub signatures: &'a [String],
    /// Baseline modules are importable even when this is empty.
    pub allowed_imports: &'a BTreeSet<String>,
    pub target_module: Option<&'a str>,
    /// Draft jobs may keep `sorry`; their axioms are not audited.
    pub allow_sorry: bool,
}

impl<'a> GuardInput<'a> {
    /// An absent allowlist grants nothing beyond the baseline, as before.
    pub fn from_payload(payload: &'a LeanPayload) -> Self {
        static EMPTY: BTreeSet<String> = BTreeSet::new();
        Self {
            capability: &payload.request.capability,
            source: &payload.source,
            signatures: &payload.signatures,
            allowed_imports: payload.allowed_imports.as_ref().unwrap_or(&EMPTY),
            target_module: payload.target_module.as_deref(),
            allow_sorry: payload.allow_sorry,
        }
    }

    /// Actual header imports for placement hints. Invalid or ambiguous headers
    /// yield no hint. The full [`guard`] still runs before assignment.
    pub fn checked_imports(&self) -> Option<Vec<String>> {
        let header = check_import_header(self.source, self.allowed_imports, self.target_module);
        if !header.errors.0.is_empty() {
            return None;
        }
        let masked = header.masked?;
        // Only a source with masked comments needs the second lexer's opinion.
        if masked != self.source && mask_comments_like_lean(self.source)? != masked {
            return None;
        }
        Some(header.imports)
    }
}

/// A source that passed the text rules, with the checks to compile next to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardedSource {
    /// Complete input for `lean --stdin`.
    pub assembled: String,
    /// Qualified constant of each signature, in the same order. Not always
    /// `ProofMesh.Node_<id>.goal`: named leaves and merged roots keep their own name.
    pub target_constants: Vec<String>,
    /// Header imports in source order.
    pub imports: Vec<String>,
    /// The part of `assembled` that compares every target with its expected type. It
    /// refers to names bound earlier in `assembled` and is meaningless without it.
    pub frozen_type_check_snippet: String,
    frozen: Result<FrozenStatement, GuardRejection>,
    allow_sorry: bool,
    insert_after_line: usize,
    injected_lines: usize,
}

/// The statements without anything the submitter wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrozenStatement {
    /// Complete Lean file and an exact byte prefix of [`GuardedSource::assembled`]:
    /// imports, the Host's `ProofMesh.Shared` block and one expected type per
    /// signature. Under one module name both files define the same constants here.
    pub source: String,
    /// In the order of the signatures.
    pub targets: Vec<FrozenTarget>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrozenTarget {
    /// Qualified name of the theorem.
    pub constant: String,
    /// Short name of the `private abbrev` whose *value* is the expected type. The
    /// kernel has to decide whether the theorem's type is definitionally equal: the
    /// terms can differ, because Lean abstracts nested proofs in one of them only.
    pub expected_type: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AxiomReport<'a> {
    pub name: &'a str,
    pub axioms: Vec<&'a str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AxiomParseError {
    Malformed,
    Ambiguous,
}

/// Run every text rule and assemble the source to compile.
pub fn guard(input: &GuardInput<'_>) -> Result<GuardedSource, GuardRejection> {
    if input.signatures.is_empty()
        || !valid_signature_sizes(input.signatures, input.capability, input.target_module)
    {
        return Err(GuardRejection::environment(
            "invalid frozen declaration set",
        ));
    }
    let source = input.source;
    let header = check_import_header(source, input.allowed_imports, input.target_module);
    let masked = match header.masked {
        Some(masked) if header.errors.0.is_empty() => masked,
        _ => return Err(GuardRejection::proof(&header.errors.0.join("\n"))),
    };
    // Never rely on a comment hiding a token unless both lexers agree. Keep
    // the original source for assembly and the reserved-name check below.
    if mask_comments_like_lean(source).as_ref() != Some(&masked) {
        return Err(GuardRejection::proof(
            "comment delimiters are ambiguous: put spaces around \"--\", \"/-\" and \"-/\"",
        ));
    }
    if masked.contains("@[simp]") {
        return Err(GuardRejection::environment(
            "global simp normalization requires the legacy executor",
        ));
    }
    let issues = if input.allow_sorry {
        strict_lean_tokens(&mask_placeholders(&masked))
    } else {
        strict_lean_tokens(&masked)
    };
    if !issues.is_empty() {
        return Err(GuardRejection::proof(&issues.join("\n")));
    }
    let visible = masked.replace("\r\n", "\n");
    let (names, types) = match_frozen_signatures(&visible, input.signatures)?;
    let targets = if source.contains(EXPECTED_TYPE) {
        None
    } else {
        resolve_scope(&visible, &names)
    }
    .ok_or_else(|| GuardRejection::environment("unsupported or ambiguous declaration scope"))?;

    let (insert, insert_after_line) = binding_position(source, &masked);
    let mut bindings = String::new();
    if insert > 0 && !source[..insert].ends_with('\n') {
        bindings.push('\n');
    }
    bindings.push_str(QUIET_SECTION);
    for (idx, ty) in types.iter().enumerate() {
        bindings.push_str(&format!(
            "private abbrev {EXPECTED_TYPE}_{idx} : Prop := {ty}\n"
        ));
    }
    bindings.push_str("end\n");
    let mut checks = String::from(QUIET_SECTION);
    for (idx, target) in targets.iter().enumerate() {
        checks.push_str(&format!("example : {EXPECTED_TYPE}_{idx} := @{target}\n"));
    }
    checks.push_str("end\n");

    let mut assembled = format!(
        "{}{bindings}{}\n{checks}",
        &source[..insert],
        &source[insert..]
    );
    if input.allow_sorry {
        assembled.push_str(&format!("#check \"{TEMPLATE_MARKER}\"\n"));
    } else {
        for name in &targets {
            assembled.push_str(&format!("#print axioms {name}\n"));
        }
    }
    // Ties the version evidence to the compiler run that printed the report.
    assembled.push_str(&format!(
        "#eval IO.println (\"{VERSION_MARKER}\" ++ Lean.versionString)\n"
    ));
    let frozen = if let Some(name) = header
        .imports
        .iter()
        .find(|name| !is_mathlib(name) && !is_listed(name, input.allowed_imports))
    {
        // The submitter picks imports, and these pass the header rule unlisted.
        Err(GuardRejection::environment(&format!(
            "cannot freeze the statement: import {name} was not approved by the Host"
        )))
    } else if masked
        .split('\n')
        .skip(insert_after_line)
        .any(opens_shared_block)
    {
        Err(GuardRejection::environment(
            "cannot freeze the statement: ProofMesh.Shared is not a leading block",
        ))
    } else {
        Ok(FrozenStatement {
            source: format!("{}{bindings}", &source[..insert]),
            targets: targets
                .iter()
                .enumerate()
                .map(|(idx, target)| FrozenTarget {
                    constant: target.clone(),
                    expected_type: format!("{EXPECTED_TYPE}_{idx}"),
                })
                .collect(),
        })
    };
    Ok(GuardedSource {
        assembled,
        target_constants: targets,
        imports: header.imports,
        frozen,
        frozen_type_check_snippet: checks,
        allow_sorry: input.allow_sorry,
        insert_after_line,
        injected_lines: bindings.matches('\n').count(),
    })
}

impl GuardedSource {
    /// Input for the statement lock. Fails when frozen content cannot be told apart
    /// from the submitter's; such a job must not be signed as passed.
    pub fn frozen_statement(&self) -> Result<&FrozenStatement, &GuardRejection> {
        self.frozen.as_ref()
    }
}

/// Messages up to the detail limit. The rest could never be reported.
#[derive(Default)]
struct Issues(Vec<String>, usize);

impl Issues {
    fn push(&mut self, message: String) {
        if self.1 <= MAX_DETAIL_LEN {
            self.1 += message.len();
            self.0.push(message);
        }
    }
    fn full(&self) -> bool {
        self.1 > MAX_DETAIL_LEN
    }
}

fn bounded_detail(message: &str) -> String {
    let mut kept = String::new();
    for (idx, line) in message
        .lines()
        .filter(|line| !line.starts_with(VERSION_MARKER))
        .enumerate()
    {
        if kept.len() > 4 * MAX_DETAIL_LEN {
            break;
        }
        if idx > 0 {
            kept.push('\n');
        }
        kept.extend(line.chars().take(MAX_DETAIL_LEN));
    }
    let kept: String = kept.chars().take(MAX_DETAIL_LEN).collect();
    let mut kept = kept.trim();
    while kept.len() > MAX_DETAIL_LEN {
        let mut end = MAX_DETAIL_LEN;
        while !kept.is_char_boundary(end) {
            end -= 1;
        }
        kept = &kept[..end];
    }
    kept.to_owned()
}

fn space(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\x1c'..='\x1f')
}

fn ascii_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

#[cfg(test)]
mod lean_tests;
#[cfg(test)]
mod tests;
