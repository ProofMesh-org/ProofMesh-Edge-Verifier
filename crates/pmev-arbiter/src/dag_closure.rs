//! Joins the reviewed proofs of several modules into one `.kproof` (D30).
//!
//! Each proof module was checked with the theorems it takes from other modules declared as
//! axioms. Here those axioms are replaced by the theorems, so that the whole can be checked
//! once more without them. Constants of definition modules and public theorems keep their
//! names. All other constants of a module that is not the root are moved below a prefix of
//! their own.
//!
//! # This file is not trusted
//!
//! Its result is a proposal, to be handled like a file from an edge worker. It must go through
//! [`Frozen::lock`] and both kernels, and `Frozen` must be built with
//! [`Frozen::from_kproofs`] from the center's own exports, never from anything this file
//! returned. Then the verdict rests on the following, none of which depends on how the file
//! came about:
//!
//! - the lock compares every definition the root statement rests on with the center's, and
//!   appends a witness that the root theorem has the frozen type;
//! - it refuses axioms, so a seal that was left over cannot pass;
//! - the kernels check every declaration from the base up, by its content. A wrong renaming,
//!   a lost constant or a theorem that does not have the sealed type either fails there or
//!   leaves another valid proof of the same statement.
//!
//! The checks below serve to name the cause early. Only the outcome "not accepted" can depend
//! on them.
//!
//! [`Frozen::lock`]: crate::statement_lock::Frozen::lock
//! [`Frozen::from_kproofs`]: crate::statement_lock::Frozen::from_kproofs

mod graph;
mod merge;

use std::fmt;

#[cfg(test)]
use pmev_contract::kproof_meta::dag::{Constant, ConstantKind, KproofDag};
use pmev_contract::kproof_meta::MAX_KPROOF_BYTES;

use graph::Graph;
#[cfg(test)]
use merge::put_indices;
use merge::Merge;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModuleKind<'a> {
    /// Compiled by the center. Visible to other modules as a whole.
    Definitions,
    /// Other modules see only these theorems, given by their full names.
    Proof { theorems: Vec<&'a str> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClosureModule<'a> {
    pub name: &'a str,
    /// Direct dependencies among the given modules.
    pub deps: Vec<&'a str>,
    pub kind: ModuleKind<'a>,
    /// For definitions the center's export, for a proof module what [`assemble`] returned.
    /// The result of an earlier [`merge`] does not fit, because helpers were renamed there.
    pub kproof: &'a [u8],
}

/// None of these says that a submitted proof is wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClosureError {
    /// The modules do not form a complete, acyclic graph.
    Graph(String),
    /// Beyond what the center can check.
    TooLarge(String),
    /// The files do not fit together.
    Module { module: String, why: String },
}

impl fmt::Display for ClosureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Graph(why) => write!(f, "module graph: {why}"),
            Self::TooLarge(why) => write!(f, "closure too large: {why}"),
            Self::Module { module, why } => write!(f, "module {module}: {why}"),
        }
    }
}

impl std::error::Error for ClosureError {}

/// Adds to the export of a proof module what it imports: the definition modules and the sealed
/// theorems of all modules upstream, direct or not, as exported by the center. The result
/// declares the sealed theorems as axioms and is meant for [`merge`].
pub fn assemble(own: &[u8], upstream: &[&[u8]]) -> Result<Vec<u8>, ClosureError> {
    let total: u64 = upstream.iter().chain([&own]).map(|f| f.len() as u64).sum();
    if total > MAX_KPROOF_BYTES {
        return Err(too_many_bytes(total));
    }
    let mut merge = Merge::new(0);
    for (index, bytes) in upstream.iter().chain([&own]).enumerate() {
        let label = if index == upstream.len() {
            "to assemble".into()
        } else {
            format!("upstream #{index}")
        };
        merge
            .append(bytes, index == upstream.len())
            .map_err(|stop| stop.at(&label))?;
    }
    merge.finish().map_err(|stop| stop.at("to assemble"))
}

fn too_many_bytes(total: u64) -> ClosureError {
    ClosureError::TooLarge(format!(
        "the modules have {total} bytes, the limit is {MAX_KPROOF_BYTES}"
    ))
}

/// Returns one file with the proofs of all modules and no axioms. The constants of `root`
/// keep their names, because the statement lock looks for them.
pub fn merge(modules: &[ClosureModule<'_>], root: &str) -> Result<Vec<u8>, ClosureError> {
    let graph = Graph::new(modules, root)?;
    let total: u64 = modules.iter().map(|m| m.kproof.len() as u64).sum();
    if total > MAX_KPROOF_BYTES {
        return Err(too_many_bytes(total));
    }
    let mut merge = Merge::new(modules.len());
    for &index in &graph.order {
        let module = &modules[index];
        merge
            .add(index, module, &graph.upstream[index], index == graph.root)
            .map_err(|stop| stop.at(module.name))?;
    }
    for (index, module) in modules.iter().enumerate() {
        merge
            .check_borrowed(index, &graph.upstream[index])
            .map_err(|stop| stop.at(module.name))?;
    }
    merge.finish().map_err(|stop| stop.at(root))
}

#[cfg(test)]
mod tests;
