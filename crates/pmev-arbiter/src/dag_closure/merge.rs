mod translate;

use std::collections::hash_map::{DefaultHasher, Entry};
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};

use pmev_contract::kproof_meta::dag::{
    put_varint, KproofDag, Name, MAX_KPROOF_CONSTANTS, MAX_KPROOF_EXPRS, MAX_KPROOF_LEVELS,
};
use pmev_contract::kproof_meta::{KPROOF_MAGIC, MAX_KPROOF_BYTES, MAX_KPROOF_NAMES};

use super::{ClosureError, ClosureModule, ModuleKind};
use crate::statement_lock::Reach;
use translate::File;

/// Everything below it was renamed by this file. No input may use it.
const PREFIX: &str = "pmevClosure";

pub(super) enum Stop {
    TooLarge(String),
    Refused(String),
}

impl Stop {
    pub(super) fn at(self, module: &str) -> ClosureError {
        match self {
            Self::TooLarge(why) => ClosureError::TooLarge(why),
            Self::Refused(why) => ClosureError::Module {
                module: module.into(),
                why,
            },
        }
    }
}

/// A table of the new file that lists equal entries once, so that equal terms have equal
/// indices.
struct Table {
    bytes: Vec<u8>,
    ends: Vec<usize>,
    index: HashMap<u64, u32>,
    limit: u64,
}

impl Table {
    /// `implicit` entries come first and are not written.
    fn new(implicit: usize, limit: u64) -> Self {
        Self {
            bytes: Vec::new(),
            ends: vec![0; implicit],
            index: HashMap::new(),
            limit,
        }
    }

    fn entry(&self, index: u32) -> &[u8] {
        let index = index as usize;
        let start = index.checked_sub(1).map_or(0, |before| self.ends[before]);
        &self.bytes[start..self.ends[index]]
    }

    fn intern(&mut self, entry: &[u8]) -> Result<u32, Stop> {
        // Fixed keys keep the output reproducible. Entries with the same hash are compared,
        // and a second one is listed again, which at worst makes equal terms look different.
        let mut hasher = DefaultHasher::new();
        entry.hash(&mut hasher);
        let key = hasher.finish();
        if let Some(&known) = self.index.get(&key) {
            if self.entry(known) == entry {
                return Ok(known);
            }
        }
        if self.ends.len() as u64 >= self.limit
            || (self.bytes.len() + entry.len()) as u64 > MAX_KPROOF_BYTES
        {
            return Err(Stop::TooLarge(format!(
                "a table exceeds {} entries or {MAX_KPROOF_BYTES} bytes",
                self.limit
            )));
        }
        let index = self.ends.len() as u32;
        self.bytes.extend_from_slice(entry);
        self.ends.push(self.bytes.len());
        self.index.entry(key).or_insert(index);
        Ok(index)
    }
}

/// A declaration of the new file.
struct Placed {
    bytes: Vec<u8>,
    level_params: Vec<u32>,
    ty: u32,
    /// The definition modules that declare it. Empty for constants of proof modules.
    definers: Vec<usize>,
}

/// What becomes of a declaration of an input file.
#[derive(Clone, Copy, PartialEq)]
enum Fate {
    /// Goes into the new file.
    Keep,
    /// Stands for a theorem that is already there.
    Seal,
    /// Repeats a declaration that is already there.
    Repeat,
}

pub(super) struct Merge {
    names: Table,
    levels: Table,
    exprs: Table,
    placed: HashMap<u32, Placed>,
    order: Vec<u32>,
    /// By the new name of the theorem.
    owners: HashMap<u32, usize>,
    /// For each proof module, its declarations by their old and their new name.
    renamed: Vec<HashMap<u32, u32>>,
    /// Names that a module uses without declaring them.
    borrowed: Vec<HashSet<u32>>,
    module: u32,
}

impl Merge {
    pub(super) fn new(modules: usize) -> Self {
        Self {
            names: Table::new(1, MAX_KPROOF_NAMES),
            levels: Table::new(1, MAX_KPROOF_LEVELS),
            exprs: Table::new(0, MAX_KPROOF_EXPRS),
            placed: HashMap::new(),
            order: Vec::new(),
            owners: HashMap::new(),
            renamed: vec![HashMap::new(); modules],
            borrowed: vec![HashSet::new(); modules],
            module: 0,
        }
    }

    /// Copies all declarations under their own names.
    pub(super) fn append(&mut self, bytes: &[u8], own: bool) -> Result<(), Stop> {
        let dag = KproofDag::parse(bytes).map_err(|e| Stop::Refused(e.to_string()))?;
        let mut file = File::new(&dag);
        file.translate(self)?;
        for constant in dag.constants() {
            if own && constant.is_axiom() {
                let name = dag.display(constant.name);
                return Err(Stop::Refused(format!("{name} is an axiom")));
            }
            let (new, placed) = file.place(self, constant)?;
            match self.placed.entry(new) {
                Entry::Vacant(free) => {
                    free.insert(placed);
                    self.order.push(new);
                }
                Entry::Occupied(known) if known.get().bytes == placed.bytes => {}
                Entry::Occupied(_) => {
                    let name = dag.display(constant.name);
                    return Err(Stop::Refused(format!(
                        "{name} is declared twice, differently"
                    )));
                }
            }
        }
        self.check_size()?;
        if own {
            self.module = file.name(self, dag.module())?;
        }
        Ok(())
    }

    fn check_size(&self) -> Result<(), Stop> {
        if self.placed.len() as u64 > MAX_KPROOF_CONSTANTS {
            return Err(Stop::TooLarge(format!(
                "more than {MAX_KPROOF_CONSTANTS} declarations"
            )));
        }
        Ok(())
    }

    pub(super) fn add(
        &mut self,
        index: usize,
        module: &ClosureModule<'_>,
        upstream: &HashSet<usize>,
        is_root: bool,
    ) -> Result<(), Stop> {
        let dag = KproofDag::parse(module.kproof).map_err(|e| Stop::Refused(e.to_string()))?;
        if dag.find_name(&[Name::Str(0, PREFIX)]).is_some() {
            return Err(Stop::Refused(format!("the name {PREFIX} is reserved")));
        }
        let mut file = File::new(&dag);
        if is_root {
            self.module = file.name(self, dag.module())?;
        }

        let public = match &module.kind {
            ModuleKind::Definitions => &[][..],
            ModuleKind::Proof { theorems } => theorems,
        };
        let mut theorems = HashSet::new();
        for theorem in public {
            let parts: Vec<Name<'_>> = theorem.split('.').map(|s| Name::Str(0, s)).collect();
            let name = dag
                .find_name(&parts)
                .filter(|name| {
                    dag.constants()
                        .iter()
                        .any(|c| c.name == *name && c.is_theorem())
                })
                .ok_or_else(|| Stop::Refused(format!("{theorem} is not proved here")))?;
            theorems.insert(name);
        }

        let mut fates: HashMap<u32, Fate> = HashMap::new();
        let mut seals = Vec::new();
        for constant in dag.constants() {
            let shown = || dag.display(constant.name);
            let name = file.name(self, constant.name)?;
            if constant.is_axiom() {
                let owner = self.owners.get(&name).filter(|o| upstream.contains(o));
                let Some(&owner) = owner else {
                    return Err(Stop::Refused(format!(
                        "{} is an axiom, but no theorem of an upstream module",
                        shown()
                    )));
                };
                seals.push((constant.name, owner));
                fates.insert(constant.name, Fate::Seal);
                file.renamed.insert(name, name);
            } else if !constant.is_safe() {
                return Err(Stop::Refused(format!("{} is unsafe or partial", shown())));
            } else if theorems.contains(&constant.name) {
                fates.insert(constant.name, Fate::Keep);
                file.renamed.insert(name, name);
            } else if let Some(placed) = self.placed.get_mut(&name) {
                let own = module.kind == ModuleKind::Definitions;
                if own {
                    placed.definers.push(index);
                }
                if own || placed.definers.iter().any(|d| upstream.contains(d)) {
                    fates.insert(constant.name, Fate::Repeat);
                    file.renamed.insert(name, name);
                }
            }
        }
        // The type of a sealed theorem may rest on helpers that Lean generated along with it,
        // such as matchers. They are the same constants as those of the theorem's own module.
        let mut reach = Reach::new(&dag);
        for (seal, owner) in seals {
            for found in reach.extend(vec![seal]) {
                if fates.contains_key(&found) || reach.declaration(found).is_none() {
                    continue;
                }
                let name = file.name(self, found)?;
                let Some(&new) = self.renamed[owner].get(&name) else {
                    return Err(Stop::Refused(format!(
                        "the sealed type of {} uses {}, which its module does not have",
                        dag.display(seal),
                        dag.display(found)
                    )));
                };
                fates.insert(found, Fate::Repeat);
                file.renamed.insert(name, new);
            }
        }
        drop(reach);
        for constant in dag.constants() {
            if let Entry::Vacant(fate) = fates.entry(constant.name) {
                fate.insert(Fate::Keep);
                let name = file.name(self, constant.name)?;
                let new = if is_root || module.kind == ModuleKind::Definitions {
                    name
                } else {
                    file.graft(self, constant.name, index)?
                };
                file.renamed.insert(name, new);
            }
        }

        file.translate(self)?;
        for constant in dag.constants() {
            let (new, placed) = file.place(self, constant)?;
            let refused = |why: &str| {
                let name = dag.display(constant.name);
                Err(Stop::Refused(format!("{name} {why}")))
            };
            match (fates[&constant.name], self.placed.entry(new)) {
                (Fate::Keep, Entry::Vacant(free)) => {
                    let definers = match module.kind {
                        ModuleKind::Definitions => vec![index],
                        ModuleKind::Proof { .. } => Vec::new(),
                    };
                    free.insert(Placed { definers, ..placed });
                    self.order.push(new);
                    if theorems.contains(&constant.name) {
                        self.owners.insert(new, index);
                    }
                }
                (Fate::Keep, _) => return refused("is also declared by another module"),
                (Fate::Seal, Entry::Occupied(known)) => {
                    let known = known.get();
                    if known.ty != placed.ty || known.level_params != placed.level_params {
                        return refused("was sealed with another type than its theorem has");
                    }
                }
                (Fate::Repeat, Entry::Occupied(known)) if known.get().bytes == placed.bytes => {}
                _ => return refused("differs from the declaration of the same name upstream"),
            }
        }
        self.check_size()?;
        self.borrowed[index] = std::mem::take(&mut file.borrowed);
        self.renamed[index] = file.renamed;
        Ok(())
    }

    /// Names taken from elsewhere must come from the base or from definition modules upstream.
    /// Anything else was used without a seal whose type could be compared.
    pub(super) fn check_borrowed(
        &self,
        index: usize,
        upstream: &HashSet<usize>,
    ) -> Result<(), Stop> {
        for name in &self.borrowed[index] {
            let Some(placed) = self.placed.get(name) else {
                continue;
            };
            if !placed.definers.iter().any(|d| upstream.contains(d)) {
                return Err(Stop::Refused(
                    "it uses a constant of another module without a seal or a dependency".into(),
                ));
            }
        }
        Ok(())
    }

    pub(super) fn finish(self) -> Result<Vec<u8>, Stop> {
        let mut out = KPROOF_MAGIC.to_vec();
        for table in [&self.names, &self.levels, &self.exprs] {
            put_varint(&mut out, table.ends.len() as u64);
            out.extend_from_slice(&table.bytes);
        }
        put_varint(&mut out, self.module.into());
        put_varint(&mut out, 0);
        put_varint(&mut out, self.order.len() as u64);
        for name in &self.order {
            out.extend_from_slice(&self.placed[name].bytes);
        }
        if out.len() as u64 > MAX_KPROOF_BYTES {
            return Err(Stop::TooLarge(format!(
                "the result has {} bytes, the limit is {MAX_KPROOF_BYTES}",
                out.len()
            )));
        }
        Ok(out)
    }
}

pub(super) fn put_indices(out: &mut Vec<u8>, values: &[u32]) {
    for value in values {
        put_varint(out, u64::from(*value));
    }
}
