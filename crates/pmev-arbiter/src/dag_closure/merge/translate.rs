use std::collections::{HashMap, HashSet};

use pmev_contract::kproof_meta::dag::{
    put_list, put_string, put_varint, Constant, ConstantKind, Expr, KproofDag, Level, Name,
};

use super::{put_indices, Merge, Placed, Stop, PREFIX};

const UNSET: u32 = u32::MAX;

/// An input file and where its entries are in the new one.
pub(super) struct File<'d, 'a> {
    dag: &'d KproofDag<'a>,
    /// New index of each name, unchanged. `UNSET` until it is asked for.
    names: Vec<u32>,
    levels: Vec<u32>,
    exprs: Vec<u32>,
    /// New name of each declaration, by its old name. Both are indices of the new file.
    pub(super) renamed: HashMap<u32, u32>,
    pub(super) borrowed: HashSet<u32>,
}

impl<'d, 'a> File<'d, 'a> {
    pub(super) fn new(dag: &'d KproofDag<'a>) -> Self {
        let mut names = vec![UNSET; dag.names().len()];
        names[0] = 0;
        Self {
            dag,
            names,
            levels: Vec::new(),
            exprs: Vec::new(),
            renamed: HashMap::new(),
            borrowed: HashSet::new(),
        }
    }

    pub(super) fn name(&mut self, merge: &mut Merge, index: u32) -> Result<u32, Stop> {
        let mut path = Vec::new();
        let mut at = index;
        while self.names[at as usize] == UNSET {
            path.push(at);
            at = parent(self.dag.names()[at as usize]);
        }
        let mut new = self.names[at as usize];
        for at in path.into_iter().rev() {
            new = component(merge, new, self.dag.names()[at as usize])?;
            self.names[at as usize] = new;
        }
        Ok(new)
    }

    /// The name below `PREFIX.module`. Different names stay different, whatever their module,
    /// and the last components, by which kernels name recursors, are kept.
    pub(super) fn graft(&self, merge: &mut Merge, index: u32, module: usize) -> Result<u32, Stop> {
        let mut path = Vec::new();
        let mut at = index;
        while at != 0 {
            path.push(at);
            at = parent(self.dag.names()[at as usize]);
        }
        let mut number = Vec::new();
        put_varint(&mut number, module as u64);
        let mut new = component(merge, 0, Name::Str(0, PREFIX))?;
        new = component(merge, new, Name::Num(0, &number))?;
        for at in path.into_iter().rev() {
            new = component(merge, new, self.dag.names()[at as usize])?;
        }
        Ok(new)
    }

    /// The new name of a constant that the file refers to.
    fn constant(&mut self, merge: &mut Merge, index: u32) -> Result<u32, Stop> {
        let name = self.name(merge, index)?;
        if let Some(new) = self.renamed.get(&name) {
            return Ok(*new);
        }
        self.borrowed.insert(name);
        Ok(name)
    }

    fn constants(&mut self, merge: &mut Merge, list: &[u32]) -> Result<Vec<u64>, Stop> {
        list.iter()
            .map(|name| self.constant(merge, *name).map(u64::from))
            .collect()
    }

    /// Fills `levels` and `exprs`. Expressions that no declaration uses are left out.
    pub(super) fn translate(&mut self, merge: &mut Merge) -> Result<(), Stop> {
        let mut entry = Vec::new();
        self.levels.push(0);
        for level in &self.dag.levels()[1..] {
            entry.clear();
            let (tag, parts) = match *level {
                Level::Zero => {
                    self.levels.push(0);
                    continue;
                }
                Level::Succ(a) => (1, vec![self.levels[a as usize]]),
                Level::Max(a, b) => (2, vec![self.levels[a as usize], self.levels[b as usize]]),
                Level::IMax(a, b) => (3, vec![self.levels[a as usize], self.levels[b as usize]]),
                Level::Param(name) => (4, vec![self.name(merge, name)?]),
            };
            entry.push(tag);
            put_indices(&mut entry, &parts);
            self.levels.push(merge.levels.intern(&entry)?);
        }

        let mut wanted = vec![false; self.dag.expr_count()];
        for constant in self.dag.constants() {
            for index in constant.exprs() {
                wanted[index as usize] = true;
            }
        }
        for index in (0..wanted.len()).rev() {
            if wanted[index] {
                for child in self.dag.expr(index as u32).children() {
                    wanted[child as usize] = true;
                }
            }
        }
        self.exprs = vec![UNSET; wanted.len()];
        for index in (0..wanted.len()).filter(|index| wanted[*index]) {
            entry.clear();
            let expr = self.dag.expr(index as u32);
            let parts: Vec<u32> = expr.children().map(|c| self.exprs[c as usize]).collect();
            match &expr {
                Expr::BVar(index) => {
                    entry.push(0);
                    put_indices(&mut entry, &[*index]);
                }
                Expr::Sort(level) => {
                    entry.push(1);
                    put_indices(&mut entry, &[self.levels[*level as usize]]);
                }
                Expr::Const { name, levels } => {
                    entry.push(2);
                    let name = self.constant(merge, *name)?;
                    put_indices(&mut entry, &[name]);
                    let levels: Vec<u64> = levels
                        .iter()
                        .map(|level| self.levels[*level as usize].into())
                        .collect();
                    put_list(&mut entry, &levels);
                }
                Expr::App(..) => {
                    entry.push(3);
                    put_indices(&mut entry, &parts);
                }
                // Binder names and annotations mean nothing to the kernel and are dropped.
                Expr::Lam { .. } | Expr::Forall { .. } => {
                    entry.push(if matches!(expr, Expr::Lam { .. }) {
                        4
                    } else {
                        5
                    });
                    put_indices(&mut entry, &[0, parts[0], parts[1], 0]);
                }
                Expr::Let { .. } => {
                    entry.push(6);
                    put_indices(&mut entry, &[0, parts[0], parts[1], parts[2], 0]);
                }
                Expr::Nat(digits) => {
                    entry.push(7);
                    entry.extend_from_slice(digits);
                }
                Expr::Str(text) => {
                    entry.push(8);
                    put_string(&mut entry, text);
                }
                Expr::Proj { name, index, .. } => {
                    entry.push(9);
                    let name = self.constant(merge, *name)?;
                    put_indices(&mut entry, &[name, *index, parts[0]]);
                }
            }
            self.exprs[index] = merge.exprs.intern(&entry)?;
        }
        Ok(())
    }

    /// The declaration as it reads in the new file, and its new name.
    pub(super) fn place(
        &mut self,
        merge: &mut Merge,
        constant: &Constant,
    ) -> Result<(u32, Placed), Stop> {
        let new = self.constant(merge, constant.name)?;
        let ty = self.exprs[constant.ty as usize];
        let mut level_params = Vec::with_capacity(constant.level_params.len());
        for name in &constant.level_params {
            level_params.push(self.name(merge, *name)?);
        }
        let mut out = Vec::new();
        out.push(match constant.kind {
            ConstantKind::Theorem { .. } => 0,
            ConstantKind::Definition { .. } => 1,
            ConstantKind::Opaque { .. } => 2,
            ConstantKind::Axiom { .. } => 3,
            ConstantKind::Inductive { .. } => 4,
            ConstantKind::Constructor { .. } => 5,
            ConstantKind::Recursor { .. } => 6,
        });
        put_indices(&mut out, &[new]);
        let params: Vec<u64> = level_params.iter().map(|p| u64::from(*p)).collect();
        put_list(&mut out, &params);
        put_indices(&mut out, &[ty]);
        match &constant.kind {
            ConstantKind::Theorem { value, all } => {
                put_indices(&mut out, &[self.exprs[*value as usize]]);
                put_list(&mut out, &self.block(merge, all)?);
            }
            ConstantKind::Definition {
                value,
                hints,
                safety,
                all,
            } => {
                put_indices(&mut out, &[self.exprs[*value as usize]]);
                out.push(hints.0);
                put_indices(&mut out, &[hints.1]);
                out.push(*safety);
                put_list(&mut out, &self.block(merge, all)?);
            }
            ConstantKind::Opaque {
                value,
                is_unsafe,
                all,
            } => {
                put_indices(&mut out, &[self.exprs[*value as usize]]);
                out.push((*is_unsafe).into());
                put_list(&mut out, &self.block(merge, all)?);
            }
            ConstantKind::Axiom { is_unsafe } => out.push((*is_unsafe).into()),
            ConstantKind::Inductive {
                params,
                indices,
                all,
                ctors,
                nested,
                is_rec,
                is_unsafe,
                is_reflexive,
            } => {
                put_varint(&mut out, *params);
                put_varint(&mut out, *indices);
                put_list(&mut out, &self.constants(merge, all)?);
                put_list(&mut out, &self.constants(merge, ctors)?);
                put_varint(&mut out, *nested);
                out.extend([is_rec, is_unsafe, is_reflexive].map(|flag| u8::from(*flag)));
            }
            ConstantKind::Constructor {
                inductive,
                index,
                params,
                fields,
                is_unsafe,
            } => {
                let inductive = self.constant(merge, *inductive)?;
                put_indices(&mut out, &[inductive]);
                for number in [index, params, fields] {
                    put_varint(&mut out, *number);
                }
                out.push((*is_unsafe).into());
            }
            ConstantKind::Recursor {
                all,
                counts,
                rules,
                k,
                is_unsafe,
            } => {
                put_list(&mut out, &self.constants(merge, all)?);
                for count in counts {
                    put_varint(&mut out, *count);
                }
                put_varint(&mut out, rules.len() as u64);
                for rule in rules {
                    let ctor = self.constant(merge, rule.ctor)?;
                    put_indices(&mut out, &[ctor]);
                    put_varint(&mut out, rule.fields);
                    put_indices(&mut out, &[self.exprs[rule.rhs as usize]]);
                }
                out.extend([u8::from(*k), u8::from(*is_unsafe)]);
            }
        }
        let placed = Placed {
            bytes: out,
            level_params,
            ty,
            definers: Vec::new(),
        };
        Ok((new, placed))
    }

    /// The names declared together with a definition. The export leaves out unsafe ones, so
    /// they need not be declared.
    fn block(&mut self, merge: &mut Merge, all: &[u32]) -> Result<Vec<u64>, Stop> {
        all.iter()
            .map(|index| {
                let name = self.name(merge, *index)?;
                Ok(self.renamed.get(&name).copied().unwrap_or(name).into())
            })
            .collect()
    }
}

fn parent(name: Name<'_>) -> u32 {
    match name {
        Name::Anonymous => 0,
        Name::Str(parent, _) | Name::Num(parent, _) => parent,
    }
}

/// The name with the last component of `name` below `parent`, an index of the new file.
fn component(merge: &mut Merge, parent: u32, name: Name<'_>) -> Result<u32, Stop> {
    let mut entry = Vec::new();
    match name {
        Name::Anonymous => return Ok(parent),
        Name::Str(_, text) => {
            entry.push(1);
            put_indices(&mut entry, &[parent]);
            put_string(&mut entry, text);
        }
        Name::Num(_, digits) => {
            entry.push(2);
            put_indices(&mut entry, &[parent]);
            entry.extend_from_slice(digits);
        }
    }
    merge.names.intern(&entry)
}
