use super::{Constant, ConstantKind, Digest, Digests, Expr, KproofDag, Level, Name};
use sha2::{Digest as _, Sha256};
use std::collections::HashMap;

impl<'a> KproofDag<'a> {
    pub fn digests(&self) -> Digests<'_, 'a> {
        let mut names: Vec<Digest> = Vec::with_capacity(self.names.len());
        for name in &self.names {
            let digest = match *name {
                Name::Anonymous => hash(0, &[], &[]),
                Name::Str(parent, text) => hash(1, &[&names[parent as usize]], text.as_bytes()),
                Name::Num(parent, digits) => hash(2, &[&names[parent as usize]], digits),
            };
            names.push(digest);
        }
        let mut levels: Vec<Digest> = Vec::with_capacity(self.levels.len());
        for level in &self.levels {
            let at = |index: u32| &levels[index as usize];
            let digest = match *level {
                Level::Zero => hash(10, &[], &[]),
                Level::Succ(a) => hash(11, &[at(a)], &[]),
                Level::Max(a, b) => hash(12, &[at(a), at(b)], &[]),
                Level::IMax(a, b) => hash(13, &[at(a), at(b)], &[]),
                Level::Param(name) => hash(14, &[&names[name as usize]], &[]),
            };
            levels.push(digest);
        }
        Digests {
            dag: self,
            names,
            levels,
        }
    }
}

impl Digests<'_, '_> {
    pub fn name(&self, index: u32) -> Digest {
        self.names[index as usize]
    }

    /// Digest of everything the given declarations consist of, in the given order.
    pub fn constants(&self, constants: &[&Constant]) -> Vec<Digest> {
        let exprs = self.exprs(constants.iter().flat_map(|constant| constant.exprs()));
        constants
            .iter()
            .map(|constant| self.constant(constant, &exprs))
            .collect()
    }

    /// Digest of the name, the universe parameters and the type. A theorem and an axiom that
    /// states it have the same one.
    pub fn signature(&self, constant: &Constant) -> Digest {
        let axiom = Constant {
            kind: ConstantKind::Axiom { is_unsafe: false },
            ..constant.clone()
        };
        self.constants(&[&axiom])[0]
    }

    fn exprs(&self, roots: impl Iterator<Item = u32>) -> HashMap<u32, Digest> {
        let mut wanted = vec![false; self.dag.exprs.len()];
        for root in roots {
            wanted[root as usize] = true;
        }
        // Children come before their parents in the table.
        for index in (0..wanted.len()).rev() {
            if wanted[index] {
                for child in self.dag.expr(index as u32).children() {
                    wanted[child as usize] = true;
                }
            }
        }
        let mut out = HashMap::new();
        for index in (0..wanted.len() as u32).filter(|index| wanted[*index as usize]) {
            let expr = self.dag.expr(index);
            let children: Vec<Digest> = expr.children().map(|child| out[&child]).collect();
            let children: Vec<&Digest> = children.iter().collect();
            let digest = match &expr {
                Expr::BVar(index) => hash(20, &[], &index.to_le_bytes()),
                Expr::Sort(level) => hash(21, &[&self.levels[*level as usize]], &[]),
                Expr::Const { name, levels } => {
                    let mut parts = vec![&self.names[*name as usize]];
                    parts.extend(levels.iter().map(|level| &self.levels[*level as usize]));
                    hash(22, &parts, &[])
                }
                Expr::App(..) => hash(23, &children, &[]),
                Expr::Lam { .. } => hash(24, &children, &[]),
                Expr::Forall { .. } => hash(25, &children, &[]),
                Expr::Let { .. } => hash(26, &children, &[]),
                Expr::Nat(digits) => hash(27, &[], digits),
                Expr::Str(text) => hash(28, &[], text.as_bytes()),
                Expr::Proj { name, index, .. } => hash(
                    29,
                    &[&self.names[*name as usize], children[0]],
                    &index.to_le_bytes(),
                ),
            };
            out.insert(index, digest);
        }
        out
    }

    fn constant(&self, constant: &Constant, exprs: &HashMap<u32, Digest>) -> Digest {
        let names = |list: &[u32]| {
            let parts: Vec<&Digest> = list.iter().map(|n| &self.names[*n as usize]).collect();
            hash(30, &parts, &[])
        };
        let numbers = |list: &[u64]| {
            let bytes: Vec<u8> = list.iter().flat_map(|n| n.to_le_bytes()).collect();
            hash(31, &[], &bytes)
        };
        let mut parts = vec![
            self.name(constant.name),
            names(&constant.level_params),
            exprs[&constant.ty],
        ];
        let tag = match &constant.kind {
            ConstantKind::Theorem { value, all } => {
                parts.extend([exprs[value], names(all)]);
                40
            }
            ConstantKind::Definition {
                value,
                hints,
                safety,
                all,
            } => {
                let flags = numbers(&[hints.0.into(), hints.1.into(), (*safety).into()]);
                parts.extend([exprs[value], flags, names(all)]);
                41
            }
            ConstantKind::Opaque {
                value,
                is_unsafe,
                all,
            } => {
                parts.extend([exprs[value], numbers(&[(*is_unsafe).into()]), names(all)]);
                42
            }
            ConstantKind::Axiom { is_unsafe } => {
                parts.push(numbers(&[(*is_unsafe).into()]));
                43
            }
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
                let flags = [is_rec, is_unsafe, is_reflexive].map(|flag| u64::from(*flag));
                parts.extend([
                    numbers(&[*params, *indices, *nested, flags[0], flags[1], flags[2]]),
                    names(all),
                    names(ctors),
                ]);
                44
            }
            ConstantKind::Constructor {
                inductive,
                index,
                params,
                fields,
                is_unsafe,
            } => {
                parts.extend([
                    self.name(*inductive),
                    numbers(&[*index, *params, *fields, (*is_unsafe).into()]),
                ]);
                45
            }
            ConstantKind::Recursor {
                all,
                counts,
                rules,
                k,
                is_unsafe,
            } => {
                parts.extend([
                    names(all),
                    numbers(counts),
                    numbers(&[(*k).into(), (*is_unsafe).into()]),
                ]);
                for rule in rules {
                    parts.extend([
                        self.name(rule.ctor),
                        numbers(&[rule.fields]),
                        exprs[&rule.rhs],
                    ]);
                }
                46
            }
        };
        let parts: Vec<&Digest> = parts.iter().collect();
        hash(tag, &parts, &[])
    }
}

/// `tag` fixes the meaning, the count separates `parts` from `data`.
fn hash(tag: u8, parts: &[&Digest], data: &[u8]) -> Digest {
    let mut hasher = Sha256::new();
    hasher.update([tag]);
    hasher.update((parts.len() as u64).to_le_bytes());
    for part in parts {
        hasher.update(part);
    }
    hasher.update(data);
    hasher.finalize().into()
}
