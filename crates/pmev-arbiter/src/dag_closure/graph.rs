use std::collections::{HashMap, HashSet, VecDeque};

use super::{ClosureError, ClosureModule, ModuleKind};

pub(super) struct Graph {
    /// Definition modules first, every module after its dependencies.
    pub(super) order: Vec<usize>,
    /// Direct and indirect dependencies.
    pub(super) upstream: Vec<HashSet<usize>>,
    pub(super) root: usize,
}

impl Graph {
    pub(super) fn new(modules: &[ClosureModule<'_>], root: &str) -> Result<Self, ClosureError> {
        let graph = |why: String| ClosureError::Graph(why);
        let mut by_name = HashMap::new();
        let mut theorems = HashSet::new();
        for (index, module) in modules.iter().enumerate() {
            if by_name.insert(module.name, index).is_some() {
                return Err(graph(format!("{} is given twice", module.name)));
            }
            if let ModuleKind::Proof { theorems: own } = &module.kind {
                if let Some(twice) = own.iter().find(|name| !theorems.insert(**name)) {
                    return Err(graph(format!("theorem {twice} is given twice")));
                }
            }
        }
        let root = match by_name.get(root) {
            Some(&index) if modules[index].kind != ModuleKind::Definitions => index,
            Some(_) => return Err(graph(format!("the root {root} proves nothing"))),
            None => return Err(graph(format!("the root {root} is missing"))),
        };
        let mut deps = vec![HashSet::new(); modules.len()];
        let mut users = vec![Vec::new(); modules.len()];
        for (index, module) in modules.iter().enumerate() {
            for name in &module.deps {
                let &dep = by_name.get(name).ok_or_else(|| {
                    graph(format!("{} needs {name}, which is missing", module.name))
                })?;
                if module.kind == ModuleKind::Definitions
                    && modules[dep].kind != ModuleKind::Definitions
                {
                    let module = module.name;
                    return Err(graph(format!("the definitions {module} need proof {name}")));
                }
                if deps[index].insert(dep) {
                    users[dep].push(index);
                }
            }
        }
        let mut waiting: Vec<usize> = deps.iter().map(HashSet::len).collect();
        let mut ready: VecDeque<usize> = (0..modules.len()).filter(|i| waiting[*i] == 0).collect();
        let mut order = Vec::with_capacity(modules.len());
        let mut upstream = vec![HashSet::new(); modules.len()];
        while let Some(index) = ready.pop_front() {
            order.push(index);
            let mut all = deps[index].clone();
            for dep in &deps[index] {
                all.extend(&upstream[*dep]);
            }
            upstream[index] = all;
            for &user in &users[index] {
                waiting[user] -= 1;
                if waiting[user] == 0 {
                    ready.push_back(user);
                }
            }
        }
        if let Some(index) = waiting.iter().position(|left| *left > 0) {
            let module = modules[index].name;
            return Err(graph(format!("{module} is on or behind a cycle")));
        }
        if let Some(extra) = (0..modules.len()).find(|i| *i != root && !upstream[root].contains(i))
        {
            let (extra, root) = (modules[extra].name, modules[root].name);
            return Err(graph(format!("{extra} is not upstream of {root}")));
        }
        order.sort_by_key(|index| modules[*index].kind != ModuleKind::Definitions);
        Ok(Self {
            order,
            upstream,
            root,
        })
    }
}
