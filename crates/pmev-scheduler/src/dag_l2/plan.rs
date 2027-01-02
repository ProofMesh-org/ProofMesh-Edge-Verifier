use super::{
    put, sha256_hex, Manifest, ManifestError, Module, Plan, Role, KERNEL_AXIOMS,
    MAX_DAG_MODULE_SOURCE_BYTES, MAX_DEFINITIONS_SOURCE_BYTES, MAX_EDGES, MAX_MANIFEST_BYTES,
    MAX_MODULES, MAX_THEOREMS, MAX_TOTAL_SOURCE_BYTES, SCHEMA_VERSION,
};
use pmev_contract::{
    lane::valid_module_name,
    pm_v1::{
        is_valid_sha256_hex, MAX_ALLOWED_IMPORTS, MAX_SIGNATURES, MAX_SIGNATURE_BYTES,
        MAX_SOURCE_BYTES,
    },
};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, HashSet},
};

const SEAL_CONTEXT: &str = "pm-aegis dag-l2 v1 module seal";

/// 已部署的库占用的首段。清单里的模块不得冒用。
const RESERVED_ROOTS: [&str; 20] = [
    "aesop",
    "batteries",
    "cli",
    "conjectures",
    "importgraph",
    "init",
    "lake",
    "lean",
    "leansearchclient",
    "lib",
    "main",
    "mathlib",
    "new",
    "plausible",
    "proofmesh",
    "proofwidgets",
    "qq",
    "researchsupport",
    "statements",
    "std",
];

fn first_segment(name: &str) -> String {
    name.split('.')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase()
}

/// 在 Windows 上不能作文件名的段。
fn is_device_name(segment: &str) -> bool {
    let s = segment.to_ascii_lowercase();
    matches!(s.as_str(), "con" | "prn" | "aux" | "nul")
        || (s.len() == 4
            && (s.starts_with("com") || s.starts_with("lpt"))
            && s.ends_with(|c: char| c.is_ascii_digit()))
}

/// 签名声明的全限定定理名。
fn constant_name(signature: &str) -> Option<&str> {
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

/// 与守卫同一条规则：整词出现即算，不论是否在注释里。
fn contains_import(source: &str) -> bool {
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    source.match_indices("import").any(|(start, found)| {
        !source[..start].ends_with(word) && !source[start + found.len()..].starts_with(word)
    })
}

impl Module {
    fn check(&self) -> Result<(), ManifestError> {
        let name = || self.module_name.clone();
        if !is_valid_sha256_hex(&self.source_sha256) {
            return Err(ManifestError::InvalidDigest(name()));
        }
        // 头部不能为空：否则源码开头的 `prelude` 或 `module` 会生效。
        let header = self.imports.len() + self.deps.len();
        if header == 0
            || header > MAX_ALLOWED_IMPORTS
            || !self.imports.iter().all(|m| valid_module_name(m))
        {
            return Err(ManifestError::InvalidImports(name()));
        }
        let count = match self.role {
            Role::Definitions => self.signatures.is_empty(),
            Role::Proof => (1..=MAX_SIGNATURES).contains(&self.signatures.len()),
        };
        let valid = |s: &String| {
            s.len() <= MAX_SIGNATURE_BYTES && !s.contains('\0') && constant_name(s).is_some()
        };
        if !count || !self.signatures.iter().all(valid) {
            return Err(ManifestError::InvalidSignatures(name()));
        }
        Ok(())
    }

    pub(super) fn constants(&self) -> impl Iterator<Item = &str> {
        self.signatures.iter().filter_map(|s| constant_name(s))
    }

    fn header(&self) -> String {
        let names: BTreeSet<&String> = self.imports.iter().chain(&self.deps).collect();
        names
            .iter()
            .map(|name| format!("import {name}\n"))
            .collect()
    }
}

impl Plan {
    pub fn parse(text: &str) -> Result<Self, ManifestError> {
        Self::parse_bounded(text, MAX_MODULES)
    }

    /// Existing v1 orders may predate the grayscale admission limits.
    pub fn parse_stored(text: &str) -> Result<Self, ManifestError> {
        Self::parse_bounded(text, 1_024)
    }

    fn parse_bounded(text: &str, max_modules: usize) -> Result<Self, ManifestError> {
        if text.len() > MAX_MANIFEST_BYTES {
            return Err(ManifestError::TooLarge);
        }
        let manifest: Manifest =
            serde_json::from_str(text).map_err(|_| ManifestError::Malformed)?;
        if manifest.schema_version != SCHEMA_VERSION {
            return Err(ManifestError::UnsupportedVersion);
        }
        let modules = &manifest.modules;
        if !(1..=max_modules).contains(&modules.len()) {
            return Err(ManifestError::ModuleCount);
        }
        if modules.iter().map(|m| m.deps.len()).sum::<usize>() > MAX_EDGES {
            return Err(ManifestError::TooManyEdges);
        }
        if modules.iter().map(|m| m.signatures.len()).sum::<usize>() > MAX_THEOREMS {
            return Err(ManifestError::TooManyTheorems);
        }

        let mut index = HashMap::new();
        let mut folded = HashSet::new();
        let mut constants = HashSet::from(KERNEL_AXIOMS);
        for (i, module) in modules.iter().enumerate() {
            let name = &module.module_name;
            if !valid_module_name(name) || name.split('.').any(is_device_name) {
                return Err(ManifestError::InvalidName);
            }
            if !folded.insert(name.to_ascii_lowercase()) {
                return Err(ManifestError::DuplicateModule(name.clone()));
            }
            index.insert(name.clone(), i);
            module.check()?;
            for constant in module.constants() {
                if !constants.insert(constant) {
                    return Err(ManifestError::DuplicateConstant(constant.to_owned()));
                }
            }
        }
        let external: HashSet<String> = modules
            .iter()
            .flat_map(|m| m.imports.iter().map(|name| first_segment(name)))
            .collect();
        for module in modules {
            let first = first_segment(&module.module_name);
            if RESERVED_ROOTS.contains(&first.as_str()) || external.contains(&first) {
                return Err(ManifestError::ReservedName(module.module_name.clone()));
            }
        }

        let deps = resolve(modules, &index)?;
        let root = *index
            .get(&manifest.root)
            .ok_or(ManifestError::MissingRoot)?;
        if modules[root].role != Role::Proof {
            return Err(ManifestError::RootIsNotAProof);
        }
        let order = topological(&deps).ok_or(ManifestError::Cycle)?;
        let mut needed = closure(&deps, root);
        needed.insert(root);
        if let Some(unused) = (0..modules.len()).find(|i| !needed.contains(i)) {
            return Err(ManifestError::Unreachable(
                modules[unused].module_name.clone(),
            ));
        }
        let seals = seals(modules, &deps, &order);
        Ok(Self {
            sha256: sha256_hex(text.as_bytes()),
            root,
            index,
            deps,
            order,
            seals,
            manifest,
        })
    }

    /// 清单原文的 SHA-256，即整体请求的 `content_sha256`。
    pub fn manifest_sha256(&self) -> &str {
        &self.sha256
    }

    pub fn root(&self) -> &Module {
        &self.manifest.modules[self.root]
    }

    /// 按拓扑序，依赖在前。
    pub fn modules(&self) -> impl Iterator<Item = &Module> {
        self.order.iter().map(|&i| &self.manifest.modules[i])
    }

    pub fn module(&self, name: &str) -> Option<&Module> {
        self.index.get(name).map(|&i| &self.manifest.modules[i])
    }

    /// 模块对外内容的承诺：定义模块含源码，证明模块含签名，并逐层含入上游的承诺。
    /// 根的承诺因此覆盖解释根命题时用到的每一个定义。
    pub fn seal(&self, name: &str) -> Option<String> {
        let &i = self.index.get(name)?;
        Some(blake3::Hash::from_bytes(self.seals[i]).to_hex().to_string())
    }

    /// 源码以 SHA-256 为键。每份都要被用到，且内容与键相符。
    pub fn check_sources(&self, sources: &BTreeMap<String, String>) -> Result<(), ManifestError> {
        self.validate_sources(sources, false)
    }

    /// Check the complete source set against either valid v1 envelope. Never
    /// combine the old module count with the new, larger per-module ceiling.
    pub fn check_stored_sources(
        &self,
        sources: &BTreeMap<String, String>,
    ) -> Result<(), ManifestError> {
        self.validate_sources(sources, true)
    }

    fn validate_sources(
        &self,
        sources: &BTreeMap<String, String>,
        stored: bool,
    ) -> Result<(), ManifestError> {
        let unique_total = sources
            .values()
            .fold(0usize, |sum, s| sum.saturating_add(s.len()));
        let mut legacy = stored && unique_total <= 32 * 1024 * 1024;
        let mut used = HashSet::new();
        let mut total_bytes = 0usize;
        let mut definitions_bytes = 0usize;
        for module in &self.manifest.modules {
            let name = || module.module_name.clone();
            let source = sources
                .get(&module.source_sha256)
                .ok_or_else(|| ManifestError::MissingSource(name()))?;
            let assembled_size = module.header().len().saturating_add(source.len());
            if source.is_empty()
                || source.len() > MAX_DAG_MODULE_SOURCE_BYTES
                || assembled_size > MAX_SOURCE_BYTES
                || source.contains('\0')
            {
                return Err(ManifestError::SourceTooLarge);
            }
            total_bytes = total_bytes.saturating_add(source.len());
            legacy &= assembled_size <= 2 * 1024 * 1024;
            if module.role == Role::Definitions {
                definitions_bytes = definitions_bytes.saturating_add(source.len());
            }
            if used.insert(&module.source_sha256) {
                if sha256_hex(source.as_bytes()) != module.source_sha256 {
                    return Err(ManifestError::SourceMismatch);
                }
                if contains_import(source) {
                    return Err(ManifestError::ImportInSource(name()));
                }
            }
        }
        if !legacy
            && (self.manifest.modules.len() > MAX_MODULES || total_bytes > MAX_TOTAL_SOURCE_BYTES)
        {
            return Err(ManifestError::SourceTooLarge);
        }
        if !stored {
            // Only the Host root receives the extra slot and byte allowance.
            let anchor = self.root().module_name == "PmSeal.Anchor";
            if self.manifest.modules.len() > super::MAX_USER_MODULES + usize::from(anchor) {
                return Err(ManifestError::ModuleCount);
            }
            let reserved = if anchor {
                sources[&self.root().source_sha256].len()
            } else {
                0
            };
            if reserved > super::MAX_HOST_ANCHOR_HEADROOM_BYTES
                || total_bytes - reserved > super::MAX_USER_TOTAL_SOURCE_BYTES
            {
                return Err(ManifestError::SourceTooLarge);
            }
        }
        if used.len() != sources.len() {
            return Err(ManifestError::UnusedSource);
        }
        if definitions_bytes > MAX_DEFINITIONS_SOURCE_BYTES {
            return Err(ManifestError::DefinitionsBudgetExceeded);
        }
        Ok(())
    }

    /// 可直接编译的完整源码：头部由清单生成。
    pub fn assemble(&self, name: &str, source: &str) -> Option<String> {
        Some(self.module(name)?.header() + source)
    }
}

fn resolve(
    modules: &[Module],
    index: &HashMap<String, usize>,
) -> Result<Vec<Vec<usize>>, ManifestError> {
    let mut out = Vec::with_capacity(modules.len());
    for (i, module) in modules.iter().enumerate() {
        let mut seen = BTreeSet::new();
        for dep in &module.deps {
            // 名字未必合法，回显前先截断。
            let &d = index
                .get(dep)
                .ok_or_else(|| ManifestError::MissingDependency {
                    module: module.module_name.clone(),
                    dependency: if valid_module_name(dep) {
                        dep.clone()
                    } else {
                        "an invalid name".to_owned()
                    },
                })?;
            if d == i || !seen.insert(d) {
                return Err(ManifestError::InvalidDependency(module.module_name.clone()));
            }
            if module.role == Role::Definitions && modules[d].role == Role::Proof {
                return Err(ManifestError::DefinitionNeedsProof(
                    module.module_name.clone(),
                ));
            }
        }
        out.push(seen.into_iter().collect());
    }
    Ok(out)
}

/// 依赖在前；并列时取清单中靠前的。有环时为 `None`。
fn topological(deps: &[Vec<usize>]) -> Option<Vec<usize>> {
    let mut waiting: Vec<usize> = deps.iter().map(Vec::len).collect();
    let mut users = vec![Vec::new(); deps.len()];
    for (i, list) in deps.iter().enumerate() {
        for &d in list {
            users[d].push(i);
        }
    }
    let mut heap: BinaryHeap<Reverse<usize>> = (0..deps.len())
        .filter(|&i| waiting[i] == 0)
        .map(Reverse)
        .collect();
    let mut order = Vec::with_capacity(deps.len());
    while let Some(Reverse(i)) = heap.pop() {
        order.push(i);
        for &user in &users[i] {
            waiting[user] -= 1;
            if waiting[user] == 0 {
                heap.push(Reverse(user));
            }
        }
    }
    (order.len() == deps.len()).then_some(order)
}

/// `start` 的全部上游，不含自身。
pub(super) fn closure(deps: &[Vec<usize>], start: usize) -> BTreeSet<usize> {
    let mut out = BTreeSet::new();
    let mut stack = deps[start].clone();
    while let Some(i) = stack.pop() {
        if out.insert(i) {
            stack.extend(&deps[i]);
        }
    }
    out
}

fn seals(modules: &[Module], deps: &[Vec<usize>], order: &[usize]) -> Vec<[u8; 32]> {
    let mut out = vec![[0; 32]; modules.len()];
    for &i in order {
        let module = &modules[i];
        let mut h = blake3::Hasher::new_derive_key(SEAL_CONTEXT);
        put(&mut h, module.module_name.as_bytes());
        match module.role {
            Role::Definitions => put(&mut h, module.source_sha256.as_bytes()),
            Role::Proof => {
                put(&mut h, b"");
                h.update(&(module.signatures.len() as u64).to_le_bytes());
                for signature in &module.signatures {
                    put(&mut h, signature.as_bytes());
                }
            }
        }
        h.update(&(module.imports.len() as u64).to_le_bytes());
        for import in &module.imports {
            put(&mut h, import.as_bytes());
        }
        h.update(&(deps[i].len() as u64).to_le_bytes());
        for &d in &deps[i] {
            h.update(&out[d]);
        }
        out[i] = *h.finalize().as_bytes();
    }
    out
}
