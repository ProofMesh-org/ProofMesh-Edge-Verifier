use super::*;
use ed25519_dalek::SigningKey;

thread_local! {
    pub(crate) static MANIFEST_CHECKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

pub fn public(keys: &[SigningKey]) -> Vec<[u8; 32]> {
    keys.iter().map(|k| k.verifying_key().to_bytes()).collect()
}

/// 没有扩展密钥的信任根。
pub fn trust_root(version: u64, threshold: u8, keys: &[SigningKey]) -> TrustRoot {
    TrustRoot::new(TrustRootSpec {
        version,
        base_keys: public(keys),
        base_threshold: threshold,
        extension_keys: Vec::new(),
        extension_threshold: threshold,
        reserved_namespaces: BASE_NAMESPACES.map(str::to_owned).to_vec(),
    })
    .unwrap()
}

/// 带 Lean 头部、内容可压缩的假对象文件。
pub fn object(seed: u32, base: u64, len: usize) -> Vec<u8> {
    let mut data = b"olean\x02\x01".to_vec();
    data.resize(80, 0);
    data.extend_from_slice(&base.to_le_bytes());
    let mut state = seed;
    while data.len() < len {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        data.extend_from_slice(format!("Lean.Expr.app {} ", state >> 20).as_bytes());
    }
    data.truncate(len);
    data
}

#[path = "../../tests/support/region.rs"]
mod region;
pub use region::valid_olean_region;

pub struct Module {
    pub name: String,
    pub layout: ModuleLayout,
    pub files: Vec<(FileKind, Vec<u8>)>,
}

pub struct Fixture {
    pub modules: Vec<Module>,
    pub dictionary: Dictionary,
    pub pack: BuiltPack,
}

pub fn build(modules: &[Module], dictionary: Option<&Dictionary>) -> Result<BuiltPack, PackError> {
    let inputs: Vec<_> = modules
        .iter()
        .map(|module| ModuleInput {
            name: &module.name,
            layout: module.layout,
            files: module
                .files
                .iter()
                .map(|(kind, data)| FileInput { kind: *kind, data })
                .collect(),
        })
        .collect();
    let spec = PackSpec {
        pack_id: "pack-0001",
        toolchain: "leanprover/lean4:v4.36.0",
        epoch: 3,
        zstd_level: 3,
    };
    build_pack(&spec, &inputs, dictionary)
}

impl Fixture {
    pub fn new() -> Self {
        let mut base = BASE_WINDOW.start;
        let mut next = |seed, len| {
            let data = object(seed, base, len);
            base += (len as u64).next_multiple_of(BASE_ALIGN);
            data
        };
        let mut modules = Vec::new();
        for index in 0..4u32 {
            let full = index != 3;
            let kinds: &[FileKind] = if full {
                &FileKind::ALL
            } else {
                &[FileKind::Olean]
            };
            modules.push(Module {
                name: format!("Mathlib.Algebra.M{index}"),
                layout: if full {
                    ModuleLayout::WithSidecars
                } else {
                    ModuleLayout::Plain
                },
                files: kinds
                    .iter()
                    .zip(0u32..)
                    .map(|(kind, n)| (*kind, next(index * 10 + n, 60_000 + 7000 * n as usize)))
                    .collect(),
            });
        }
        let samples: Vec<_> = (100..400).map(|seed| object(seed, 0, 4000)).collect();
        let dictionary = Dictionary::train(&samples).unwrap();
        let pack = build(&modules, Some(&dictionary)).unwrap();
        Self {
            modules,
            dictionary,
            pack,
        }
    }

    pub fn trust(&self) -> TrustStore {
        TrustStore::new(trust_root(1, 1, &[key(1)]))
    }

    pub fn expected<'a>(&'a self, modules: &'a [&'a str]) -> ExpectedPack<'a> {
        ExpectedPack {
            pack_id: &self.pack.manifest.pack_id,
            bao_root: self.pack.manifest.lcas_root,
            lcas_len: self.pack.manifest.lcas_len,
            toolchain: &self.pack.manifest.toolchain,
            modules,
        }
    }

    pub fn signed_toc(&self) -> Vec<u8> {
        sign_manifest(&self.pack.manifest, &[key(1)]).unwrap()
    }

    /// 第 2 版信任根，由创世密钥与新密钥共同签名。
    pub fn next_root(&self, keys: &[SigningKey]) -> (TrustRoot, Vec<u8>) {
        let next = trust_root(2, 1, keys);
        let signers = [&[key(1)], keys].concat();
        let signed = sign_trust_root(&next, &signers).unwrap();
        (next, signed)
    }
}
