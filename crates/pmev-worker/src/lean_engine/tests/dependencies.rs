//! 构造源码依赖、模拟编译产物和签名依赖包。

use super::*;
use ed25519_dalek::SigningKey;
use pmev_cas::packfile::{
    build_pack, sign_manifest, BuiltPack, FileInput, ModuleInput, ModuleLayout, PackSpec,
};

/// 头部合法、内容随 `seed` 变化的假 olean。
pub(super) fn olean(seed: u8) -> Vec<u8> {
    let mut data = vec![seed; 200];
    data[..5].copy_from_slice(b"olean");
    let base = pmev_cas::packfile::BASE_WINDOW.start + u64::from(seed) * (1 << 24);
    data[80..88].copy_from_slice(&base.to_le_bytes());
    data
}

/// 编译依赖时写出 `olean(1)`，编译目标时要求库里已有它。
pub(super) fn compile_dependency(spec: &ExecSpec, _: &Limits) -> ExecReport {
    if spec.args.iter().any(|arg| arg == "-o") {
        fs::write(spec.scratch.join("module.olean"), olean(1)).unwrap();
        let mut done = report(Termination::Exited(0), "");
        done.outputs = vec!["module.olean".into()];
        return done;
    }
    let found = std::env::split_paths(&spec.env[std::ffi::OsStr::new("LEAN_PATH")])
        .find_map(|dir| fs::read(dir.join("Dep/A.olean")).ok())
        .unwrap();
    assert_eq!(found, olean(1));
    report(Termination::Exited(0), &version_line())
}

pub(super) fn with_source_dependency(expected: Hash) -> ClaimAssignment {
    let mut job = draft("import Dep.A");
    job.dependency_plan.compile_from_source_modules = vec![SourceModule {
        module: "Dep.A".into(),
        source_zst_b64: pack_source(b"def a := 1"),
        expected_public_olean_blake3: expected.to_hex().to_string(),
    }];
    job
}

pub(super) fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

/// 只信任 `signing_key(1)`。
pub(super) fn test_trust() -> TrustRoot {
    let key = |seed| hex::encode(signing_key(seed).verifying_key().to_bytes());
    trust_root(&PackTrustRoot {
        version: 1,
        base_keys: vec![key(1)],
        base_threshold: 1,
        extension_keys: vec![key(3)],
        extension_threshold: 1,
        reserved_namespaces: Vec::new(),
    })
    .unwrap()
}

pub(super) struct TestPack {
    pub(super) reference: PackRef,
    pub(super) lcas: Vec<u8>,
    pub(super) manifest: Vec<u8>,
    pub(super) outboard: Vec<u8>,
}

pub(super) fn make_pack(modules: &[(&str, &[u8])], signer: u8) -> TestPack {
    let inputs: Vec<ModuleInput<'_>> = modules
        .iter()
        .map(|(name, data)| ModuleInput {
            name,
            layout: ModuleLayout::Plain,
            files: vec![FileInput {
                kind: FileKind::Olean,
                data,
            }],
        })
        .collect();
    let spec = PackSpec {
        pack_id: "pack-1",
        toolchain: TOOLCHAIN,
        epoch: 1,
        zstd_level: 3,
    };
    signed_pack(build_pack(&spec, &inputs, None).unwrap(), signer)
}

pub(super) fn signed_pack(built: BuiltPack, signer: u8) -> TestPack {
    let manifest = sign_manifest(&built.manifest, &[signing_key(signer)]).unwrap();
    TestPack {
        reference: PackRef {
            pack_id: built.manifest.pack_id,
            bao_root: built.outboard.root().to_hex().to_string(),
            size: built.lcas.len() as u64,
            r2_url: String::new(),
            manifest_url: String::new(),
            manifest_size: manifest.len() as u32,
            outboard_url: String::new(),
            dictionary_url: None,
            p2p_peers: Vec::new(),
        },
        outboard: built.outboard.encode(),
        lcas: built.lcas,
        manifest,
    }
}

pub(super) fn publish(pack: TestPack) -> PackRef {
    let base = serve_files(BTreeMap::from([
        ("/pack", pack.lcas),
        ("/manifest", pack.manifest),
        ("/outboard", pack.outboard),
    ]));
    PackRef {
        r2_url: format!("{base}/pack"),
        manifest_url: format!("{base}/manifest"),
        outboard_url: format!("{base}/outboard"),
        ..pack.reference
    }
}

pub(super) fn importing(module: &str, pack: &PackRef) -> ClaimAssignment {
    let mut job = draft(&format!("import {module}"));
    job.dependency_plan.precompiled_modules = vec![PrecompiledModule {
        module: module.into(),
        pack: pack.clone(),
    }];
    job
}
