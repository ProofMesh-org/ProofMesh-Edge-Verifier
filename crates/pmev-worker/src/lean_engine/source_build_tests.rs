use super::*;
use base64::Engine as _;
use pmev_contract::edge_v2::{SourceModule, MAX_EDGE_SOURCE_BYTES};

fn pack(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(zstd::bulk::compress(bytes, 1).unwrap())
}

#[test]
fn source_builds_reopen_only_the_prechecked_input() {
    let source = vec![b' '; MAX_EDGE_SOURCE_BYTES];
    let encoded = pack(&source);
    let expected = blake3::hash(b"olean");
    let mut module = SourceModule {
        module: String::new(),
        source_zst_b64: encoded.clone(),
        expected_public_olean_blake3: expected.to_hex().to_string(),
    };
    // 64 MiB 解压内容。整个待编译队列只持有名称和两个摘要。
    let builds: Vec<_> = (0..8)
        .map(|i| {
            module.module = format!("Dep.M{i}");
            SourceBuild::prepare(&module, None).unwrap()
        })
        .collect();
    let changed = pack(b"def changed := 1");
    for (i, build) in builds.iter().enumerate() {
        let SourceBuild {
            module,
            encoded_hash,
            expected: hash,
        } = build;
        assert_eq!(module, &format!("Dep.M{i}"));
        assert_eq!(*encoded_hash, blake3::hash(encoded.as_bytes()));
        assert_eq!(*hash, expected);
        assert!(build.source(&changed).is_none());
        assert_eq!(build.source(&encoded).unwrap(), source);
    }
}

#[test]
fn source_builds_reject_invalid_inputs_during_preparation() {
    let mut module = SourceModule {
        module: "Dep.A".into(),
        source_zst_b64: pack(b"def a := 1"),
        expected_public_olean_blake3: "invalid".into(),
    };
    assert!(SourceBuild::prepare(&module, None).is_none());
    module.expected_public_olean_blake3 = blake3::hash(b"olean").to_hex().to_string();
    let oversized = pack(&vec![b' '; MAX_EDGE_SOURCE_BYTES + 1]);
    for input in ["***".into(), "AAAA".into(), pack(&[0xff]), oversized] {
        module.source_zst_b64 = input;
        assert!(SourceBuild::prepare(&module, None).is_none());
    }
}
