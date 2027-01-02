use super::*;
use crate::bao_verify::Outboard;
use crate::oleanz_appendpack::crc32_ieee;
use crate::packfile::{
    build_pack_with_compression,
    envelope::{open_envelope, seal_envelope, write_envelope},
    sign_manifest, sign_trust_root,
    signing::build_delta,
    testing::{key, trust_root, valid_olean_region},
    BuiltPack, FileInput, FileKind, ModuleInput, ModuleLayout, PackCompression, PackSpec,
    BASE_WINDOW, DELTA_DOMAIN, DELTA_MAGIC, MAX_DELTA_OFFER,
};
use ed25519_dalek::SigningKey;
use std::fs;
use std::path::PathBuf;
use tempfile::TempDir;

struct Case {
    _tmp: TempDir,
    root: PathBuf,
    v1: PathBuf,
    base: PathBuf,
    target: PathBuf,
    deltas: PathBuf,
    keys: Vec<SigningKey>,
}

fn pack(epoch: u64, mode: PackCompression) -> BuiltPack {
    make_pack("sample", "Test.Sample", 0, epoch, mode)
}

fn make_pack(id: &str, name: &str, offset: u64, epoch: u64, mode: PackCompression) -> BuiltPack {
    let data = FileKind::ALL.map(|kind| {
        valid_olean_region(
            BASE_WINDOW.start + offset + ((kind as u64) << 20),
            2400 + 3 * epoch as usize,
            None,
        )
    });
    let module = ModuleInput {
        name,
        layout: ModuleLayout::WithSidecars,
        files: FileKind::ALL
            .into_iter()
            .zip(&data)
            .map(|(kind, data)| FileInput { kind, data })
            .collect(),
    };
    build_pack_with_compression(
        &PackSpec {
            pack_id: id,
            epoch,
            toolchain: "leanprover/lean4:v4.36.0",
            zstd_level: 3,
        },
        &[module],
        None,
        mode,
    )
    .unwrap()
}

fn write_pack(dir: &Path, pack: &BuiltPack, keys: &[SigningKey]) {
    fs::create_dir_all(dir).unwrap();
    let m = &pack.manifest;
    let size: u64 = m
        .modules
        .iter()
        .flat_map(|m| &m.files)
        .map(|f| f.raw_len)
        .sum();
    let id = &m.pack_id;
    let row = format!(
        "{id}\t{}\t{}\t{}\t1\t{size}\n",
        m.lcas_root, m.lcas_len, m.toolchain
    );
    fs::write(dir.join("packs.tsv"), row).unwrap();
    fs::write(dir.join(format!("{id}.lcas")), &pack.lcas).unwrap();
    fs::write(
        dir.join(format!("{id}.ltoc")),
        sign_manifest(m, keys).unwrap(),
    )
    .unwrap();
    fs::write(dir.join(format!("{id}.obao")), pack.outboard.encode()).unwrap();
}

impl Case {
    fn new() -> Self {
        Self::generations(1, 2)
    }

    fn generations(from_epoch: u64, to_epoch: u64) -> Self {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path();
        let root = dir.join("trust");
        let [v1, base, target, deltas] =
            ["v1", "base", "target", "updates"].map(|name| dir.join(name));
        let mut keys = vec![key(1), key(2), key(3)];
        keys.sort_by_key(|k| k.verifying_key().to_bytes());
        let trust = trust_root(1, 2, &keys);
        fs::write(&root, sign_trust_root(&trust, &keys).unwrap()).unwrap();
        let store = TrustStore::new(trust);
        let old = pack(from_epoch, PackCompression::OleanzS11);
        let new = pack(to_epoch, PackCompression::OleanzS11);
        write_pack(&v1, &pack(0, PackCompression::Zstd), &keys);
        write_pack(&base, &old, &keys);
        write_pack(&target, &new, &keys);
        let from = store
            .open_manifest(&fs::read(base.join("sample.ltoc")).unwrap())
            .unwrap();
        let to = store
            .open_manifest(&fs::read(target.join("sample.ltoc")).unwrap())
            .unwrap();
        let a = old.outboard.verify_range(0, old.lcas).unwrap();
        let b = new.outboard.verify_range(0, new.lcas).unwrap();
        fs::create_dir(&deltas).unwrap();
        for group in to.modules[0].storage_groups() {
            let offer = build_delta(
                &store,
                (&from, &a),
                (&to, &b),
                "Test.Sample",
                group[0].offset,
                3,
                &keys,
            )
            .unwrap()
            .unwrap();
            let id = offer.outboard.root();
            fs::write(deltas.join(offer.name), offer.sidecar).unwrap();
            fs::write(deltas.join(format!("{id}.pmd1")), offer.delta).unwrap();
            fs::write(deltas.join(format!("{id}.obao")), offer.outboard.encode()).unwrap();
        }
        Self {
            _tmp: tmp,
            root,
            v1,
            base,
            target,
            deltas,
            keys,
        }
    }

    fn check(&self, pin: Option<Hash>) -> Result<Report> {
        audit(
            &self.root,
            &self.v1,
            &self.base,
            &self.target,
            &self.deltas,
            pin,
        )
    }

    fn sidecar(&self) -> (PathBuf, Vec<u8>, Hash) {
        let mut paths = fs::read_dir(&self.deltas)
            .unwrap()
            .map(|p| p.unwrap().path())
            .collect::<Vec<_>>();
        paths.sort();
        let path = paths
            .into_iter()
            .find(|p| p.extension().unwrap() == "pmds")
            .unwrap();
        let data = fs::read(&path).unwrap();
        let (_, body) = open_envelope(DELTA_MAGIC, &data, MAX_DELTA_OFFER).unwrap();
        let root = Hash::from_bytes(body[96..128].try_into().unwrap());
        (path, body.to_vec(), root)
    }

    fn resign(&self, path: &Path, body: &[u8]) {
        fs::write(
            path,
            seal_envelope(DELTA_MAGIC, DELTA_DOMAIN, body, MAX_DELTA_OFFER, &self.keys).unwrap(),
        )
        .unwrap();
    }

    fn fails(&self, code: &str) {
        assert_eq!(self.check(None).err(), Some(code));
    }
}

#[test]
fn both_s11_families_reconstruct_and_v1_is_independently_retained() {
    let f = Case::new();
    let first = f.check(None).unwrap();
    assert_eq!(
        (first.rollback_epoch, first.base_epoch, first.target_epoch),
        (0, 1, 2)
    );
    assert_eq!(
        (
            first.checked_packs,
            first.rollback_files,
            first.delta_groups
        ),
        (3, 5, 2)
    );
    assert!(first.delta_bytes > 0);
    let again = f.check(Some(first.fingerprint)).unwrap();
    assert_eq!(again.fingerprint, first.fingerprint);
    // The same ID names different content in all three generations.
    fs::remove_file(f.v1.join("sample.lcas")).unwrap();
    f.fails("missing release object");
}

#[test]
fn a_complete_missing_triple_requires_the_approved_inventory() {
    let f = Case::new();
    let expected = f.check(None).unwrap().fingerprint;
    let (path, _, root) = f.sidecar();
    for file in [
        path,
        f.deltas.join(format!("{root}.pmd1")),
        f.deltas.join(format!("{root}.obao")),
    ] {
        fs::remove_file(file).unwrap();
    }
    assert_eq!(f.check(None).unwrap().delta_groups, 1);
    assert_eq!(
        f.check(Some(expected)).err(),
        Some("inventory fingerprint mismatch")
    );
    for item in fs::read_dir(&f.deltas).unwrap() {
        fs::remove_file(item.unwrap().path()).unwrap();
    }
    f.fails("no updates");
}

#[test]
fn damage_to_any_standalone_object_or_delta_file_is_fatal() {
    let f = Case::new();
    let (path, _, root) = f.sidecar();
    let mut inputs = vec![
        f.root.clone(),
        path,
        f.deltas.join(format!("{root}.pmd1")),
        f.deltas.join(format!("{root}.obao")),
    ];
    for dir in [&f.v1, &f.base, &f.target] {
        for name in ["sample.ltoc", "sample.lcas", "sample.obao", "packs.tsv"] {
            inputs.push(dir.join(name));
        }
    }
    for path in inputs {
        let good = fs::read(&path).unwrap();
        let mut damaged = good.clone();
        if let Some(byte) = damaged.last_mut() {
            *byte ^= 1;
        } else {
            damaged.push(0);
        }
        fs::write(&path, damaged).unwrap();
        assert!(f.check(None).is_err(), "accepted altered {path:?}");
        fs::write(&path, &good).unwrap();
    }
    assert_eq!(f.check(None).unwrap().delta_groups, 2);
}

#[test]
fn one_damaged_signature_is_rejected_even_when_two_remain_valid() {
    let f = Case::new();
    for (path, reason) in [
        (f.root.clone(), "invalid trust document"),
        (f.target.join("sample.ltoc"), "manifest verification"),
        (f.sidecar().0, "untrusted extra offer signer"),
    ] {
        let original = fs::read(&path).unwrap();
        let mut bytes = original.clone();
        bytes[14 + 32] ^= 1;
        fs::write(&path, bytes).unwrap();
        f.fails(reason);
        fs::write(path, original).unwrap();
    }
}

#[test]
fn signed_crc_edge_and_base_must_match_the_real_frames() {
    let f = Case::new();
    let (path, original, _) = f.sidecar();
    for (at, reason) in [
        (32, "wrong standalone base"),
        (136, "patch CRC"),
        (141, "target reconstruction mismatch"),
    ] {
        let mut body = original.clone();
        body[at] ^= 1;
        f.resign(&path, &body);
        f.fails(reason);
    }
    let data = fs::read(&path).unwrap();
    let (signers, _) = open_envelope(DELTA_MAGIC, &data, MAX_DELTA_OFFER).unwrap();
    fs::write(
        path,
        write_envelope(DELTA_MAGIC, &original, MAX_DELTA_OFFER, &signers[..1]).unwrap(),
    )
    .unwrap();
    f.fails("invalid signed offer");
}

#[test]
fn a_resigned_multi_hop_object_never_uses_another_patch_as_a_base() {
    let f = Case::new();
    let (path, mut body, root) = f.sidecar();
    let object = f.deltas.join(format!("{root}.pmd1"));
    let mut bytes = fs::read(&object).unwrap();
    bytes[5] = 2;
    let board = Outboard::create(&bytes).unwrap();
    let id = board.root();
    body[96..128].copy_from_slice(id.as_bytes());
    body[136..140].copy_from_slice(&crc32_ieee(&[&bytes]).to_le_bytes());
    f.resign(&path, &body);
    fs::remove_file(object).unwrap();
    fs::remove_file(f.deltas.join(format!("{root}.obao"))).unwrap();
    fs::write(f.deltas.join(format!("{id}.pmd1")), bytes).unwrap();
    fs::write(f.deltas.join(format!("{id}.obao")), board.encode()).unwrap();
    f.fails("invalid PMD1 header");
}

#[test]
fn a_valid_earlier_standalone_cannot_stand_in_for_the_missing_intermediate() {
    let f = Case::generations(2, 3);
    let pin = f.check(None).unwrap().fingerprint;
    // Only generation 1 is retained. Neither its valid signatures nor a
    // complete generation 3 justify skipping the signed 2 -> 3 base.
    write_pack(&f.base, &pack(1, PackCompression::OleanzS11), &f.keys);
    assert_eq!(f.check(Some(pin)).err(), Some("wrong standalone base"));
    fs::remove_dir_all(&f.base).unwrap();
    f.fails("unsafe directory");
}

#[test]
fn bind_four_and_six_column_indexes_and_reject_wrong_sizes() {
    let f = Case::new();
    let pin = f.check(None).unwrap().fingerprint;
    let path = f.target.join("packs.tsv");
    let original = fs::read_to_string(&path).unwrap();
    let short = original.split('\t').take(4).collect::<Vec<_>>().join("\t");
    fs::write(&path, &short).unwrap();
    assert_eq!(f.check(None).unwrap().delta_groups, 2);
    assert_eq!(
        f.check(Some(pin)).err(),
        Some("inventory fingerprint mismatch")
    );
    fs::write(&path, format!("{short}\t3\t1\n")).unwrap();
    f.fails("index counts");
    fs::write(&path, short.replace("v4.36.0", "v4.36.1")).unwrap();
    f.fails("index binding");
}

#[test]
fn require_the_exact_intermediate_generation_and_the_original_v1() {
    let f = Case::new();
    write_pack(&f.base, &pack(1, PackCompression::OleanzS4), &f.keys);
    f.fails("not an S11 release");
    write_pack(&f.base, &pack(2, PackCompression::OleanzS11), &f.keys);
    f.fails("invalid generation order");
    write_pack(&f.base, &pack(1, PackCompression::OleanzS11), &f.keys);
    write_pack(&f.target, &pack(3, PackCompression::OleanzS11), &f.keys);
    f.fails("unlisted release objects");
    write_pack(&f.v1, &pack(1, PackCompression::OleanzS11), &f.keys);
    f.fails("unexpected release codec");
}

#[test]
fn signed_multi_pack_release_allows_fallback_but_rejects_collisions_and_stale_packs() {
    let f = Case::new();
    let index = f.target.join("packs.tsv");
    let saved = fs::read_to_string(&index).unwrap();
    let append = |name, offset, epoch| {
        let pack = make_pack("extra", name, offset, epoch, PackCompression::Zstd);
        write_pack(&f.target, &pack, &f.keys);
        let second = fs::read_to_string(&index).unwrap();
        fs::write(&index, format!("{saved}{second}")).unwrap();
    };
    append("Test.Other", 1 << 28, 2);
    let report = f.check(None).unwrap();
    assert_eq!((report.checked_packs, report.delta_groups), (4, 2));
    append("Test.Sample", 1 << 28, 2);
    f.fails("duplicate module");
    append("Test.Other", 0, 2);
    f.fails("overlapping release addresses");
    append("Test.Other", 1 << 28, 1);
    f.fails("mixed pack generation");
}

#[test]
fn reject_mixed_directories_traversal_and_duplicate_rows() {
    let f = Case::new();
    fs::write(f.target.join("extra.pmds"), b"unexpected").unwrap();
    f.fails("unlisted release objects");
    fs::remove_file(f.target.join("extra.pmds")).unwrap();
    let index = f.target.join("packs.tsv");
    let first = fs::read_to_string(&index).unwrap();
    fs::write(&index, first.repeat(2)).unwrap();
    f.fails("missing release object");
    fs::write(&index, first.replace("sample", "../sample")).unwrap();
    f.fails("invalid pack name");
}

#[cfg(unix)]
#[test]
fn reject_linked_files_and_directories() {
    use std::os::unix::fs::symlink;
    let f = Case::new();
    let other = f._tmp.path().join("other");
    symlink(&f.deltas, &other).unwrap();
    assert_eq!(
        audit(&f.root, &f.v1, &f.base, &f.target, &other, None).err(),
        Some("unsafe directory")
    );
    assert!(files::Directory::open(&other.join("."), 100).is_err());
    fs::remove_file(other).unwrap();
    let path = f.v1.join("sample.ltoc");
    let alias = f._tmp.path().join("alias");
    fs::hard_link(&path, &alias).unwrap();
    f.fails("linked or substituted file");
    fs::remove_file(&path).unwrap();
    symlink(&alias, &path).unwrap();
    f.fails("unexpected file type");
}
