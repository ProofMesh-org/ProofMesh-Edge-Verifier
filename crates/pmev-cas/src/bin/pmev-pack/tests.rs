use super::signing::write_all;
use super::*;
use pmev_cas::packfile::signing::{Content, Document};
use pmev_cas::packfile::{build_pack, FileInput, FileKind, ModuleInput, ModuleLayout, PackSpec};
use std::collections::BTreeMap;
use std::fs;
use std::hash::{BuildHasher, RandomState};

struct Dir(tempfile::TempDir);

impl Dir {
    fn path(&self, name: &str) -> String {
        self.0.path().join(name).to_str().unwrap().to_owned()
    }

    /// A fresh random key, returned as (key file, public key).
    fn key(&self, name: &str) -> (String, String) {
        let seed = blake3::hash(&RandomState::new().hash_one(name).to_le_bytes());
        fs::write(self.path(name), format!("{KEY_HEADER}\n{seed}\n")).unwrap();
        let public = signing_key(&self.path(name)).unwrap().verifying_key();
        (self.path(name), Hash::from(public.to_bytes()).to_string())
    }

    fn draft_pack(&self, dir: &str, pack_id: &str, epoch: u64) {
        let mut data = b"olean\x02\x01".to_vec();
        data.resize(80, 0);
        data.extend_from_slice(&0x10_0000_0000u64.to_le_bytes());
        data.resize(5000, 7);
        let module = ModuleInput {
            name: "Init.Test",
            layout: ModuleLayout::Plain,
            files: vec![FileInput {
                kind: FileKind::Olean,
                data: &data,
            }],
        };
        let spec = PackSpec {
            pack_id,
            toolchain: "leanprover/lean4:v4.36.0",
            epoch,
            zstd_level: 1,
        };
        let pack = build_pack(&spec, &[module], None).unwrap();
        let draft = Document::draft(Content::Manifest(pack.manifest)).unwrap();
        let name = format!("{pack_id}.ltoc");
        write_all(
            Path::new(&self.path(dir)),
            DRAFT,
            &BTreeMap::from([(name, draft)]),
        )
        .unwrap();
    }
}

fn call(args: &[&str]) -> Result<()> {
    run(&args.iter().map(|arg| arg.to_string()).collect::<Vec<_>>())
}

fn refused(args: &[&str], reason: &str) {
    let error = call(args).unwrap_err().to_string();
    assert!(error.contains(reason), "{error}");
}

#[test]
fn rejects_ambiguous_or_unsupported_publication_modes() {
    refused(&["build", "--codec", "s11", "--oleanz", "off"], "only once");
    refused(&["build", "--oleanz", "s4", "--codec", "s4"], "only once");
    refused(&["build", "--codec", "future"], "unknown codec");
}

#[test]
fn holders_sign_separately_and_merge_writes_only_releasable_files() {
    let dir = Dir(tempfile::tempdir().unwrap());
    let p = |name: &str| dir.path(name);
    let keys = ["a", "b", "c", "stranger"].map(|name| dir.key(name));
    let [a, b, c, _] = keys.each_ref().map(|(_, public)| format!("base={public}"));
    let draft = p("root1.draft");
    refused(&["root", &draft, "1", "1", "1", &a, &b], "at least 2");
    refused(
        &["root", &draft, "1", "2", "1", &a, &b, &c],
        "thresholds must be equal",
    );
    call(&["root", &draft, "1", "2", "2", &a, &b, &c]).unwrap();
    for (key, out) in [(0, "ra"), (1, "rb")] {
        call(&["sign", "--yes", &keys[key].0, &p(out), &draft]).unwrap();
    }
    refused(&["merge", &p("roots"), "-", &p("ra")], "valid");
    call(&["merge", &p("roots"), "-", &p("ra"), &p("rb")]).unwrap();
    let root = p("roots/root1");

    dir.draft_pack("drafts", "base-0000", 7);
    dir.draft_pack("drafts", "base-0001", 7);
    for (key, out) in [(0, "pa"), (3, "ps")] {
        call(&["sign", "--yes", &keys[key].0, &p(out), &p("drafts")]).unwrap();
    }
    // The third holder signs in hardware: only the message leaves the machine.
    for id in ["base-0000", "base-0001"] {
        let (draft, message) = (p(&format!("drafts/{id}.ltoc.draft")), p(id));
        call(&["message", &message, &draft]).unwrap();
        let key = signing_key(&keys[2].0).unwrap();
        let signature = ed25519_dalek::Signer::sign(&key, &fs::read(&message).unwrap());
        let hex: String = signature
            .to_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        refused(
            &["attach", &p("pc"), &draft, &keys[2].1, &hex[2..]],
            "hex digits",
        );
        refused(
            &["attach", &p("pc"), &draft, &keys[1].1, &hex],
            "does not match",
        );
        call(&["attach", &p("pc"), &draft, &keys[2].1, &hex]).unwrap();
    }
    let out = p("release");
    refused(
        &["merge", &out, "-", &p("pa"), &p("pc")],
        "need a TRUST_ROOT",
    );
    refused(&["merge", &out, &draft, &p("pa"), &p("pc")], "valid");
    refused(&["merge", &out, &root, &p("pa")], "valid");
    refused(&["merge", &out, &root, &p("pa"), &p("pa")], "signed twice");
    refused(
        &["merge", &out, &root, &p("pa"), &p("ps")],
        "outside the trust root",
    );
    refused(
        &["merge", &out, &root, &p("pa"), &p("rb")],
        "different files",
    );
    assert!(!Path::new(&out).exists());
    call(&["merge", &out, &root, &p("pa"), &p("pc")]).unwrap();

    let before = load_documents(Path::new(&p("drafts")), DRAFT).unwrap();
    let after = load_documents(Path::new(&out), ".ltoc").unwrap();
    assert_eq!(after.len(), 2);
    for (name, document) in &after {
        assert_eq!(document.signing_bytes(), before[name].signing_bytes());
        assert_eq!(document.signers().len(), 2);
    }
    let last = |text: String| text.lines().last().unwrap().to_owned();
    assert_eq!(last(describe(&after)), last(describe(&before)));
}

#[test]
fn renamed_packs_and_mixed_epochs_are_refused() {
    let dir = Dir(tempfile::tempdir().unwrap());
    let p = |name: &str| dir.path(name);
    let [a, b] = ["a", "b"].map(|name| dir.key(name));
    let [base_a, base_b] = [&a, &b].map(|(_, public)| format!("base={public}"));
    call(&["root", &p("root.draft"), "1", "2", "2", &base_a, &base_b]).unwrap();
    dir.draft_pack("drafts", "base-0000", 7);
    dir.draft_pack("drafts", "base-0001", 8);
    for (key, root, packs) in [(&a, "ra", "pa"), (&b, "rb", "pb")] {
        call(&["sign", "--yes", &key.0, &p(root), &p("root.draft")]).unwrap();
        call(&["sign", "--yes", &key.0, &p(packs), &p("drafts")]).unwrap();
    }
    call(&["merge", &p(""), "-", &p("ra"), &p("rb")]).unwrap();
    let merge = ["merge", &p("out"), &p("root"), &p("pa"), &p("pb")];
    refused(&merge, "differ in toolchain or epoch");
    assert!(!Path::new(&p("out")).exists());
    let renamed = p("base-0009.ltoc.draft");
    fs::copy(p("drafts/base-0000.ltoc.draft"), &renamed).unwrap();
    refused(&["show", &renamed], "contains pack base-0000");
}

#[test]
fn trust_root_rotation_document_integrates_with_ledger() {
    let dir = Dir(tempfile::tempdir().unwrap());
    let p = |name: &str| dir.path(name);
    let keys = ["a", "b", "c", "d"].map(|name| dir.key(name));
    let [a, b, c, d] = keys.each_ref().map(|(_, public)| format!("base={public}"));

    // v1.pmroot
    let draft1 = p("v1.pmroot.draft");
    call(&["root", &draft1, "1", "2", "2", &a, &b, &c]).unwrap();
    call(&["sign", "--yes", &keys[0].0, &p("r1a"), &draft1]).unwrap();
    call(&["sign", "--yes", &keys[1].0, &p("r1b"), &draft1]).unwrap();
    call(&["merge", &p("roots"), "-", &p("r1a"), &p("r1b")]).unwrap();

    // v2.pmroot rotating key a -> d (signed by b, c which satisfy both v1 and v2)
    let draft2 = p("v2.pmroot.draft");
    call(&["root", &draft2, "2", "2", "2", &b, &c, &d]).unwrap();
    call(&["sign", "--yes", &keys[1].0, &p("r2b"), &draft2]).unwrap();
    call(&["sign", "--yes", &keys[2].0, &p("r2c"), &draft2]).unwrap();
    call(&[
        "merge",
        &p("rotated"),
        &p("roots/v1.pmroot"),
        &p("r2b"),
        &p("r2c"),
    ])
    .unwrap();

    let genesis = load_document(Path::new(&p("roots/v1.pmroot")))
        .unwrap()
        .1
        .open_current_root()
        .unwrap();
    let doc2 = fs::read(p("rotated/v2.pmroot")).unwrap();
    let ledger_dir = Path::new(&p("ledger")).to_path_buf();
    let mut ledger =
        pmev_cas::packfile::TrustRootLedger::open(genesis.clone(), &ledger_dir).unwrap();
    assert_eq!(ledger.apply_rotation(&doc2).unwrap(), 2);
    let reopened = pmev_cas::packfile::TrustRootLedger::open(genesis, &ledger_dir).unwrap();
    assert_eq!(reopened.version(), 2);
}
