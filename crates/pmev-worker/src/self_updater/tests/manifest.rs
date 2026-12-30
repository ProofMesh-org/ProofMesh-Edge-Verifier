// ---------------------------------------------------------------- 清单校验

#[test]
fn accepts_signed_release_for_this_target() {
    let lab = Lab::new();
    lab.publish(1, "1.1.0", b"artifact".to_vec());
    let updater = lab.updater();
    let release = available(updater.check());
    assert_eq!(release.version(), &Version::new(1, 1, 0));
    assert_eq!(release.size(), 8);
    assert_eq!(downloaded(&updater, &release), b"artifact");
    // 同一清单可以重复读取。
    available(updater.check());
}

/// 核对 `xtask release` 的真实产物，由 `deploy/release/e2e.sh` 调用。`PMEV_RELEASE_E2E` 目录里要有 `root.json`（embed 的输出）、
/// `feed.json`、本平台的 worker（文件名为目标名）和导出程序（目标名加 `.export`）。
#[test]
#[ignore = "needs PMEV_RELEASE_E2E with files made by the release tool"]
fn release_tool_output_is_accepted() {
    let dir = PathBuf::from(std::env::var_os("PMEV_RELEASE_E2E").unwrap());
    let mut lab = Lab::new();
    lab.root = fs::read_to_string(dir.join("root.json")).unwrap();
    lab.running = "0.0.1";
    lab.server
        .put("/feed", fs::read(dir.join("feed.json")).unwrap());
    let target = current_target().unwrap();
    let mut updater = lab.updater();
    updater.config.target = target.into();
    let release = available(updater.check());
    let artifact = fs::read(dir.join(target)).unwrap();
    assert_eq!(release.worker.size, artifact.len() as u64);
    assert_eq!(
        release.worker.sha256,
        hex::encode(Sha256::digest(&artifact))
    );
    let export = &release.components[0];
    assert_eq!(export.role, "kproof-export");
    let content = fs::read(dir.join(format!("{target}.export"))).unwrap();
    assert_eq!(export.sha256, hex::encode(Sha256::digest(&content)));
}

#[test]
fn rejects_bad_signatures() {
    let lab = Lab::new();
    let payload = lab.manifest(1, "1.1.0", b"artifact");
    let check = |envelope: &Envelope| {
        let feed = json!({"manifest": envelope}).to_string();
        lab.server.put("/feed", feed.into_bytes());
        lab.updater().check()
    };
    let good = seal(MANIFEST_DOMAIN, payload.to_string(), &[&lab.release_key]);
    available(check(&good));

    let mut tampered = good.clone();
    tampered.payload = tampered.payload.replace("1.1.0", "9.9.9");
    assert_err!(check(&tampered), UpdateError::BadSignature("manifest"));

    let mut unsigned = good.clone();
    unsigned.signatures.clear();
    assert_err!(check(&unsigned), UpdateError::BadSignature(_));

    let stranger = seal(MANIFEST_DOMAIN, payload.to_string(), &[&new_key()]);
    assert_err!(check(&stranger), UpdateError::BadSignature(_));

    // 根密钥不能代替发布密钥，根文档的签名域也不能用于清单。
    let by_root = seal(MANIFEST_DOMAIN, payload.to_string(), &[&lab.root_key]);
    assert_err!(check(&by_root), UpdateError::BadSignature(_));
    let wrong_domain = seal(ROOT_DOMAIN, payload.to_string(), &[&lab.release_key]);
    assert_err!(check(&wrong_domain), UpdateError::BadSignature(_));

    let mut garbage = good.clone();
    garbage.signatures[0].sig = "zz".into();
    assert_err!(check(&garbage), UpdateError::BadSignature(_));

    let mut flood = good;
    flood.signatures = vec![flood.signatures[0].clone(); MAX_SIGNATURES + 1];
    assert_err!(check(&flood), UpdateError::Malformed { .. });
}

#[test]
fn threshold_counts_distinct_keys() {
    let (a, b, c) = (new_key(), new_key(), new_key());
    let keys = KeySet::parse(&[public(&a), public(&b), public(&c)], 2).unwrap();
    let verify = |signers: &[&SigningKey]| {
        keys.verify(
            "manifest",
            MANIFEST_DOMAIN,
            &seal(MANIFEST_DOMAIN, "x".into(), signers),
        )
    };
    assert_err!(verify(&[&a]), DocError::BadSignature(_));
    assert_err!(verify(&[&a, &a, &a]), DocError::BadSignature(_));
    assert_err!(verify(&[&a, &new_key()]), DocError::BadSignature(_));
    verify(&[&a, &c]).unwrap();
}

#[test]
fn root_document_bounds_are_enforced() {
    let key = public(&new_key());
    assert!(KeySet::parse(std::slice::from_ref(&key), 1).is_ok());
    assert!(KeySet::parse(&[], 0).is_err());
    assert!(KeySet::parse(std::slice::from_ref(&key), 0).is_err());
    assert!(KeySet::parse(std::slice::from_ref(&key), 2).is_err());
    assert!(KeySet::parse(&[key.clone(), key.to_uppercase()], 1).is_err());
    assert!(KeySet::parse(&["not hex".into()], 1).is_err());
    // 单位元是低阶点，任何消息都可能对它“验签通过”。
    let weak = format!("01{}", "00".repeat(31));
    assert!(KeySet::parse(&[weak], 1).is_err());
    let many: Vec<_> = (0..=MAX_KEYS).map(|_| public(&new_key())).collect();
    assert!(KeySet::parse(&many, 1).is_err());
}

#[test]
fn rejects_expired_future_and_overlong_manifests() {
    let lab = Lab::new();
    let now = now_ms().unwrap();
    assert_err!(
        lab.check_payload(|m| m["expires_at_ms"] = json!(now - 1)),
        UpdateError::Expired
    );
    assert_err!(
        lab.check_payload(|m| m["issued_at_ms"] = json!(now + 2 * DAY)),
        UpdateError::NotYetValid
    );
    assert_err!(
        lab.check_payload(|m| m["expires_at_ms"] = json!(now + 91 * DAY)),
        UpdateError::Malformed { .. }
    );
    assert_err!(
        lab.check_payload(|m| m["expires_at_ms"] = json!(u64::MAX)),
        UpdateError::Malformed { .. }
    );
}

#[test]
fn clock_rollback_does_not_revive_expired_manifest() {
    let lab = Lab::new();
    let updater = lab.updater();
    let now = now_ms().unwrap();
    let feed = |sequence: u64, issued: u64, expires: u64| {
        let mut payload = lab.manifest(sequence, "1.1.0", b"artifact");
        payload["issued_at_ms"] = json!(issued);
        payload["expires_at_ms"] = json!(expires);
        let manifest = seal(MANIFEST_DOMAIN, payload.to_string(), &[&lab.release_key]);
        json!({"manifest": manifest}).to_string().into_bytes()
    };
    let mut state = State::default();
    available(updater.evaluate(&feed(1, now, now + 5 * DAY), &mut state, now));
    // 时钟被拨回 10 天，另一份在真实时间已过期的清单仍要被拒绝。
    assert_err!(
        updater.evaluate(
            &feed(2, now - 12 * DAY, now - DAY),
            &mut state,
            now - 10 * DAY
        ),
        UpdateError::Expired
    );
}

#[test]
fn rejects_replay_equivocation_and_downgrade() {
    let lab = Lab::new();
    lab.publish(5, "1.1.0", b"artifact".to_vec());
    available(lab.updater().check());
    lab.publish(4, "1.2.0", b"artifact".to_vec());
    assert_err!(lab.updater().check(), UpdateError::Replayed);
    // 同一序号的另一份内容。
    lab.publish(5, "1.2.0", b"artifact".to_vec());
    assert_err!(lab.updater().check(), UpdateError::Replayed);
    lab.publish(6, "0.9.9", b"artifact".to_vec());
    assert_err!(lab.updater().check(), UpdateError::Downgrade { .. });
    lab.publish(7, "1.0.0-rc.1", b"artifact".to_vec());
    assert_err!(lab.updater().check(), UpdateError::Downgrade { .. });
    lab.publish(8, "1.0.0", b"artifact".to_vec());
    assert_eq!(lab.updater().check().unwrap(), Check::UpToDate);
}

fn add_file(manifest: &mut serde_json::Value, role: &str, byte: &str) {
    let files = manifest["artifacts"][1]["files"].as_array_mut().unwrap();
    let mut file = files[0].clone();
    file["role"] = json!(role);
    file["sha256"] = json!(byte.repeat(32));
    files.push(file);
}

#[test]
fn the_retired_single_file_format_is_named_in_the_error() {
    let lab = Lab::new();
    let mut payload = lab.manifest(1, "1.1.0", b"artifact");
    payload["schema"] = json!("pmev-update-manifest-v1");
    let old = seal(
        b"pmev-update-manifest-v1\n",
        payload.to_string(),
        &[&lab.release_key],
    );
    let feed = json!({"manifest": old}).to_string();
    lab.server.put("/feed", feed.into_bytes());
    assert_err!(lab.updater().check(), UpdateError::RetiredFormat);
}

#[test]
fn rejects_malformed_manifests() {
    let lab = Lab::new();
    let edits: &[fn(&mut serde_json::Value)] = &[
        |m| m["schema"] = json!("pmev-update-manifest-v3"),
        |m| m["product"] = json!("pmev-server"),
        |m| m["version"] = json!("latest"),
        |m| m["sequence"] = json!(-1),
        |m| m["artifacts"][1]["files"][0]["size"] = json!(0),
        |m| m["artifacts"][1]["files"][0]["sha256"] = json!("abc"),
        |m| m["artifacts"][1]["files"] = json!([]),
        |m| m["artifacts"][1]["files"][0]["role"] = json!("kproof-export"),
        |m| m["artifacts"][1]["files"][0]["lean_version"] = json!("latest"),
        // 同一角色两次、同一内容两次、文件过多、能逃出目录的角色名。
        |m| add_file(m, "worker", "11"),
        |m| {
            let copy = m["artifacts"][1]["files"][0]["sha256"].clone();
            add_file(m, "extra", "11");
            m["artifacts"][1]["files"][1]["sha256"] = copy;
        },
        |m| (0..MAX_FILES).for_each(|n| add_file(m, &format!("x{n}"), &format!("{n:02}"))),
        |m| add_file(m, "../x", "11"),
        |m| add_file(m, "a/b", "11"),
        |m| add_file(m, "", "11"),
        |m| add_file(m, "-x", "11"),
        |m| add_file(m, "C:", "11"),
        |m| m["artifacts"] = json!(vec![m["artifacts"][1].clone(); 2]),
        |m| m["artifacts"] = json!(vec![m["artifacts"][0].clone(); MAX_ARTIFACTS + 1]),
    ];
    for (index, edit) in edits.iter().enumerate() {
        let result = lab.check_payload(|m| {
            m["sequence"] = json!(index + 1);
            edit(m);
        });
        assert!(
            matches!(result, Err(UpdateError::Malformed { .. })),
            "case {index}: {result:?}"
        );
    }
    assert_err!(
        lab.check_payload(|m| {
            m["sequence"] = json!(100);
            m["artifacts"][1]["target"] = json!("elsewhere");
        }),
        UpdateError::NoArtifact(_)
    );
    assert_err!(
        lab.check_payload(|m| {
            m["sequence"] = json!(101);
            m["artifacts"][1]["files"][0]["size"] = json!(MAX_WORKER_BYTES + 1);
        }),
        UpdateError::TooLarge(MAX_WORKER_BYTES)
    );
    assert_err!(
        lab.check_payload(|m| {
            m["sequence"] = json!(102);
            add_file(m, "kproof-export", "11");
            m["artifacts"][1]["files"][1]["size"] = json!(MAX_COMPONENT_BYTES + 1);
        }),
        UpdateError::TooLarge(MAX_COMPONENT_BYTES)
    );
    for body in [&b""[..], b"[]", b"{", b"\xff\xfe", b"{\"manifest\":null}"] {
        lab.server.put("/feed", body.to_vec());
        assert_err!(lab.updater().check(), UpdateError::Malformed { .. });
    }
    let nested = [vec![b'['; 100_000], vec![b']'; 100_000]].concat();
    lab.server.put("/feed", nested);
    assert_err!(lab.updater().check(), UpdateError::Malformed { .. });
}
