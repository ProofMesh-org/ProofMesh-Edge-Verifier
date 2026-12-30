// ---------------------------------------------------------------- 信任根轮转与反扣留（O1）

fn root_with_key(version: u64, seed: u8) -> TrustRoot {
    trust_root(&PackTrustRoot {
        version,
        base_keys: vec![hex::encode(signing_key(seed).verifying_key().to_bytes())],
        base_threshold: 1,
        extension_keys: Vec::new(),
        extension_threshold: 1,
        reserved_namespaces: Vec::new(),
    })
    .unwrap()
}

#[test]
fn worker_rotates_trust_root_multi_step_and_replays_from_disk_after_restart() {
    let v1 = root_with_key(1, 1);
    let v2 = root_with_key(2, 2);
    let v3 = root_with_key(3, 3);
    let doc2 = sign_trust_root(&v2, &[signing_key(1), signing_key(2)]).unwrap();
    let doc3 = sign_trust_root(&v3, &[signing_key(2), signing_key(3)]).unwrap();

    let roots_url = serve_files(BTreeMap::from([
        ("/roots/v2.pmroot", doc2),
        ("/roots/v3.pmroot", doc3),
    ]));

    let data_v3 = olean(1);
    let data_revoked = olean(2);
    let pack_v3 = publish(make_pack(&[("Dep.A", &data_v3)], 3));
    // 用已吊销的 v1 密钥签发一个不同内容的包，确保旋转到 v3 后无法再被接受。
    let pack_v1 = publish(make_pack(&[("Dep.A", &data_revoked)], 1));

    let bench = Bench::new();
    let engine = bench.engine(compile_dependency, None, Some(v1.clone()));
    assert_eq!(engine.trust_root_version(), Some(1));

    let center = Center::new();
    center.with(|inner| {
        inner.min_trust_root_version = Some(3);
        inner.trust_root_base_url = Some(format!("{roots_url}/roots"));
        inner.jobs.push_back(importing("Dep.A", &pack_v3));
    });

    drive(&center, &engine, &FakeHost::default(), quick(), |_| {
        center.wait("v3 pack job submission", |inner| {
            !inner.submissions.is_empty()
        });
        wait_until("heartbeat reporting v3", Duration::from_secs(10), || {
            center.with(|inner| {
                inner
                    .heartbeats
                    .iter()
                    .any(|h| h.trust_root_version == Some(3))
            })
        });
    });

    assert_eq!(engine.trust_root_version(), Some(3));
    center.with(|inner| {
        assert!(matches!(
            inner.submissions[0].1.result,
            EdgeResult::DraftPassed(_)
        ));
    });
    // 旧 v1 密钥签发的包已被吊销。
    assert_eq!(
        engine
            .prepare(&importing("Dep.A", &pack_v1), &control())
            .err(),
        Some(DeclineReason::DependencyUnavailable)
    );

    // 模拟进程重启：用同一创世根 v1 重新打开本地账本，无需网络即可恢复到 v3。
    drop(engine);
    let restarted = bench.engine(compile_dependency, None, Some(v1));
    assert_eq!(restarted.trust_root_version(), Some(3));
    let prepared = restarted
        .prepare(&importing("Dep.A", &pack_v3), &control())
        .expect("restarted worker accepts v3 pack from replayed ledger");
    let result = *restarted
        .execute(prepared, &importing("Dep.A", &pack_v3), &control())
        .result;
    assert!(matches!(result, EdgeResult::DraftPassed(_)), "{result:?}");
}

#[test]
fn withheld_trust_root_pauses_claims_fail_closed_and_recovers_when_available() {
    let v1 = root_with_key(1, 1);
    let v2 = root_with_key(2, 2);
    let doc2 = sign_trust_root(&v2, &[signing_key(1), signing_key(2)]).unwrap();

    let serve_v2 = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&serve_v2);
    let roots_url = serve_dynamic(move |path| {
        if path == "/roots/v2.pmroot" && flag.load(std::sync::atomic::Ordering::SeqCst) {
            Some(doc2.clone())
        } else {
            None
        }
    });

    let data = olean(1);
    let pack_v2 = publish(make_pack(&[("Dep.A", &data)], 2));

    let bench = Bench::new();
    let engine = bench.engine_with_trust_url(
        compile_dependency,
        None,
        Some(v1),
        Some(format!("{roots_url}/roots")),
    );

    let center = Center::new();
    center.with(|inner| {
        inner.min_trust_root_version = Some(2);
        // 不下发 trust_root_base_url，验证本地 config.trust_root_base_url 生效。
        inner.jobs.push_back(importing("Dep.A", &pack_v2));
    });

    drive(&center, &engine, &FakeHost::default(), quick(), |_| {
        wait_until(
            "heartbeats while v2.pmroot is withheld",
            Duration::from_secs(10),
            || center.with(|inner| inner.heartbeats.len() >= 2),
        );
        center.with(|inner| {
            assert!(
                inner.claims.is_empty(),
                "worker must stay fail-closed and claim nothing while rotation is withheld"
            );
            assert_eq!(inner.heartbeats[0].trust_root_version, Some(1));
            assert_eq!(inner.heartbeats[1].trust_root_version, Some(1));
            assert_eq!(inner.heartbeats[1].sandbox_slots_free, 0);
        });
        assert!(!bench.trust_dir().join("v2.pmroot").exists());

        // 恢复提供 v2.pmroot 后，worker 自动轮转、落盘并恢复领单完成任务。
        serve_v2.store(true, std::sync::atomic::Ordering::SeqCst);
        center.wait("job submission after v2.pmroot served", |inner| {
            !inner.submissions.is_empty()
        });
        wait_until("heartbeat reporting v2", Duration::from_secs(10), || {
            center.with(|inner| {
                inner
                    .heartbeats
                    .iter()
                    .any(|h| h.trust_root_version == Some(2))
            })
        });
    });

    assert_eq!(engine.trust_root_version(), Some(2));
    assert!(bench.trust_dir().join("v2.pmroot").is_file());
    center.with(|inner| {
        assert!(matches!(
            inner.submissions[0].1.result,
            EdgeResult::DraftPassed(_)
        ));
    });
}

#[test]
fn forged_trust_root_rotation_keeps_worker_fail_closed_without_writing_disk() {
    let v1 = root_with_key(1, 1);
    let forged_v2 = root_with_key(2, 9);
    // 只用攻击者密钥签发，缺少旧根 key(1) 签名。
    let forged_doc = sign_trust_root(&forged_v2, &[signing_key(9)]).unwrap();
    let roots_url = serve_files(BTreeMap::from([("/roots/v2.pmroot", forged_doc)]));

    let bench = Bench::new();
    let engine = bench.engine(compile_dependency, None, Some(v1));

    let center = Center::new();
    center.with(|inner| {
        inner.min_trust_root_version = Some(2);
        inner.trust_root_base_url = Some(format!("{roots_url}/roots"));
        inner.jobs.push_back(draft("theorem t : True := trivial"));
    });

    drive(&center, &engine, &FakeHost::default(), quick(), |_| {
        wait_until(
            "two heartbeats against forged root",
            Duration::from_secs(10),
            || center.with(|inner| inner.heartbeats.len() >= 2),
        );
        center.with(|inner| {
            assert!(
                inner.claims.is_empty(),
                "must refuse claims on forged rotation"
            );
            assert_eq!(inner.heartbeats[1].trust_root_version, Some(1));
            assert_eq!(inner.heartbeats[1].sandbox_slots_free, 0);
        });
    });

    assert_eq!(engine.trust_root_version(), Some(1));
    assert!(!bench.trust_dir().join("v2.pmroot").exists());
}
