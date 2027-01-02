use super::*;

pub(super) fn lane_config(state: &Path) -> LaneConfig {
    let l1 = config(&vars(state)).lanes.remove(0);
    LaneConfig {
        id: LANE.into(),
        lane: LeanLane::DagL2,
        capability: DAG_CAPABILITY.into(),
        environment: ENV.into(),
        submit_token: Secret::new(TOKEN).unwrap(),
        canonical_worker_id: Some("dag-center".into()),
        ..l1
    }
}

pub(super) fn make_signer(state: &Path) -> ReceiptSigner {
    lane_signer(state, &lane_config(state)).unwrap()
}

pub(super) fn register_worker(store: &Store, worker_id: &str, member_id: &str, now: u64) {
    let profile = WorkerProfile {
        worker_id: worker_id.into(),
        member_id: member_id.into(),
        display_name: None,
        memory_tier: MemoryTier::T1_16G,
        total_ram_mb: 16_384,
        sandbox_cap_ram_mb: 8_192,
        zram_cap_mb: 0,
        cpu_logical_cores: 8,
        nat_type: NatType::Cone,
        uplink_kbps: 20_000,
        isp_region_tag: "test".into(),
        iroh_node_id: None,
    };
    store.register_worker(profile, now).unwrap();
}

fn proof_module(name: &str, deps: &[&str]) -> (Value, String) {
    let sig = format!("theorem {name}.main : Big.two = 2");
    let src = format!("{sig} := rfl\n");
    let module = json!({
        "module_name": name,
        "role": "proof",
        "source_sha256": sha(src.as_bytes()),
        "deps": deps,
        "imports": ["Init"],
        "signatures": [sig],
    });
    (module, src)
}

/// 3-module chain: `Big.Defs` (definitions) -> `Big.A` (proof) -> `Big.Root` (proof).
pub(super) fn chain_manifest() -> (String, BTreeMap<String, String>) {
    let defs = json!({
        "module_name": "Big.Defs",
        "role": "definitions",
        "source_sha256": sha(DEFS_SRC.as_bytes()),
        "imports": ["Init"],
    });
    let (mod_a, src_a) = proof_module("Big.A", &["Big.Defs"]);
    let (mod_root, src_root) = proof_module("Big.Root", &["Big.A"]);
    let manifest = json!({
        "schema_version": 1,
        "root": "Big.Root",
        "modules": [defs, mod_a, mod_root],
    })
    .to_string();
    let sources = BTreeMap::from([
        (sha(DEFS_SRC.as_bytes()), DEFS_SRC.to_owned()),
        (sha(src_a.as_bytes()), src_a),
        (sha(src_root.as_bytes()), src_root),
    ]);
    (manifest, sources)
}

/// 4-module diamond: `Big.Defs` -> (`Big.A`, `Big.B`) -> `Big.Root`.
pub(super) fn diamond_manifest() -> (String, BTreeMap<String, String>) {
    let defs = json!({
        "module_name": "Big.Defs",
        "role": "definitions",
        "source_sha256": sha(DEFS_SRC.as_bytes()),
        "imports": ["Init"],
    });
    let (mod_a, src_a) = proof_module("Big.A", &["Big.Defs"]);
    let (mod_b, src_b) = proof_module("Big.B", &["Big.Defs"]);
    let (mod_root, src_root) = proof_module("Big.Root", &["Big.A", "Big.B"]);
    let manifest = json!({
        "schema_version": 1,
        "root": "Big.Root",
        "modules": [defs, mod_a, mod_b, mod_root],
    })
    .to_string();
    let sources = BTreeMap::from([
        (sha(DEFS_SRC.as_bytes()), DEFS_SRC.to_owned()),
        (sha(src_a.as_bytes()), src_a),
        (sha(src_b.as_bytes()), src_b),
        (sha(src_root.as_bytes()), src_root),
    ]);
    (manifest, sources)
}

/// Single proof module (no definitions): useful to verify D29 queue-time immunity.
pub(super) fn single_proof_manifest() -> (String, BTreeMap<String, String>) {
    let sig = "theorem Solo.Root.main : True";
    let src = "theorem Solo.Root.main : True := trivial\n";
    let root = json!({
        "module_name": "Solo.Root",
        "role": "proof",
        "source_sha256": sha(src.as_bytes()),
        "deps": [],
        "imports": ["Init"],
        "signatures": [sig],
    });
    let manifest = json!({
        "schema_version": 1,
        "root": "Solo.Root",
        "modules": [root],
    })
    .to_string();
    let sources = BTreeMap::from([(sha(src.as_bytes()), src.to_owned())]);
    (manifest, sources)
}

pub(super) fn enqueue_dag_direct(
    store: &Store,
    request_id: &str,
    manifest: &str,
    sources: &BTreeMap<String, String>,
    now: u64,
) {
    enqueue_dag_for(
        store,
        request_id,
        manifest,
        sources,
        "member-submitter",
        now,
    );
}

pub(super) fn enqueue_dag_for(
    store: &Store,
    request_id: &str,
    manifest: &str,
    sources: &BTreeMap<String, String>,
    submitter: &str,
    now: u64,
) {
    let plan = Plan::parse(manifest).unwrap();
    plan.check_sources(sources).unwrap();
    persist_dag(store, request_id, manifest, sources, submitter, now, &plan);
}

pub(super) fn persist_dag(
    store: &Store,
    request_id: &str,
    manifest: &str,
    sources: &BTreeMap<String, String>,
    submitter: &str,
    now: u64,
    plan: &Plan,
) {
    let raw_payload = payload_for(request_id, DAG_CAPABILITY, ENV, manifest);
    let request = serde_json::from_value(raw_payload["request"].clone()).unwrap();
    let envelope = serde_json::to_string(&request).unwrap();
    let root = plan.root();
    let payload = pmev_contract::pm_v1::LeanPayload {
        request,
        source: manifest.to_owned(),
        signatures: root.signatures.clone(),
        allowed_imports: None,
        required_modules: BTreeSet::new(),
        target_module: Some(root.module_name.clone()),
        allow_sorry: false,
        submitter_member_id: Some(submitter.into()),
    };
    store
        .enqueue_dag(
            NewDag {
                job: NewJob {
                    lane_id: LANE.into(),
                    payload,
                    request_envelope: Some(envelope),
                    schedule: Default::default(),
                },
                sources: sources.values().cloned().collect(),
                progress: Progress::new(plan).to_json(),
            },
            now,
        )
        .unwrap();
}

/// Claims a waiting `lean4:dag-module` job, starts it, writes a deterministic raw `.kproof`
/// into `state_dir/edge/attachments/<sha256>`, and submits `WorkerReport::KproofUploaded`.
pub(super) fn edge_complete_module_with_kproof(
    store: &Store,
    state_dir: &Path,
    worker_id: &str,
    request_id: Option<&str>,
    raw_kproof_bytes: &[u8],
    now: u64,
) -> String {
    let claimed = store
        .claim(
            ClaimFilter {
                lane_id: LANE.into(),
                worker_id: worker_id.into(),
                capabilities: vec![MODULE_CAPABILITY.into()],
                ip_prefix_16: "198.51".into(),
                environment_ids: vec![ENV.into()],
                start_ttl_ms: 60_000,
                trusted: false,
                memory_cap_mb: 8_192,
                request_id: request_id.map(str::to_owned),
            },
            now,
        )
        .unwrap()
        .expect("expected a ready lean4:dag-module job");
    let lease = claimed.lease;
    store
        .start(&lease.lease_ref(), worker_id, 120_000, now)
        .unwrap();
    let kproof_sha = sha(raw_kproof_bytes);
    let cert_dir = state_dir.join("edge").join("attachments");
    fs::create_dir_all(&cert_dir).unwrap();
    fs::write(cert_dir.join(&kproof_sha), raw_kproof_bytes).unwrap();
    store
        .submit(
            Submission {
                lease: lease.lease_ref(),
                worker_id: worker_id.into(),
                digest: sha(format!("submit-{}-{}", lease.request_id, kproof_sha).as_bytes()),
                report: WorkerReport::KproofUploaded {
                    sha256: kproof_sha,
                    size_bytes: raw_kproof_bytes.len() as u64,
                },
            },
            now,
        )
        .unwrap();
    lease.request_id
}

pub(super) fn edge_fail_module(
    store: &Store,
    worker_id: &str,
    request_id: Option<&str>,
    report: WorkerReport,
    now: u64,
) -> String {
    let claimed = store
        .claim(
            ClaimFilter {
                lane_id: LANE.into(),
                worker_id: worker_id.into(),
                capabilities: vec![MODULE_CAPABILITY.into()],
                ip_prefix_16: "198.51".into(),
                environment_ids: vec![ENV.into()],
                start_ttl_ms: 60_000,
                trusted: true,
                memory_cap_mb: 8_192,
                request_id: request_id.map(str::to_owned),
            },
            now,
        )
        .unwrap()
        .expect("expected a ready lean4:dag-module job");
    let lease = claimed.lease;
    store
        .start(&lease.lease_ref(), worker_id, 120_000, now)
        .unwrap();
    store
        .submit(
            Submission {
                lease: lease.lease_ref(),
                worker_id: worker_id.into(),
                digest: sha(format!("fail-{}", lease.request_id).as_bytes()),
                report,
            },
            now,
        )
        .unwrap();
    lease.request_id
}

pub(super) fn parse_receipt_from_status(
    store: &Store,
    signer: &ReceiptSigner,
    request_id: &str,
) -> Receipt {
    let status = store
        .job_status(LANE, request_id)
        .unwrap()
        .expect("outer DAG job must be visible in job_status");
    let signed = status
        .view
        .signed
        .expect("settled DAG job must carry a signed receipt");
    assert!(
        signer.verify(&signed),
        "signed receipt failed lane signer verification"
    );
    assert!(mac_is_valid(
        RECEIPT,
        &json!({
            "payload": signed.payload,
            "mac": signed.mac,
            "kid": signed.kid,
        })
    ));
    serde_json::from_str(&signed.payload).unwrap()
}
