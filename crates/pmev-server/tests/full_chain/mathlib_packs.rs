use super::*;

pub(super) const MIB_U64: u64 = 1 << 20;

async fn disk_file(
    State(root): State<Arc<PathBuf>>,
    UrlPath(name): UrlPath<String>,
    headers: HeaderMap,
) -> Response {
    if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains("..") {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let path = root.join(&name);
    let Ok(mut opened) = File::open(&path) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Ok(meta) = opened.metadata() else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let total = meta.len();
    let Some(range) = headers.get(header::RANGE) else {
        let mut buf = Vec::with_capacity(total as usize);
        if opened.read_to_end(&mut buf).is_err() {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        return Bytes::from(buf).into_response();
    };
    let range = range.to_str().unwrap().strip_prefix("bytes=").unwrap();
    let (from, to) = range.split_once('-').unwrap();
    let (from, to): (u64, u64) = (from.parse().unwrap(), to.parse().unwrap());
    let len = to - from + 1;
    opened.seek(SeekFrom::Start(from)).unwrap();
    let mut buf = Vec::with_capacity(len as usize);
    opened.take(len).read_to_end(&mut buf).unwrap();
    let content_range = format!("bytes {from}-{to}/{total}");
    (
        StatusCode::PARTIAL_CONTENT,
        [(header::CONTENT_RANGE, content_range)],
        Bytes::from(buf),
    )
        .into_response()
}

pub(super) struct PublishedMathlib {
    pub(super) packs: Vec<PackRef>,
    pub(super) private: Option<Origin>,
    pub(super) root: Value,
    pub(super) key: SigningKey,
    pub(super) module_count: usize,
    pub(super) raw_bytes: u64,
    pub(super) packed_bytes: u64,
    _pack_dir: tempfile::TempDir,
}

fn find_module_dir<'a>(mathlib_dirs: &'a [PathBuf], rel_stem: &str) -> Option<&'a Path> {
    mathlib_dirs
        .iter()
        .map(PathBuf::as_path)
        .find(|dir| dir.join(format!("{rel_stem}.olean")).is_file())
}

/// Discovers the exact transitive Mathlib import closure of `root_imports` via
/// `pmev_cas::relocator::module_imports`, relocates every `.olean` and `.ir` group into
/// non-overlapping `BASE_WINDOW` slots, builds signed `.lcas`/`.ltoc`/`.obao` packs on disk,
/// and serves them over loopback HTTP with `Range` support.
pub(super) async fn publish_mathlib_closure(
    mathlib_dirs: &[PathBuf],
    root_imports: &[&str],
    private: bool,
) -> PublishedMathlib {
    use pmev_cas::relocator::{parse_header, LibraryReservations};

    // Lean reuses the original dependency addresses for header snapshots.
    // Keep packed modules clear of the worker's unrelocated standard library.
    let toolchain_lib = setting("PMEV_TEST_LEAN").join("lib").join("lean");
    let libraries = LibraryReservations::read(&[toolchain_lib]).unwrap();
    let mut visited = BTreeSet::new();
    let mut queue: VecDeque<String> = root_imports.iter().map(|s| (*s).to_owned()).collect();
    let mut discovered: Vec<(String, PathBuf, String)> = Vec::new();
    while let Some(name) = queue.pop_front() {
        if !visited.insert(name.clone()) {
            continue;
        }
        let rel_stem = name.replace('.', "/");
        let Some(root_dir) = find_module_dir(mathlib_dirs, &rel_stem) else {
            // Modules from Lean stdlib (`Init`, `Std`, `Lean`, `Lake`) live in the worker's
            // local Lean toolchain directory and do not belong in Mathlib base packs.
            continue;
        };
        let olean = fs::read(root_dir.join(format!("{rel_stem}.olean"))).unwrap();
        libraries
            .check_version(&parse_header(&olean, 0).unwrap())
            .unwrap();
        let imports =
            module_imports(&olean).unwrap_or_else(|err| panic!("module_imports({name}): {err}"));
        for imp in imports {
            if !visited.contains(&imp) {
                queue.push_back(imp);
            }
        }
        discovered.push((name, root_dir.to_owned(), rel_stem));
    }
    assert!(
        !discovered.is_empty(),
        "no Mathlib modules discovered from imports {root_imports:?}"
    );
    discovered.sort_by(|a, b| a.0.cmp(&b.0));

    // Plan non-overlapping relocation slots across all discovered modules using metadata only.
    const OLEAN_EXTS: [&str; 3] = [".olean", ".olean.server", ".olean.private"];
    const IR_EXTS: [&str; 2] = [".ir.sig", ".ir"];
    let mut spans: Vec<(String, u64)> = Vec::with_capacity(discovered.len() * 2);
    let mut raw_lens: Vec<u64> = Vec::with_capacity(discovered.len());
    for (name, dir, rel_stem) in &discovered {
        let mut mod_raw = 0u64;
        let mut olean_span = 0u64;
        for ext in OLEAN_EXTS {
            let p = dir.join(format!("{rel_stem}{ext}"));
            if let Ok(meta) = fs::metadata(&p) {
                mod_raw += meta.len();
                olean_span += meta.len().next_multiple_of(REGION_ALIGN);
            }
        }
        spans.push((format!("{name}.olean"), olean_span));

        let mut ir_span = 0u64;
        let mut ir_count = 0usize;
        for ext in IR_EXTS {
            let p = dir.join(format!("{rel_stem}{ext}"));
            if let Ok(meta) = fs::metadata(&p) {
                mod_raw += meta.len();
                ir_span += meta.len().next_multiple_of(REGION_ALIGN);
                ir_count += 1;
            }
        }
        assert!(
            ir_count == 0 || ir_count == 2,
            "{name}: expected both .ir.sig and .ir or neither"
        );
        if ir_count == 2 {
            spans.push((format!("{name}.ir"), ir_span));
        }
        raw_lens.push(mod_raw);
    }
    let table =
        SlotTable::plan_with_libraries(&SlotTable::default(), &[], &libraries, spans).unwrap();
    let total_raw: u64 = raw_lens.iter().sum();
    let ranges = plan_packs(&raw_lens, 256 * MIB_U64);

    let key = SigningKey::from_bytes(&[1; 32]);
    let online = SigningKey::from_bytes(&[3; 32]);
    let public = |k: &SigningKey| k.verifying_key().to_bytes();
    let root = json!({
        "version": 1,
        "base_keys": [hex::encode(public(&key))],
        "base_threshold": 1,
        "extension_keys": [hex::encode(public(&online))],
        "extension_threshold": 1,
    });

    let pack_dir = tempfile::tempdir().unwrap();
    let (base_url, private) = if private {
        let origin = Origin::serve(pack_dir.path()).await;
        (origin.packs_url(), Some(origin))
    } else {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let serve_root = Arc::new(pack_dir.path().to_owned());
        let app = axum::Router::new()
            .route("/{name}", axum::routing::get(disk_file))
            .with_state(serve_root);
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (base_url, None)
    };

    let threads = std::thread::available_parallelism()
        .map_or(1, usize::from)
        .min(8);
    let mut packs = Vec::with_capacity(ranges.len());
    let mut total_packed = 0u64;

    struct RelocatedModule {
        name: String,
        layout: ModuleLayout,
        files: Vec<(FileKind, Vec<u8>)>,
    }

    for (pack_idx, range) in ranges.into_iter().enumerate() {
        let slice = &discovered[range];
        let next = AtomicUsize::new(0);
        let relocated: Vec<RelocatedModule> = {
            let batches: Vec<Vec<(usize, RelocatedModule)>> = std::thread::scope(|scope| {
                let handles: Vec<_> = (0..threads)
                    .map(|_| {
                        scope.spawn(|| {
                            let mut local = Vec::new();
                            loop {
                                let i = next.fetch_add(1, Ordering::Relaxed);
                                if i >= slice.len() {
                                    return local;
                                }
                                let (ref name, ref dir, ref rel_stem) = slice[i];
                                let mut olean_raw = Vec::with_capacity(3);
                                for ext in OLEAN_EXTS {
                                    let p = dir.join(format!("{rel_stem}{ext}"));
                                    if p.is_file() {
                                        olean_raw.push(fs::read(p).unwrap());
                                    }
                                }
                                let olean_views: Vec<&[u8]> =
                                    olean_raw.iter().map(Vec::as_slice).collect();
                                let is_module = check_module_parts(&olean_views)
                                    .unwrap_or_else(|e| panic!("check_module_parts({name}): {e}"));
                                let olean_slot = table.get(&format!("{name}.olean")).unwrap();
                                let (moved_olean, _) =
                                    relocate_group(&olean_views, olean_slot.base)
                                        .unwrap_or_else(|e| panic!("relocate olean({name}): {e}"));

                                let mut files: Vec<(FileKind, Vec<u8>)> = Vec::with_capacity(5);
                                let mut olean_iter = moved_olean.into_iter();
                                files.push((FileKind::Olean, olean_iter.next().unwrap()));
                                if is_module {
                                    files.push((FileKind::OleanServer, olean_iter.next().unwrap()));
                                    files
                                        .push((FileKind::OleanPrivate, olean_iter.next().unwrap()));
                                }

                                let ir_sig_path = dir.join(format!("{rel_stem}.ir.sig"));
                                let ir_path = dir.join(format!("{rel_stem}.ir"));
                                if ir_sig_path.is_file() && ir_path.is_file() {
                                    let ir_sig = fs::read(ir_sig_path).unwrap();
                                    libraries
                                        .check_version(&parse_header(&ir_sig, 0).unwrap())
                                        .unwrap();
                                    let ir = fs::read(ir_path).unwrap();
                                    let ir_slot = table.get(&format!("{name}.ir")).unwrap();
                                    let (moved_ir, _) =
                                        relocate_group(&[&ir_sig, &ir], ir_slot.base)
                                            .unwrap_or_else(|e| panic!("relocate ir({name}): {e}"));
                                    let mut ir_iter = moved_ir.into_iter();
                                    let moved_sig = ir_iter.next().unwrap();
                                    let moved_body = ir_iter.next().unwrap();
                                    // `FileKind::ALL` order puts `Ir` before `IrSig`.
                                    files.push((FileKind::Ir, moved_body));
                                    files.push((FileKind::IrSig, moved_sig));
                                }

                                local.push((
                                    i,
                                    RelocatedModule {
                                        name: name.clone(),
                                        layout: if is_module {
                                            ModuleLayout::WithSidecars
                                        } else {
                                            ModuleLayout::Plain
                                        },
                                        files,
                                    },
                                ));
                            }
                        })
                    })
                    .collect();
                handles.into_iter().map(|h| h.join().unwrap()).collect()
            });
            let mut indexed: Vec<(usize, RelocatedModule)> =
                batches.into_iter().flatten().collect();
            indexed.sort_by_key(|(i, _)| *i);
            indexed.into_iter().map(|(_, m)| m).collect()
        };

        let pack_id = format!("mathlib-p11-{pack_idx:04}");
        let inputs: Vec<ModuleInput<'_>> = relocated
            .iter()
            .map(|m| ModuleInput {
                name: &m.name,
                layout: m.layout,
                files: m
                    .files
                    .iter()
                    .map(|(kind, data)| FileInput { kind: *kind, data })
                    .collect(),
            })
            .collect();
        let spec = PackSpec {
            pack_id: &pack_id,
            toolchain: TOOLCHAIN,
            epoch: 1,
            zstd_level: 1,
        };
        let built = build_pack(&spec, &inputs, None)
            .unwrap_or_else(|err| panic!("build_pack({pack_id}): {err}"));
        let manifest = sign_manifest(&built.manifest, std::slice::from_ref(&key)).unwrap();
        let outboard = built.outboard.encode();
        let lcas_name = format!("{pack_id}.lcas");
        let manifest_name = format!("{pack_id}.ltoc");
        let outboard_name = format!("{pack_id}.obao");
        fs::write(pack_dir.path().join(&lcas_name), &built.lcas).unwrap();
        fs::write(pack_dir.path().join(&manifest_name), &manifest).unwrap();
        fs::write(pack_dir.path().join(&outboard_name), &outboard).unwrap();

        let lcas_len = built.lcas.len() as u64;
        total_packed += lcas_len;
        packs.push(PackRef {
            pack_id,
            bao_root: built.outboard.root().to_hex().to_string(),
            size: lcas_len,
            r2_url: format!("{base_url}/{lcas_name}"),
            manifest_url: format!("{base_url}/{manifest_name}"),
            manifest_size: manifest.len() as u32,
            outboard_url: format!("{base_url}/{outboard_name}"),
            dictionary_url: None,
            p2p_peers: Vec::new(),
        });
    }

    PublishedMathlib {
        packs,
        private,
        root,
        key,
        module_count: discovered.len(),
        raw_bytes: total_raw,
        packed_bytes: total_packed,
        _pack_dir: pack_dir,
    }
}

pub(super) fn edge_vars_packs(state: &Path, host_origin: &str, packs: &[PackRef]) -> Vars {
    let mut vars = edge_vars(state, host_origin, &unused_pack());
    let file = state.join("environments.json");
    let environments = json!({
        "env-v1": {
            "toolchain": TOOLCHAIN,
            "base_packs": packs,
        },
    });
    fs::write(&file, environments.to_string()).unwrap();
    vars.insert(
        "PM_VERIFY_EDGE_ENVIRONMENTS".into(),
        file.to_str().unwrap().into(),
    );
    vars
}
