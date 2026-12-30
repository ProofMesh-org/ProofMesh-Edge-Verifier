fn resolved(path: &Path) -> PathBuf {
    let real = fs::canonicalize(path).unwrap();
    match real.to_str().and_then(|text| text.strip_prefix(r"\\?\")) {
        Some(rest) if !rest.starts_with("UNC") => PathBuf::from(rest),
        _ => real,
    }
}

fn hash_blake3_streaming(path: &Path) -> blake3::Hash {
    let file = File::open(path).unwrap();
    let mut hasher = blake3::Hasher::new();
    hasher.update_reader(file).unwrap();
    hasher.finalize()
}

/// Signs all modules below `dir` using parallel streaming BLAKE3 hashing and writes `.ltoc`
/// manifests into `out`. Does not copy the `.olean`/`.ir` files.
fn sign_library_parallel(
    dir: &Path,
    name: &str,
    toolchain: &str,
    key: &SigningKey,
    out: &Path,
) -> Value {
    struct DiscoveredFile {
        module_idx: usize,
        kind: FileKind,
        path: PathBuf,
        len: u64,
    }

    let mut module_names: Vec<String> = Vec::new();
    let mut tasks: Vec<DiscoveredFile> = Vec::new();
    for (relative, _) in files(dir) {
        let Some(stem) = relative.strip_suffix(".olean") else {
            continue;
        };
        let module_idx = module_names.len();
        module_names.push(stem.replace('/', "."));
        for kind in FileKind::ALL {
            let path = dir.join(format!("{stem}{}", kind.extension()));
            if let Ok(meta) = fs::symlink_metadata(&path) {
                if meta.is_file() {
                    tasks.push(DiscoveredFile {
                        module_idx,
                        kind,
                        path,
                        len: meta.len(),
                    });
                }
            }
        }
    }
    if module_names.is_empty() {
        return json!({ "dir": dir, "manifests": [] });
    }

    let total = tasks.len();
    let hashes: Vec<blake3::Hash> = {
        let next = AtomicUsize::new(0);
        let threads = thread::available_parallelism()
            .map_or(1, usize::from)
            .min(8);
        let results: Vec<Vec<(usize, blake3::Hash)>> = thread::scope(|scope| {
            let handles: Vec<_> = (0..threads)
                .map(|_| {
                    scope.spawn(|| {
                        let mut local = Vec::new();
                        loop {
                            let idx = next.fetch_add(1, Ordering::Relaxed);
                            if idx >= total {
                                return local;
                            }
                            local.push((idx, hash_blake3_streaming(&tasks[idx].path)));
                        }
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let mut flat = vec![blake3::Hash::from_bytes([0; 32]); total];
        for batch in results {
            for (idx, hash) in batch {
                flat[idx] = hash;
            }
        }
        flat
    };

    let mut per_module: Vec<Vec<(FileKind, u64, blake3::Hash)>> =
        vec![Vec::new(); module_names.len()];
    for (task, hash) in tasks.into_iter().zip(hashes) {
        per_module[task.module_idx].push((task.kind, task.len, hash));
    }

    let mut manifests = Vec::new();
    let mut modules = Vec::new();
    let mut offset = 0u64;
    let mut seal = |modules: Vec<ModuleEntry>, size: u64| {
        let pack_id = format!("{name}-{}", manifests.len());
        let manifest = Manifest {
            pack_id: pack_id.clone(),
            toolchain: toolchain.into(),
            epoch: 1,
            lcas_len: size,
            // Content lies unpacked in `dir` and is verified file-by-file by BaseInventory.
            lcas_root: blake3::hash(pack_id.as_bytes()),
            dictionary: None,
            modules,
        };
        let file = out.join(format!("{pack_id}.ltoc"));
        fs::write(
            &file,
            sign_manifest(&manifest, std::slice::from_ref(key)).unwrap(),
        )
        .unwrap();
        manifests.push(json!({
            "file": file,
            "pack_id": pack_id,
            "bao_root": manifest.lcas_root.to_hex().to_string(),
            "size": size,
        }));
    };

    for (module_name, file_list) in module_names.into_iter().zip(per_module) {
        let mod_padded: u64 = file_list
            .iter()
            .map(|(_, len, _)| len.next_multiple_of(4096))
            .sum();
        if !modules.is_empty() && (offset + mod_padded > 350 * MIB || modules.len() >= 4_000) {
            seal(std::mem::take(&mut modules), offset);
            offset = 0;
        }
        let mut parts = Vec::with_capacity(file_list.len());
        for (kind, len, hash) in file_list {
            parts.push(FileEntry {
                kind,
                codec: Codec::Raw,
                offset,
                stored_len: len,
                raw_len: len,
                hash,
                target_base_addr: 0x10_0000_0000 + offset * 16,
            });
            offset += len.next_multiple_of(4096);
        }
        let has_server = parts.iter().any(|f| f.kind == FileKind::OleanServer);
        let has_private = parts.iter().any(|f| f.kind == FileKind::OleanPrivate);
        assert_eq!(
            has_server, has_private,
            "incomplete sidecars for module {module_name}"
        );
        modules.push(ModuleEntry {
            name: module_name,
            layout: if has_server {
                ModuleLayout::WithSidecars
            } else {
                ModuleLayout::Plain
            },
            files: parts,
        });
    }
    if !modules.is_empty() {
        seal(modules, offset);
    }
    json!({ "dir": dir, "manifests": manifests })
}

/// D46 official-only central configuration referencing `PMEV_TEST_LEAN` and `mathlib_dirs`
/// directly (read-only, without copying the multi-GiB `.olean` trees), signing `.ltoc`
/// manifests under `dir` in parallel.
pub fn install_mathlib_official_only(
    dir: &Path,
    environment_id: &str,
    toolchain: &str,
    mathlib_dirs: &[PathBuf],
    preload: &[String],
    key: &SigningKey,
) -> PathBuf {
    let suffix = std::env::consts::EXE_SUFFIX;
    let lean = resolved(&setting("PMEV_TEST_LEAN"));
    let exporter_src = resolved(&setting("PMEV_KPROOF_EXPORT"));
    let exporter_alone = exporter_src
        .parent()
        .and_then(|parent| fs::read_dir(parent).ok())
        .is_some_and(|entries| entries.count() == 1);
    let exporter = if cfg!(unix) && exporter_alone {
        exporter_src
    } else {
        let target = dir
            .join("kproof-export")
            .join(format!("kproof-export{suffix}"));
        copy(&exporter_src, &target);
        target
    };
    let replay = resolved(&setting("PMEV_REPLAY"));

    let native_files: Vec<(String, PathBuf)> = files(&lean)
        .into_iter()
        .filter(|(relative, _)| is_native(relative))
        .collect();
    let native: Map<String, Value> = {
        let next = AtomicUsize::new(0);
        let total = native_files.len();
        let threads = thread::available_parallelism()
            .map_or(1, usize::from)
            .min(8);
        let batches: Vec<Vec<(String, String)>> = thread::scope(|scope| {
            let handles: Vec<_> = (0..threads)
                .map(|_| {
                    scope.spawn(|| {
                        let mut local = Vec::new();
                        loop {
                            let idx = next.fetch_add(1, Ordering::Relaxed);
                            if idx >= total {
                                return local;
                            }
                            let (ref rel, ref path) = native_files[idx];
                            local.push((rel.clone(), sha256(path)));
                        }
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let mut map = Map::new();
        for batch in batches {
            for (rel, digest) in batch {
                map.insert(rel, Value::String(digest));
            }
        }
        map
    };

    let manifests_dir = dir.join("manifests");
    fs::create_dir_all(&manifests_dir).unwrap();
    let mut library = Vec::with_capacity(1 + mathlib_dirs.len());
    library.push(sign_library_parallel(
        &lean.join("lib").join("lean"),
        "lean",
        toolchain,
        key,
        &manifests_dir,
    ));
    for (idx, mathlib_dir) in mathlib_dirs.iter().enumerate() {
        let resolved_dir = resolved(mathlib_dir);
        library.push(sign_library_parallel(
            &resolved_dir,
            &format!("mathlib-{idx}"),
            toolchain,
            key,
            &manifests_dir,
        ));
    }

    let mut env_obj = serde_json::Map::new();
    env_obj.insert("lean".into(), json!(lean));
    env_obj.insert("native".into(), Value::Object(native));
    env_obj.insert(
        "exporter".into(),
        json!({ "program": exporter, "sha256": sha256(&exporter) }),
    );
    env_obj.insert("library".into(), Value::Array(library));
    env_obj.insert(
        "replay".into(),
        json!({ "program": replay, "sha256": sha256(&replay) }),
    );
    env_obj.insert("preload".into(), json!(preload));
    env_obj.insert(
        "resources".into(),
        json!({
            "workers": 1,
            "kernel_threads": 4,
            "kernel_memory_mb": 12_288,
            "compiler_memory_mb": 3_072,
            "startup_secs": 300,
            "check_secs": 300,
            "proofs_per_process": 50,
        }),
    );
    let mut root = serde_json::Map::new();
    root.insert(environment_id.to_owned(), Value::Object(env_obj));
    let file = dir.join("central.json");
    fs::write(&file, Value::Object(root).to_string()).unwrap();
    file
}
