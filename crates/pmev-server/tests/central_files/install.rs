/// Only needed by clang.
const UNUSED: [&str; 3] = ["libLLVM", "libclang", "zlib"];

fn needed(relative: &str) -> bool {
    let name = relative.rsplit('/').next().unwrap();
    if is_native(relative) {
        let program = name.starts_with("lean") && name.ends_with(std::env::consts::EXE_SUFFIX);
        return (program || name.ends_with(".dll") || name.contains(".so"))
            && !UNUSED.iter().any(|unused| name.starts_with(unused));
    }
    relative.strip_prefix("lib/lean/Init").is_some_and(|rest| {
        rest.starts_with(['/', '.'])
            && FileKind::ALL
                .iter()
                .any(|kind| name.ends_with(kind.extension()))
    })
}

/// Signs all modules below `dir` and returns its entry for `library`.
fn sign_library(dir: &Path, name: &str, toolchain: &str, key: &SigningKey, out: &Path) -> Value {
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
            // The content lies unpacked in `dir` and is checked file by file.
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
    for (relative, _) in files(dir) {
        let Some(module) = relative.strip_suffix(".olean") else {
            continue;
        };
        // A pack holds at most 512 MiB.
        if offset > 350 * MIB {
            seal(std::mem::take(&mut modules), offset);
            offset = 0;
        }
        let mut parts = Vec::new();
        for kind in FileKind::ALL {
            let Ok(data) = fs::read(dir.join(format!("{module}{}", kind.extension()))) else {
                continue;
            };
            let len = data.len() as u64;
            parts.push(FileEntry {
                kind,
                codec: Codec::Raw,
                offset,
                stored_len: len,
                raw_len: len,
                hash: blake3::hash(&data),
                target_base_addr: 0x10_0000_0000 + offset * 16,
            });
            offset += len.next_multiple_of(4096);
        }
        let sidecars = parts.iter().any(|file| file.kind == FileKind::OleanServer);
        modules.push(ModuleEntry {
            name: module.replace('/', "."),
            layout: if sidecars {
                ModuleLayout::WithSidecars
            } else {
                ModuleLayout::Plain
            },
            files: parts,
        });
    }
    seal(modules, offset);
    json!({ "dir": dir, "manifests": manifests })
}

/// Lays everything out below `dir` and returns the path for `PM_VERIFY_CENTRAL_REVIEW`.
/// `extra` holds the modules of the environment outside of Lean itself.
pub fn install(
    dir: &Path,
    environment_id: &str,
    toolchain: &str,
    extra: &[(&str, &[u8])],
    key: &SigningKey,
) -> PathBuf {
    install_with_secondary(dir, environment_id, toolchain, extra, key, true)
}

/// Same as [`install`] without a secondary `sieve` kernel (D46 official-only mode).
pub fn install_official_only(
    dir: &Path,
    environment_id: &str,
    toolchain: &str,
    extra: &[(&str, &[u8])],
    key: &SigningKey,
) -> PathBuf {
    install_with_secondary(dir, environment_id, toolchain, extra, key, false)
}

fn install_with_secondary(
    dir: &Path,
    environment_id: &str,
    toolchain: &str,
    extra: &[(&str, &[u8])],
    key: &SigningKey,
    include_sieve: bool,
) -> PathBuf {
    let suffix = std::env::consts::EXE_SUFFIX;
    let lean = dir.join("lean");
    for (relative, path) in files(&setting("PMEV_TEST_LEAN")) {
        if needed(&relative) {
            copy(&path, &lean.join(relative));
        }
    }
    let program = |variable: &str, name: &str| {
        let target = dir.join(name).join(format!("{name}{suffix}"));
        copy(&setting(variable), &target);
        json!({ "program": target, "sha256": sha256(&target) })
    };
    let modules = dir.join("modules");
    for (name, object) in extra {
        let file = modules.join(format!("{}.olean", name.replace('.', "/")));
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, object).unwrap();
    }
    let native: Map<String, Value> = files(&lean)
        .into_iter()
        .filter(|(relative, _)| is_native(relative))
        .map(|(relative, path)| (relative, sha256(&path).into()))
        .collect();
    let mut env_obj = serde_json::Map::new();
    env_obj.insert("lean".into(), json!(lean));
    env_obj.insert("native".into(), Value::Object(native));
    env_obj.insert(
        "exporter".into(),
        program("PMEV_KPROOF_EXPORT", "kproof-export"),
    );
    env_obj.insert(
        "library".into(),
        json!([
            sign_library(&lean.join("lib").join("lean"), "lean", toolchain, key, dir),
            sign_library(&modules, "modules", toolchain, key, dir),
        ]),
    );
    if include_sieve {
        env_obj.insert("sieve".into(), program("PMEV_SIEVE", "fast-lean-kernel"));
    }
    env_obj.insert("replay".into(), program("PMEV_REPLAY", "kproof-replay"));
    env_obj.insert("preload".into(), json!(["Init"]));
    env_obj.insert(
        "resources".into(),
        json!({
            "kernel_threads": 2,
            "kernel_memory_mb": 4096,
            "compiler_memory_mb": 2048,
            "startup_secs": 120,
            "check_secs": 120,
        }),
    );
    let mut root = serde_json::Map::new();
    root.insert(environment_id.to_owned(), Value::Object(env_obj));
    let config = Value::Object(root);
    let file = dir.join("central.json");
    fs::write(&file, config.to_string()).unwrap();
    file
}
