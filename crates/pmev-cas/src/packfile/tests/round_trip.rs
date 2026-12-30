#[test]
fn pack_round_trips_through_signature_dictionary_and_bao() {
    let fixture = Fixture::new();
    let manifest = fixture
        .trust()
        .open_manifest(&fixture.signed_toc())
        .unwrap();
    assert_eq!(*manifest, fixture.pack.manifest);
    let bytes = fixture.dictionary.bytes().to_vec();
    let dictionary = Dictionary::open(&manifest, bytes).unwrap();
    let mut unpacker = Unpacker::new(&manifest, Some(&dictionary)).unwrap();
    let range = whole(&fixture.pack);
    for module in &fixture.modules {
        let entry = manifest.module(&module.name).unwrap();
        assert_eq!(entry.layout, module.layout);
        assert_eq!(entry.files.len(), module.files.len());
        for (file, (kind, data)) in entry.files.iter().zip(&module.files) {
            assert_eq!((file.kind, file.codec), (*kind, Codec::ZstdDictionary));
            assert_eq!(file.offset % PAGE, 0);
            assert_eq!(unpacker.extract(file, &range).unwrap(), *data);
        }
    }
    assert_eq!(fixture.pack.lcas.len() as u64 % PAGE, 0);
    // 同样输入得到同样字节。
    let again = build(&fixture.modules, Some(&fixture.dictionary)).unwrap();
    assert_eq!(again.lcas, fixture.pack.lcas);
    assert_eq!(again.manifest, fixture.pack.manifest);
}

#[test]
fn module_paths_match_lean_layout() {
    let fixture = Fixture::new();
    let module = &fixture.pack.manifest.modules[0];
    let paths: Vec<_> = module
        .files
        .iter()
        .map(|f| module.relative_path(f.kind))
        .collect();
    assert_eq!(
        paths,
        [
            "Mathlib/Algebra/M0.olean",
            "Mathlib/Algebra/M0.olean.server",
            "Mathlib/Algebra/M0.olean.private",
            "Mathlib/Algebra/M0.ir",
            "Mathlib/Algebra/M0.ir.sig",
        ]
    );
}

#[test]
fn dictionary_must_match_the_manifest() {
    let fixture = Fixture::new();
    let manifest = fixture
        .trust()
        .open_manifest(&fixture.signed_toc())
        .unwrap();
    let mut bytes = fixture.dictionary.bytes().to_vec();
    bytes[100] ^= 1;
    assert!(matches!(
        Dictionary::open(&manifest, bytes),
        Err(PackError::WrongDictionary)
    ));
    assert!(matches!(
        Unpacker::new(&manifest, None),
        Err(PackError::WrongDictionary)
    ));
    let samples: Vec<_> = (500..900).map(|seed| object(seed, 0, 4000)).collect();
    let other = Dictionary::train(&samples).unwrap();
    assert!(Unpacker::new(&manifest, Some(&other)).is_err());
}

#[test]
fn singleton_limits_cover_v1_and_v2_fallback_with_and_without_dictionary() {
    let fixture = Fixture::new();
    let trust = fixture.trust();
    let raw = object(1, BASE_WINDOW.start, 5000);
    let structured = valid_olean_region(BASE_WINDOW.start + BASE_ALIGN, 400, None);
    let inputs = [("Plain", &raw), ("Grouped", &structured)].map(|(name, data)| ModuleInput {
        name,
        layout: ModuleLayout::Plain,
        files: vec![FileInput {
            kind: FileKind::Olean,
            data,
        }],
    });
    let spec = PackSpec {
        pack_id: "bounds",
        toolchain: "lean",
        epoch: 1,
        zstd_level: 3,
    };
    for dictionary in [None, Some(&fixture.dictionary)] {
        for compression in [PackCompression::Zstd, PackCompression::OleanzS4] {
            let mut pack =
                build_pack_with_compression(&spec, &inputs, dictionary, compression).unwrap();
            assert_eq!(
                pack.manifest.uses_oleanz(),
                compression != PackCompression::Zstd
            );
            let verified = trust
                .open_manifest(&sign_manifest(&pack.manifest, &[key(1)]).unwrap())
                .unwrap();
            let group = &verified.modules[0].files;
            let file = &group[0];
            assert_eq!(
                file.codec,
                if dictionary.is_some() {
                    Codec::ZstdDictionary
                } else {
                    Codec::Zstd
                }
            );
            let range = whole(&pack);
            let mut tight = Unpacker::with_limits(
                &verified,
                dictionary,
                UnpackerLimits {
                    max_group_raw_len: file.raw_len - 1,
                    ..UnpackerLimits::default()
                },
            )
            .unwrap();
            assert!(matches!(
                tight.extract_group(group, &range),
                Err(PackError::LimitExceeded(_))
            ));
            assert!(matches!(
                tight.extract(file, &range),
                Err(PackError::LimitExceeded(_))
            ));
            let mut narrow = Unpacker::with_limits(
                &verified,
                dictionary,
                UnpackerLimits {
                    max_zstd_window_log: 12,
                    ..UnpackerLimits::default()
                },
            )
            .unwrap();
            assert!(matches!(
                narrow.extract(file, &range),
                Err(PackError::Zstd(_))
            ));

            // Replace the single-segment bit by an explicit window descriptor.
            // Keep the known content size, which allows Zstd's one-shot shortcut.
            let len = file.stored_len as usize;
            assert!(len < PAGE as usize);
            assert_ne!(pack.lcas[4] & 0x20, 0);
            pack.lcas[4] &= !0x20;
            pack.lcas.copy_within(5..len, 6);
            pack.manifest.modules[0].files[0].stored_len += 1;
            for log in [24, 25] {
                pack.lcas[5] = (log - 10) << 3;
                pack.outboard = Outboard::create(&pack.lcas).unwrap();
                pack.manifest.lcas_root = pack.outboard.root();
                let signed = sign_manifest(&pack.manifest, &[key(1)]).unwrap();
                let verified = trust.open_manifest(&signed).unwrap();
                let range = whole(&pack);
                let mut default_reader = Unpacker::new(&verified, dictionary).unwrap();
                let files = &verified.modules[0].files;
                assert_eq!(
                    default_reader.extract_group(files, &range).is_ok(),
                    log == 24
                );
                let mut unpacker = Unpacker::with_limits(
                    &verified,
                    dictionary,
                    UnpackerLimits {
                        max_group_raw_len: file.raw_len,
                        max_zstd_window_log: 31,
                        ..UnpackerLimits::default()
                    },
                )
                .unwrap();
                let result = unpacker.extract_group(files, &range);
                if log == 24 {
                    assert_eq!(result.unwrap()[0], raw);
                } else {
                    assert!(matches!(result, Err(PackError::Zstd(_))));
                }
            }
        }
    }
}

#[test]
fn extraction_is_bounded_and_checked() {
    let fixture = Fixture::new();
    let manifest = fixture
        .trust()
        .open_manifest(&fixture.signed_toc())
        .unwrap();
    let mut unpacker = Unpacker::new(&manifest, Some(&fixture.dictionary)).unwrap();
    let range = whole(&fixture.pack);
    let good = manifest.modules[0].files[1].clone();
    // 实际内容比声明长：缓冲区按声明分配，不会继续膨胀。
    let mut bomb = good.clone();
    bomb.raw_len -= 1;
    assert!(matches!(
        unpacker.extract(&bomb, &range),
        Err(PackError::Zstd(_))
    ));
    let mut short = good.clone();
    short.raw_len += 1;
    assert!(matches!(
        unpacker.extract(&short, &range),
        Err(PackError::ContentMismatch)
    ));
    let mut renamed = good.clone();
    renamed.hash = manifest.modules[0].files[0].hash;
    assert!(matches!(
        unpacker.extract(&renamed, &range),
        Err(PackError::ContentMismatch)
    ));
    let mut outside = good.clone();
    outside.offset = u64::MAX - 10;
    assert!(matches!(
        unpacker.extract(&outside, &range),
        Err(PackError::NotCovered)
    ));
    let foreign = Outboard::create(b"other").unwrap();
    let foreign = foreign.verify_range(0, b"other".to_vec()).unwrap();
    assert!(matches!(
        unpacker.extract(&good, &foreign),
        Err(PackError::Mismatch("bao_root"))
    ));
    assert!(unpacker.extract(&good, &range).is_ok());
}

#[test]
fn incompressible_files_are_stored_raw() {
    let mut data = object(1, BASE_WINDOW.start, 88);
    let mut noise = vec![0; 20_000];
    blake3::Hasher::new().finalize_xof().fill(&mut noise);
    data.extend_from_slice(&noise);
    let module = Module {
        name: "Noise".into(),
        layout: ModuleLayout::Plain,
        files: vec![(FileKind::Olean, data.clone())],
    };
    let pack = build(&[module], None).unwrap();
    let toc = sign_manifest(&pack.manifest, &[key(1)]).unwrap();
    let manifest = Fixture::new().trust().open_manifest(&toc).unwrap();
    let file = &manifest.modules[0].files[0];
    assert_eq!(file.codec, Codec::Raw);
    let mut limited = Unpacker::with_limits(
        &manifest,
        None,
        UnpackerLimits {
            max_group_raw_len: file.raw_len - 1,
            ..UnpackerLimits::default()
        },
    )
    .unwrap();
    assert!(matches!(
        limited.extract(file, &whole(&pack)),
        Err(PackError::LimitExceeded(_))
    ));
    let mut unpacker = Unpacker::new(&manifest, None).unwrap();
    assert_eq!(unpacker.extract(file, &whole(&pack)).unwrap(), data);
}

#[test]
fn packs_are_split_in_topological_order() {
    assert_eq!(
        plan_packs(&[3, 3, 3, 10, 1, 1], 6),
        [0..2, 2..3, 3..4, 4..6]
    );
    assert_eq!(plan_packs(&[u64::MAX, u64::MAX], u64::MAX), [0..1, 1..2]);
    assert!(plan_packs(&[], 6).is_empty());
}

/// 用真实 Lean 工具链的产物测压缩率与清单大小。
/// 需要 `PMEV_LEAN_LIB` 指向 `lib/lean`；基址只在内存中改写，不代表完成了重定位。
#[test]
#[ignore = "needs PMEV_LEAN_LIB"]
fn real_lean_modules_round_trip() {
    use std::path::{Path, PathBuf};
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().is_some_and(|ext| ext == "olean") {
                out.push(path);
            }
        }
    }
    let lib = PathBuf::from(std::env::var("PMEV_LEAN_LIB").unwrap());
    let mut paths = Vec::new();
    walk(&lib.join("Init"), &mut paths);
    paths.push(lib.join("LeanChecker.olean"));
    paths.sort();
    let mut base = BASE_WINDOW.start;
    let mut modules = Vec::new();
    for path in &paths {
        let stem = path.with_extension("");
        let relative = stem.strip_prefix(&lib).unwrap();
        let parts: Vec<_> = relative.iter().map(|part| part.to_str().unwrap()).collect();
        let mut files = Vec::new();
        for kind in FileKind::ALL {
            let file = PathBuf::from(format!("{}{}", stem.display(), kind.extension()));
            let Ok(mut data) = std::fs::read(&file) else {
                continue;
            };
            data[80..88].copy_from_slice(&base.to_le_bytes());
            base += (data.len() as u64).next_multiple_of(BASE_ALIGN);
            files.push((kind, data));
        }
        modules.push(Module {
            name: parts.join("."),
            layout: if files.len() > 1 {
                ModuleLayout::WithSidecars
            } else {
                ModuleLayout::Plain
            },
            files,
        });
    }
    let samples: Vec<_> = modules
        .iter()
        .flat_map(|module| &module.files)
        .map(|(_, data)| &data[..data.len().min(16 * 1024)])
        .collect();
    let dictionary = Dictionary::train(&samples).unwrap();
    let raw: usize = modules
        .iter()
        .flat_map(|m| &m.files)
        .map(|f| f.1.len())
        .sum();
    let plain = build(&modules, None).unwrap();
    let pack = build(&modules, Some(&dictionary)).unwrap();
    let toc = sign_manifest(&pack.manifest, &[key(1)]).unwrap();
    println!(
        "modules={} files={} raw={raw} lcas_zstd3={} lcas_zstd3_dict={} dict={} toc={} obao={}",
        modules.len(),
        modules.iter().map(|m| m.files.len()).sum::<usize>(),
        plain.lcas.len(),
        pack.lcas.len(),
        dictionary.bytes().len(),
        toc.len(),
        pack.outboard.encode().len(),
    );
    let manifest = Fixture::new().trust().open_manifest(&toc).unwrap();
    let mut unpacker = Unpacker::new(&manifest, Some(&dictionary)).unwrap();
    let range = whole(&pack);
    for (entry, module) in manifest.modules.iter().zip(&modules) {
        for (file, (_, data)) in entry.files.iter().zip(&module.files) {
            assert_eq!(unpacker.extract(file, &range).unwrap(), *data);
        }
    }
}
