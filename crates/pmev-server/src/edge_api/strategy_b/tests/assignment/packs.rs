fn signed_base_pack(base_key: &SigningKey) -> PackRef {
    let base_olean = fake_olean(0, 64 * 1024, 1);
    let base_built = build_pack(
        &PackSpec {
            pack_id: "base-e1-0000",
            toolchain: TOOLCHAIN,
            epoch: 1,
            zstd_level: 3,
        },
        &[ModuleInput {
            name: "Mathlib.Base",
            layout: ModuleLayout::Plain,
            files: vec![FileInput {
                kind: FileKind::Olean,
                data: &base_olean,
            }],
        }],
        None,
    )
    .unwrap();
    let base_ltoc = sign_manifest(&base_built.manifest, std::slice::from_ref(base_key)).unwrap();
    let base_url = serve_bytes(base_ltoc.clone());
    pack_ref(&base_built, base_url, base_ltoc.len() as u32)
}

fn signed_community_pack(ext_key: &SigningKey) -> (BuiltPack, PackRef) {
    // Large enough (~3 MiB raw -> ~1.5 MiB zstd) so 1s compile exceeds 512 KiB/s threshold.
    let mut stride = 0u64;
    let mut next_blob = |len: usize, seed: u8| -> Vec<u8> {
        let blob = fake_olean(stride, len, seed);
        stride += (len as u64).next_multiple_of(64 * 1024) + 64 * 1024;
        blob
    };

    let leaf_a_o = next_blob(2 * 1024 * 1024, 11);
    let leaf_a_s = next_blob(128 * 1024, 12);
    let leaf_a_p = next_blob(512 * 1024, 13);

    let mid_b_o = next_blob(2 * 1024 * 1024, 21);
    let mid_b_s = next_blob(128 * 1024, 22);
    let mid_b_p = next_blob(512 * 1024, 23);

    let slow_o = next_blob(2 * 1024 * 1024, 31);
    let heavy_o = next_blob(2 * 1024 * 1024, 41);
    let unmeasured_o = next_blob(2 * 1024 * 1024, 51);
    let cached_o = next_blob(2 * 1024 * 1024, 61);
    let cached_s = next_blob(128 * 1024, 62);
    let cached_p = next_blob(256 * 1024, 63);

    let ext_built = build_pack(
        &PackSpec {
            pack_id: "community-e1-0000",
            toolchain: TOOLCHAIN,
            epoch: 1,
            zstd_level: 3,
        },
        &[
            ModuleInput {
                name: "Community.LeafA",
                layout: ModuleLayout::WithSidecars,
                files: vec![
                    FileInput {
                        kind: FileKind::Olean,
                        data: &leaf_a_o,
                    },
                    FileInput {
                        kind: FileKind::OleanServer,
                        data: &leaf_a_s,
                    },
                    FileInput {
                        kind: FileKind::OleanPrivate,
                        data: &leaf_a_p,
                    },
                ],
            },
            ModuleInput {
                name: "Community.MidB",
                layout: ModuleLayout::WithSidecars,
                files: vec![
                    FileInput {
                        kind: FileKind::Olean,
                        data: &mid_b_o,
                    },
                    FileInput {
                        kind: FileKind::OleanServer,
                        data: &mid_b_s,
                    },
                    FileInput {
                        kind: FileKind::OleanPrivate,
                        data: &mid_b_p,
                    },
                ],
            },
            ModuleInput {
                name: "Community.Slow",
                layout: ModuleLayout::Plain,
                files: vec![FileInput {
                    kind: FileKind::Olean,
                    data: &slow_o,
                }],
            },
            ModuleInput {
                name: "Community.Heavy",
                layout: ModuleLayout::Plain,
                files: vec![FileInput {
                    kind: FileKind::Olean,
                    data: &heavy_o,
                }],
            },
            ModuleInput {
                name: "Community.Unmeasured",
                layout: ModuleLayout::Plain,
                files: vec![FileInput {
                    kind: FileKind::Olean,
                    data: &unmeasured_o,
                }],
            },
            ModuleInput {
                name: "Community.Cached",
                layout: ModuleLayout::WithSidecars,
                files: vec![
                    FileInput {
                        kind: FileKind::Olean,
                        data: &cached_o,
                    },
                    FileInput {
                        kind: FileKind::OleanServer,
                        data: &cached_s,
                    },
                    FileInput {
                        kind: FileKind::OleanPrivate,
                        data: &cached_p,
                    },
                ],
            },
        ],
        None,
    )
    .unwrap();
    // Signed by extension key (allowed because none of Community.* is in BASE_NAMESPACES).
    let ext_ltoc = sign_manifest(&ext_built.manifest, std::slice::from_ref(ext_key)).unwrap();
    let ext_url = serve_bytes(ext_ltoc.clone());
    let ext_ref = pack_ref(&ext_built, ext_url, ext_ltoc.len() as u32);
    (ext_built, ext_ref)
}
