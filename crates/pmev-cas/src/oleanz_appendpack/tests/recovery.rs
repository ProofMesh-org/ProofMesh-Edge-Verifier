#[test]
fn failed_append_rolls_back_and_writer_can_append_and_seal() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("retry.pmap");
    let limits = PackLimits::default();
    let pack = OleanzAppendPack::create(&path, limits).unwrap();
    let first = *blake3::hash(b"first").as_bytes();
    pack.append_legacy_zstd_frame(first, b"first", 4).unwrap();
    let offset = pack.summary().file_bytes;
    {
        let mut writer = pack.writer.as_ref().unwrap().lock().unwrap();
        let err = writer
            .append_with(&path, offset + FRAME_HEADER_LEN as u64, |file| {
                file.write_all(&FRAME_MAGIC)?;
                Err(io::ErrorKind::WriteZero.into())
            })
            .unwrap_err();
        assert!(matches!(err, AppendPackError::Io(e) if e.kind() == io::ErrorKind::WriteZero));
        assert_eq!(writer.write_offset, offset);
        assert_eq!(writer.file.metadata().unwrap().len(), offset);
        assert_eq!(writer.file.stream_position().unwrap(), offset);
    }
    let second = *blake3::hash(b"second").as_bytes();
    let stats = pack.append_legacy_zstd_frame(second, b"second", 4).unwrap();
    assert_eq!(stats.frame_offset, offset);
    pack.seal_index().unwrap();
    drop(pack);

    let reader = OleanzAppendPack::open_readonly(&path, limits).unwrap();
    assert_eq!(reader.read_legacy_blob(&first).unwrap(), b"first");
    assert_eq!(reader.read_legacy_blob(&second).unwrap(), b"second");
}

#[cfg(unix)]
#[test]
fn failed_append_leaves_a_replaced_pack_and_its_original_untouched() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("pack");
    let original = dir.path().join("original");
    let pack = OleanzAppendPack::create(&path, PackLimits::default()).unwrap();
    let mut writer = pack.writer.as_ref().unwrap().lock().unwrap();
    let err = writer
        .append_with(&path, 4, |file| {
            file.write_all(b"data")?;
            std::fs::rename(&path, &original)?;
            std::fs::write(&path, b"swap")
        })
        .unwrap_err();
    assert!(matches!(err, AppendPackError::InvalidMetadata(_)));
    assert_eq!(std::fs::read(original).unwrap(), b"data");
    assert_eq!(std::fs::read(path).unwrap(), b"swap");
}

#[test]
fn crash_recovery_truncates_incomplete_and_corrupt_tail() {
    let dir = tempdir().unwrap();
    let pack_path = dir.path().join("crash_tail.pmap");
    let m1 = make_synthetic_olean(0x10_0000_0000, 600, 0);
    let m2 = make_synthetic_olean(0x10_0100_0000, 700, 0);
    let valid_len = {
        let pack = OleanzAppendPack::create(&pack_path, PackLimits::default()).unwrap();
        pack.append_module_group_default(
            "Crash.M1",
            GroupKind::Olean,
            &[GroupMemberInput {
                file_kind: FileKind::Olean,
                bytes: &m1,
            }],
        )
        .unwrap();
        pack.append_module_group_default(
            "Crash.M2",
            GroupKind::Olean,
            &[GroupMemberInput {
                file_kind: FileKind::Olean,
                bytes: &m2,
            }],
        )
        .unwrap();
        pack.summary().file_bytes
    };

    // Simulate power-loss half-written trailing frame.
    {
        let mut f = OpenOptions::new().append(true).open(&pack_path).unwrap();
        f.write_all(b"PMPL").unwrap();
        f.write_all(&[0xDEu8; 77]).unwrap();
        f.sync_all().unwrap();
    }
    assert!(std::fs::metadata(&pack_path).unwrap().len() > valid_len);

    let recovered = OleanzAppendPack::recover_local(&pack_path, PackLimits::default()).unwrap();
    assert_eq!(recovered.summary().file_bytes, valid_len);
    assert_eq!(std::fs::metadata(&pack_path).unwrap().len(), valid_len);
    assert_eq!(
        recovered
            .read_module_group("Crash.M1", GroupKind::Olean)
            .unwrap()
            .members[0]
            .bytes,
        m1
    );
    assert_eq!(
        recovered
            .read_module_group("Crash.M2", GroupKind::Olean)
            .unwrap()
            .members[0]
            .bytes,
        m2
    );
}

#[test]
fn corrupt_footer_rejected_except_explicit_local_recovery() {
    let dir = tempdir().unwrap();
    let pack_path = dir.path().join("bad_footer.pmap");
    let seg = make_synthetic_olean(0x10_0000_0000, 400, 0);
    {
        let pack = OleanzAppendPack::create(&pack_path, PackLimits::default()).unwrap();
        pack.append_module_group_default(
            "Fallback.Mod",
            GroupKind::Olean,
            &[GroupMemberInput {
                file_kind: FileKind::Olean,
                bytes: &seg,
            }],
        )
        .unwrap();
        pack.seal_index().unwrap();
    }
    // Simulate an interrupted footer write.
    {
        let len = std::fs::metadata(&pack_path).unwrap().len();
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&pack_path)
            .unwrap();
        f.seek(SeekFrom::Start(len - TRAILER_LEN as u64 - 2))
            .unwrap();
        let mut b = [0u8; 1];
        f.read_exact(&mut b).unwrap();
        b[0] ^= 0x55;
        f.seek(SeekFrom::Start(len - TRAILER_LEN as u64 - 2))
            .unwrap();
        f.write_all(&b).unwrap();
        f.sync_all().unwrap();
    }
    assert!(matches!(
        OleanzAppendPack::open_readonly(&pack_path, PackLimits::default()),
        Err(AppendPackError::CrcMismatch { .. })
    ));
    let ro = OleanzAppendPack::recover_local(&pack_path, PackLimits::default()).unwrap();
    assert!(!ro.summary().sealed);
    assert_eq!(ro.summary().module_count, 1);
    assert_eq!(
        ro.read_module_group("Fallback.Mod", GroupKind::Olean)
            .unwrap()
            .members[0]
            .bytes,
        seg
    );
}

#[cfg(unix)]
#[test]
fn dropping_writer_releases_lock_even_with_an_inherited_fd() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("pack");
    let limits = PackLimits::default();
    let pack = OleanzAppendPack::create(&path, limits).unwrap();
    // Keep the same open file description alive as a child would before exec.
    let _inherited = pack.read_file.try_clone().unwrap();
    assert!(OleanzAppendPack::recover_local(&path, limits).is_err());
    drop(pack);
    OleanzAppendPack::recover_local(&path, limits).unwrap();
}

#[test]
fn strict_seal_is_required_and_never_repaired() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("strict");
    let limits = PackLimits::default();
    let pack = OleanzAppendPack::create(&path, limits).unwrap();
    let opaque = 0xec30a437u32.to_le_bytes();
    let members = [GroupMemberInput {
        file_kind: FileKind::Olean,
        bytes: &opaque,
    }];
    pack.append_module_group_default("A", GroupKind::Olean, &members)
        .unwrap();
    assert!(OleanzAppendPack::create(&path, limits).is_err());
    assert!(OleanzAppendPack::recover_local(&path, limits).is_err());
    assert!(OleanzAppendPack::open_readonly(&path, limits).is_err());
    assert!(pack
        .append_module_group_default("A", GroupKind::Olean, &members)
        .is_err());
    assert!(pack
        .append_module_group_default("B", GroupKind::Ir, &members)
        .is_err());
    assert!(pack
        .append_module_group_default("B", GroupKind::Olean, &[members[0]; 2])
        .is_err());
    assert!(pack
        .append_module_group_default(
            "B",
            GroupKind::Olean,
            &[GroupMemberInput {
                file_kind: FileKind::Olean,
                bytes: &[]
            }]
        )
        .is_err());
    pack.seal_index().unwrap();
    drop(pack);
    assert!(matches!(
        OleanzAppendPack::recover_local(&path, limits),
        Err(AppendPackError::PackSealed)
    ));
    assert!(matches!(
        OleanzAppendPack::open_verified(&path, limits, blake3::hash(b"wrong")),
        Err(AppendPackError::HashMismatch)
    ));
    let ro = OleanzAppendPack::open_readonly(&path, limits).unwrap();
    assert_eq!(
        ro.read_module_group("A", GroupKind::Olean).unwrap().members[0].bytes,
        opaque
    );
    OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap()
        .write_all(&[1])
        .unwrap();
    let original = std::fs::read(&path).unwrap();
    assert!(ro.read_module_group("A", GroupKind::Olean).is_err());
    assert!(OleanzAppendPack::open_readonly(&path, limits).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), original);
}

#[cfg(unix)]
#[test]
fn reject_symlink_fifo_and_replaced_pack() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("pack");
    let limits = PackLimits::default();
    let pack = OleanzAppendPack::create(&path, limits).unwrap();
    let raw = b"legacy";
    let key = *blake3::hash(raw).as_bytes();
    pack.append_legacy_zstd_frame(key, raw, 4).unwrap();
    pack.seal_index().unwrap();
    drop(pack);
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    let fifo = dir.path().join("fifo");
    assert!(std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap()
        .success());
    for p in [link, fifo] {
        assert!(OleanzAppendPack::open_readonly(&p, limits).is_err());
        assert!(OleanzAppendPack::recover_local(&p, limits).is_err());
    }
    let ro = OleanzAppendPack::open_readonly(&path, limits).unwrap();
    let replacement = dir.path().join("replacement");
    std::fs::copy(&path, &replacement).unwrap();
    std::fs::rename(replacement, &path).unwrap();
    assert!(ro.read_legacy_blob(&key).is_err());
}
