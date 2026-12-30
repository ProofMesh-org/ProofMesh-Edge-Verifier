use super::*;

#[test]
fn a_listed_installation_is_accepted_and_every_change_gives_another_identity() {
    let toy = Toy::new();
    let first = toy.install();
    assert_eq!(first.identity, toy.install().identity);
    assert_eq!(first.compile_reads.len(), 2, "{:?}", first.compile_reads);
    let mut seen = vec![first.identity];
    for file in [
        format!("lean/{}", toy.lean),
        "lean/lib/helper.dll".into(),
        "lean/lib/lean/Init.olean".into(),
        "lean/lib/lean/Init/Core.ir".into(),
        "extra/Lib/A.olean".into(),
        "export/kproof-export".into(),
    ] {
        toy.write(&file, "another release");
        let identity = toy.install().identity;
        assert!(!seen.contains(&identity), "{file}");
        seen.push(identity);
    }
}

#[test]
fn an_installation_that_differs_from_its_lists_is_refused() {
    type Change = fn(&Toy);
    let cases: [(&str, Change); 12] = [
        ("lean has the wrong", |toy| {
            toy.write(&format!("lean/{}", toy.lean), "evil")
        }),
        ("helper.dll has the wrong", |toy| {
            toy.write("lean/lib/helper.dll", "evil")
        }),
        ("helper.dll is missing", |toy| {
            fs::remove_file(toy.path("lean/lib/helper.dll")).unwrap()
        }),
        ("bin/version.dll is not listed", |toy| {
            toy.write("lean/bin/version.dll", "x")
        }),
        ("bin/tool is not listed", |toy| {
            toy.write("lean/bin/tool", "x")
        }),
        ("x.so.1 is not listed", |toy| {
            toy.write("lean/lib/x.so.1", "x")
        }),
        ("the exporter has the wrong", |toy| {
            toy.write("export/kproof-export", "evil")
        }),
        ("not alone", |toy| toy.write("export/version.dll", "x")),
        ("Core.ir has the wrong", |toy| {
            toy.write("lean/lib/lean/Init/Core.ir", "evil code")
        }),
        ("Lib/A.ir is not listed", |toy| {
            toy.write("extra/Lib/A.ir", "evil")
        }),
        ("", |toy| toy.write("extra/Lib/A.olean", "b")),
        ("", |toy| toy.write("extra/Lib/B.olean", "b")),
    ];
    for (index, (needle, change)) in cases.into_iter().enumerate() {
        let toy = Toy::new();
        let config = toy.config();
        change(&toy);
        let error = verify(config).expect_err(needle).to_string();
        let error = error.replace(std::env::consts::EXE_SUFFIX, "");
        assert!(error.contains(needle), "case {index}: {error}");
    }
}

#[test]
fn an_incomplete_configuration_is_refused() {
    let toy = Toy::new();
    let refusal = |change: fn(&mut LeanInstallConfig)| {
        let mut config = toy.config();
        change(&mut config);
        verify(config).unwrap_err().to_string()
    };
    assert!(refusal(|c| drop(c.library.remove(0))).contains("no manifest"));
    assert!(refusal(|c| c.root = "lean".into()).contains("not absolute"));
    refusal(|c| c.toolchain = "leanprover/lean4:v4.35.0".into());
    refusal(|c| c.exporter_sha256.clear());
    let stopped = LeanInstall::verify(toy.config(), &AtomicBool::new(true));
    assert!(stopped.unwrap_err().to_string().contains("shutting down"));
}

#[cfg(unix)]
#[test]
fn linked_directories_are_refused() {
    let toy = Toy::new();
    let config = toy.config();
    std::os::unix::fs::symlink(toy.path("extra"), toy.path("lean/lib/more")).unwrap();
    let error = verify(config).unwrap_err().to_string();
    assert!(error.contains("linked directory"), "{error}");
}
