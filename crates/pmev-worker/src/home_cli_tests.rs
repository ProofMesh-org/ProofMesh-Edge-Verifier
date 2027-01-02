//! 只解析合成参数，不调用 dispatch、访问目录或启动 Job。
use super::{parse_args, parse_compat_args, CompatCommand};
use std::ffi::OsStr;

const CHECK: &str = "windows-compat-check";
const BENCH: &str = "windows-compat-benchmark";
const ACCEPT: &str = "--accept-ime-risk";
const DIR: &str = "--lean-dir";
const ROOT: &str = r"D:\private-user\private-lean 4.36";

fn argv(words: &[&str]) -> Vec<String> {
    words.iter().map(|word| (*word).to_owned()).collect()
}

fn rejected(words: &[&str]) {
    let error = parse_compat_args(&argv(words)).unwrap_err();
    assert!(!error.is_empty());
    assert!(!error.contains("private-"), "错误回显了参数或目录");
}

#[test]
fn check_takes_no_options_or_operands() {
    assert_eq!(
        parse_compat_args(&argv(&[CHECK])),
        Ok(Some(CompatCommand::Check))
    );
    for words in [
        &[CHECK, "private-value"][..],
        &[CHECK, "--help"],
        &[CHECK, "--config", ROOT],
        &[CHECK, ACCEPT, DIR, ROOT],
    ] {
        rejected(words);
    }
}

#[test]
fn benchmark_requires_fresh_consent_and_preserves_the_directory() {
    for path in [ROOT, "d:/测试 4.36", r"C:\Lean\"] {
        let parsed = parse_compat_args(&argv(&[BENCH, ACCEPT, DIR, path])).unwrap();
        let Some(CompatCommand::Benchmark(root)) = parsed else {
            panic!("完整参数应解析为本地验证");
        };
        assert_eq!(root.as_os_str(), OsStr::new(path));
        rejected(&[BENCH, DIR, path]);
    }
}

#[test]
fn benchmark_rejects_incomplete_reordered_or_extra_arguments() {
    for words in [
        &[BENCH][..],
        &[BENCH, ACCEPT],
        &[BENCH, ACCEPT, DIR],
        &[BENCH, "--config", ROOT],
        &[BENCH, DIR, ROOT, ACCEPT],
        &[BENCH, "private-value", DIR, ROOT],
        &[BENCH, "--accept-ime-risk=true", DIR, ROOT],
        &[BENCH, "--ACCEPT-IME-RISK", DIR, ROOT],
        &[BENCH, ACCEPT, "--config", ROOT],
        &[BENCH, ACCEPT, ACCEPT, DIR, ROOT],
        &[BENCH, ACCEPT, DIR, ROOT, DIR, ROOT],
        &[BENCH, ACCEPT, DIR, ROOT, "--config", "private-config"],
        &[BENCH, ACCEPT, DIR, ROOT, "private-task.lean"],
        &[BENCH, ACCEPT, DIR, ROOT, "start"],
    ] {
        rejected(words);
    }
}

#[test]
fn benchmark_requires_a_local_absolute_subdirectory() {
    for path in [
        "",
        r"private-relative\Lean",
        r"\private-rooted",
        r"C:private-relative",
        r"1:\private-lean",
        r"C:\",
        r"\\private-host\share\Lean",
        r"\\?\C:\private-lean",
        r"\\.\C:\private-lean",
        r"C:\private-user\\Lean",
        r"C:\private-user\.\Lean",
        r"C:\private-user\..\Lean",
        r"C:\private-user.\Lean",
        r"C:\private-lean ",
        r"C:\private-lean:extra",
        r#"C:\private-"lean"#,
        r"C:\private-lean*",
        "C:\\private-\tlean",
    ] {
        rejected(&[BENCH, ACCEPT, DIR, path]);
    }
}

#[test]
fn only_exact_first_words_select_compatibility_commands() {
    for words in [
        &[][..],
        &["--help", CHECK],
        &["Windows-compat-check"],
        &["windows-compat-check-extra"],
        &["windows-compat-benchmark-extra", ACCEPT, DIR, ROOT],
        &[ACCEPT, BENCH, DIR, ROOT],
        &["start", BENCH, ACCEPT, DIR, ROOT],
    ] {
        assert_eq!(parse_compat_args(&argv(words)), Ok(None));
    }
}

#[test]
fn existing_commands_keep_their_own_argument_rules() {
    for command in [
        "start",
        "benchmark",
        "diagnose",
        "upgrade",
        "windows-job-check",
    ] {
        assert_eq!(parse_compat_args(&argv(&[command])), Ok(None));
        for words in [&[command, ACCEPT][..], &[command, ACCEPT, DIR, ROOT]] {
            let args = argv(words);
            assert_eq!(parse_compat_args(&args), Ok(None));
            assert!(!parse_args(args).unwrap_err().contains("private-"));
        }
    }
    for command in ["start", "benchmark"] {
        let args = argv(&[command, "--config", CHECK]);
        assert_eq!(parse_compat_args(&args), Ok(None));
        assert_eq!(parse_args(args), Ok((command.into(), Some(CHECK.into()))));
    }
}
