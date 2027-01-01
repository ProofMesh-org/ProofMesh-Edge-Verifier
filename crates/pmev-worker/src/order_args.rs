//! Windows 家用接单的单次确认。只解析当前参数，不保存选择。
use std::path::PathBuf;

const ACCEPT: &str = "--accept-ime-risk";

#[derive(Debug, Eq, PartialEq)]
pub(super) enum Command {
    Start(Option<PathBuf>),
    Check,
}

pub(super) fn parse(args: &[String]) -> Result<Option<Command>, String> {
    let Some((command, rest)) = args.split_first() else {
        return Ok(None);
    };
    match (command.as_str(), rest) {
        ("windows-order-check", [accept]) if accept == ACCEPT => Ok(Some(Command::Check)),
        ("windows-order-check", _) => Err("用法：windows-order-check --accept-ime-risk".into()),
        ("start", [accept]) if accept == ACCEPT => Ok(Some(Command::Start(None))),
        ("start", [accept, option, path])
            if accept == ACCEPT
                && option == "--config"
                && !path.trim().is_empty()
                && !path.starts_with('-')
                && !path.chars().any(char::is_control) =>
        {
            Ok(Some(Command::Start(Some(path.into()))))
        }
        // 确认位置有误时直接拒绝，避免普通解析把确认选项当作配置文件名。
        ("start", _) if rest.iter().any(|arg| arg == ACCEPT) => {
            Err("用法：start --accept-ime-risk [--config 文件]".into())
        }
        _ => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHECK: &str = "windows-order-check";
    const CONFIG: &str = "--config";
    const PATH: &str = r"D:\private-dir\家用 节点.json";

    fn argv(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| (*word).to_owned()).collect()
    }

    #[test]
    fn consent_applies_to_one_invocation_and_preserves_the_config_path() {
        assert_eq!(parse(&argv(&[CHECK, ACCEPT])), Ok(Some(Command::Check)));
        assert_eq!(parse(&argv(&["start"])), Ok(None));
        assert_eq!(
            parse(&argv(&["start", ACCEPT])),
            Ok(Some(Command::Start(None)))
        );
        for path in [PATH, "local.json"] {
            assert_eq!(
                parse(&argv(&["start", ACCEPT, CONFIG, path])),
                Ok(Some(Command::Start(Some(path.into()))))
            );
            assert_eq!(parse(&argv(&["start", CONFIG, path])), Ok(None));
        }
    }

    #[test]
    fn malformed_requests_are_rejected_without_echoing_arguments() {
        for words in [
            &[CHECK][..],
            &[CHECK, "--ACCEPT-IME-RISK"],
            &[CHECK, "--accept-ime-risk=true"],
            &[CHECK, ACCEPT, ACCEPT],
            &[CHECK, CONFIG, PATH],
            &[CHECK, ACCEPT, CONFIG, PATH],
            &["start", CONFIG, ACCEPT],
            &["start", CONFIG, PATH, ACCEPT],
            &["start", ACCEPT, ACCEPT],
            &["start", ACCEPT, CONFIG],
            &["start", ACCEPT, CONFIG, ""],
            &["start", ACCEPT, CONFIG, "  "],
            &["start", ACCEPT, CONFIG, "private-\nvalue"],
            &["start", ACCEPT, CONFIG, ACCEPT],
            &["start", ACCEPT, CONFIG, "--private-option"],
            &["start", ACCEPT, "--private-option", PATH],
            &["start", ACCEPT, CONFIG, PATH, "private-extra"],
            &["start", ACCEPT, CONFIG, PATH, CONFIG, PATH],
        ] {
            let error = parse(&argv(words)).unwrap_err();
            assert!(!error.is_empty());
            assert!(!error.contains("private-"));
        }
    }

    #[test]
    fn unrelated_commands_do_not_select_home_orders() {
        for words in [
            &[][..],
            &["help"],
            &["start", CONFIG, CHECK],
            &["windows-job-check"],
            &["windows-compat-check"],
            &["windows-compat-benchmark", ACCEPT, "--lean-dir", r"D:\test"],
            &["windows-order-check-extra", ACCEPT],
            &[ACCEPT, "start"],
        ] {
            assert_eq!(parse(&argv(words)), Ok(None));
        }
        for command in ["benchmark", "diagnose", "upgrade", "windows-job-check"] {
            let args = argv(&[command, ACCEPT]);
            assert_eq!(parse(&args), Ok(None));
            assert!(crate::parse_args(args).is_err());
        }
        for flag in ["--ACCEPT-IME-RISK", "--accept-ime-risk=true"] {
            let args = argv(&["start", flag]);
            assert_eq!(parse(&args), Ok(None));
            assert!(crate::parse_args(args).is_err());
        }
    }
}
