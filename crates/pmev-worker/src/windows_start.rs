//! 同一前台进程中先做严格离线检查。只有正式启动才使用原有身份和工作目录。
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use pmev_sandbox::windows_diagnostic::open_local;

use crate::{home_compat, Config, Dirs, Outcome, StartProtection};

pub(super) const USAGE: &str = "\
Windows 前台运行（普通账号的本机终端或同账号已登录的远程桌面）
  windows-start-check --config <本机 .json 文件的绝对路径>
      离线检查九项保护、版本和内置单线程小题。仅支持已授权的专用 Lean 4.36.0 单工具链。
      若非交互式 SSH 下初始化失败，请在同一账号已登录的 Windows 桌面终端复测。
  windows-start --config <本机 .json 文件的绝对路径>
      先做相同检查，再按 start 的规则使用已有身份、缓存和专用目录权限。预检通过不代表在线。
      两个命令均要求关闭 P2P、未配置自动更新。";

const TOOLCHAIN: &str = "leanprover/lean4:v4.36.0";
const READY: &str = "PMEV_WINDOWS_READY_V1";
const BAD_CONFIG: &str = "请核对本机配置文件的路径、权限、大小（最多 256 KiB）和 JSON 内容。";

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Check,
    Start,
}

pub(super) struct Request<'a> {
    command: Command,
    path: &'a Path,
}

pub(super) fn parse(args: &[String]) -> Result<Option<Request<'_>>, String> {
    let Some((name, rest)) = args.split_first() else {
        return Ok(None);
    };
    let command = match name.as_str() {
        "windows-start-check" => Command::Check,
        "windows-start" => Command::Start,
        _ => return Ok(None),
    };
    let [option, path] = rest else {
        return Err(USAGE.into());
    };
    if option != "--config"
        || !crate::compat_directory(path)
        || path.ends_with(['\\', '/'])
        || !Path::new(path)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
    {
        return Err(USAGE.into());
    }
    Ok(Some(Request {
        command,
        path: Path::new(path),
    }))
}

// 使用逐级核对过的同一个本地文件句柄，预检后不再按路径重新读配置。
fn read_config(file: impl Read) -> Result<Config, String> {
    const LIMIT: u64 = 256 * 1024;
    let mut bytes = Vec::new();
    file.take(LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| BAD_CONFIG)?;
    if bytes.len() as u64 > LIMIT {
        return Err(BAD_CONFIG.into());
    }
    Config::parse(&bytes).map_err(|_| BAD_CONFIG.into())
}

pub(super) fn run(request: Request<'_>) -> Outcome {
    let file = open_local(request.path).map_err(|_| BAD_CONFIG)?;
    let config = read_config(file)?;
    let launching = request.command == Command::Start;
    run_checked(
        request.command,
        &config,
        |root| {
            if launching {
                crate::host::Sandbox::require_ordinary_process()
                    .map_err(|_| "请从非管理员的普通 Windows 终端启动矿机。")?;
            }
            let guard = pin(&root.join("bin/lean.exe"))?;
            home_compat::strict_preflight(root)?;
            Ok(guard)
        },
        start,
        io::stdout(),
    )
}

// 持续到前台命令结束，避免检查结束到重新探测之间释放程序文件。
pub(super) fn pin(path: &Path) -> Result<File, String> {
    const UNAVAILABLE: &str = "请检查本机专用程序文件及读取权限。";
    pmev_sandbox::windows_diagnostic::open_pinned_local(path).map_err(|_| UNAVAILABLE.to_owned())
}

fn run_checked<T>(
    command: Command,
    config: &Config,
    preflight: impl FnOnce(&Path) -> Result<T, String>,
    launch: impl FnOnce(&Config) -> Outcome,
    mut output: impl Write,
) -> Outcome {
    if config.p2p.enabled || config.update_feed_url.is_some() {
        return Err("此入口要求关闭 P2P 并移除自动更新地址。".into());
    }
    let root = config
        .toolchains
        .get(TOOLCHAIN)
        .filter(|root| {
            config.toolchains.len() == 1 && root.to_str().is_some_and(crate::compat_directory)
        })
        .ok_or("请只配置一套本机专用 Lean 4.36.0。")?;
    let _guard = preflight(root)?;
    match command {
        Command::Check => {
            writeln!(output, "{READY}").map_err(|_| "无法输出 Windows 预检结果。".into())
        }
        Command::Start => launch(config),
    }
}

fn start(config: &Config) -> Outcome {
    let dirs = Dirs::from_env(|name| std::env::var_os(name).map(PathBuf::from))
        .ok_or("无法确定当前账号的工作目录。")?;
    eprintln!("本地预检通过，尚未连接中心。接下来将读取已有身份、写入状态和缓存，并为缓存目录设置沙箱读取权限。");
    crate::start(&dirs, config, StartProtection::Strict, true)
        .map_err(|_| "Windows 前台启动失败，请核对身份、中心配置、资源和沙箱条件。".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PATH: &str = r"D:\private-dir\测试 node.json";
    const ROOT: &str = r"D:\private-lean";

    fn args(words: &[&str]) -> Vec<String> {
        words.iter().map(|s| (*s).to_owned()).collect()
    }

    fn config() -> Config {
        let text = serde_json::json!({
            "server_url": "https://example.org",
            "toolchains": { (TOOLCHAIN): ROOT },
        });
        read_config(text.to_string().as_bytes()).unwrap()
    }

    #[test]
    fn accepts_only_exact_commands_and_a_single_local_config() {
        for (name, mode) in [
            ("windows-start-check", Command::Check),
            ("windows-start", Command::Start),
        ] {
            let words = args(&[name, "--config", PATH]);
            let request = parse(&words).unwrap().unwrap();
            assert_eq!(request.command, mode);
            assert_eq!(request.path, Path::new(PATH));
            for bad in [
                &[name][..],
                &[name, "--config"],
                &[name, "--token", "private-value"],
                &[name, "--accept-ime-risk", "--config", PATH],
                &[name, "--config", PATH, "--config", PATH],
                &[name, "--config", PATH, "private-extra"],
            ] {
                assert_eq!(parse(&args(bad)).err().as_deref(), Some(USAGE));
            }
        }
        for name in ["start", "diagnose", "windows-start-extra", "Windows-start"] {
            assert!(parse(&args(&[name, "--config", PATH])).unwrap().is_none());
        }
    }

    #[test]
    fn rejects_ambiguous_paths_before_opening_and_never_echoes_input() {
        for path in [
            "relative.json",
            r"C:private.json",
            r"\\host\private\config.json",
            r"\\?\C:\private.json",
            r"C:\private\..\config.json",
            r"C:\private.json\",
            r"C:\private:stream.json",
            r"C:\private\token",
            "C:\\private\n.json",
        ] {
            let words = args(&["windows-start-check", "--config", path]);
            assert_eq!(parse(&words).err().as_deref(), Some(USAGE));
        }
        assert_eq!(read_config("private".as_bytes()).unwrap_err(), BAD_CONFIG);
        let mut large = br#"{"server_url":"https://example.org"}"#.to_vec();
        large.resize(256 * 1024 + 1, b' ');
        assert_eq!(read_config(&large[..]).unwrap_err(), BAD_CONFIG);
    }

    #[test]
    fn rejects_unsupported_settings_before_any_probe_or_launch() {
        let mut cases = vec![config(); 6];
        cases[0].toolchains.clear();
        cases[1]
            .toolchains
            .insert("leanprover/lean4:v4.37.0".into(), ROOT.into());
        cases[2]
            .toolchains
            .insert(TOOLCHAIN.into(), r"\\host\lean".into());
        cases[3].p2p.enabled = true;
        cases[4].update_feed_url = Some("https://private".into());
        cases[5] = cases[1].clone();
        cases[5].toolchains.remove(TOOLCHAIN);
        for config in cases {
            let err = run_checked(
                Command::Start,
                &config,
                |_| -> Outcome { panic!("unexpected probe") },
                |_| panic!("unexpected launch"),
                io::sink(),
            )
            .unwrap_err();
            assert!(!err.contains("private"));
        }
    }

    #[test]
    fn only_successful_check_prints_ready_and_start_reuses_the_checked_config() {
        let config = config();
        let mut output = Vec::new();
        for mode in [Command::Check, Command::Start] {
            assert!(run_checked(
                mode,
                &config,
                |_| Err::<(), _>("probe failed".into()),
                |_| panic!("launched after failure"),
                &mut output,
            )
            .is_err());
            assert!(output.is_empty());
        }
        let checked = std::cell::Cell::new(false);
        let result = run_checked(
            Command::Start,
            &config,
            |root| {
                assert_eq!(root, Path::new(ROOT));
                checked.set(true);
                Ok(())
            },
            |same| {
                assert!(checked.get() && std::ptr::eq(same, &config));
                Err("unavailable".into())
            },
            &mut output,
        );
        assert_eq!(result, Err("unavailable".into()));
        assert!(output.is_empty());
        run_checked(
            Command::Check,
            &config,
            |_| Ok(()),
            |_| panic!("offline check launched worker"),
            &mut output,
        )
        .unwrap();
        assert_eq!(output, b"PMEV_WINDOWS_READY_V1\n");
    }
}
