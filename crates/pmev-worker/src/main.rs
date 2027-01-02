//! 社区节点的单二进制客户端。
#![forbid(unsafe_code)]

mod client;
mod config;
mod diagnostics;
#[cfg(all(windows, test))]
mod home_cli_tests;
#[cfg(windows)]
mod home_compat;
#[cfg(windows)]
mod home_orders;
mod host;
mod kproof_exporter;
mod lean_engine;
mod loop_runner;
#[cfg(windows)]
mod order_args;
mod p2p;
mod pch_cache;
mod preload;
mod self_updater;
mod timing;
mod verdict;
#[cfg(any(windows, test))]
mod windows_job_check;
#[cfg(windows)]
mod windows_start;

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use pmev_cas::inflight_gate::InflightRawGate;
use pmev_cas::local_store::{LocalStore, StoreError};
use pmev_cas::packfile::{TrustRootLedger, UnpackerLimits, MAX_PACK_RAW_LEN};
use pmev_cas::r2_fetcher::{FetchConfig, HttpFetcher};
use pmev_contract::edge_v2::NodeProfile;
use pmev_contract::tier::MemoryTier;
use pmev_sandbox::limits::{HostMemory, GIB, MIB};

use client::EdgeClient;
use config::{Config, Dirs, KproofExport, Token, TOKEN_ENV};
#[cfg(not(windows))]
use host::Sandbox;
use host::{SandboxRunner, SystemHost};
use kproof_exporter::ExportTool;
use lean_engine::{EngineConfig, LeanEngine, Toolchain};
use loop_runner::{Runner, Settings};
use self_updater::{
    installed_component, ActivityGate, Check, Startup, UpdateError, Updater, UpdaterConfig,
};

const USAGE: &str = "\
用法：pmev-worker <命令> [--config 文件]

  login         在配置的站点通过 GitHub 授权本机，仅申请草稿验证权限
  enroll        旧站可从标准输入登记访问令牌。两种登记方式均不覆盖已有身份
  start         连接中心并执行任务
  status        显示最近一次心跳时的状态
  progress      向中心查询本机考核、草稿及正式计算资格
  diagnose      离线体检，解释本机配置和历史接单能力
                指定配置时请用本地 .json 文件的绝对路径，此时跳过历史记录
  check-trust-root  从标准输入检查依赖包公钥配置并输出规范的 JSON
  benchmark     在沙箱里试运行每个工具链，报告耗时与峰值内存
  cache-clean   清空本地依赖缓存（需先停止 worker）
  upgrade       检查并安装已签名的新版本
  self-check    打印版本，供升级器核对

令牌也可以放在环境变量 PMEV_WORKER_TOKEN 中。命令行不接受令牌。
可选的 PMEV_R2_UPLOAD_ENDPOINT 指定允许直传凭证的 R2 HTTPS 源，不含桶名或密钥。";

#[cfg(windows)]
const ORDER_USAGE: &str = "\
Windows 家用接单（可选，仅本次进程）
  start --accept-ime-risk [--config 文件]
      旧版 Windows 客户端仅在确认只缺输入法隔离后，才可用八项保护接单。
      输入法组件可能进入算题程序并干扰结果。接受风险才用此选项。
      支持九项时始终使用九项。不会保存选择，也不会增加接单权限。
  windows-order-check --accept-ime-risk
      安装前检查能否按上述条件启动，不连接中心，不运行 Lean。";

#[cfg(windows)]
const COMPAT_USAGE: &str = "\
Windows 单次离线验证（不读配置，不接单）
  windows-compat-check
      只检查空 Job 的隔离设置，不运行 Lean，不接受参数。
  windows-compat-benchmark --accept-ime-risk --lean-dir <本机目录的绝对路径>
      只运行内置验证。指定可信、已获 PMEV 沙箱读取和执行权限的 Lean 4.36.0 专用目录。
      首次安装被拦时可能只能检查原因。程序不会替 Lean 目录设置权限。
      如果仅缺输入法（IME）限制，受限进程可能加载输入法模块。
      每次都须用 --accept-ime-risk 确认接受此风险。系统支持九项限制时，始终全部启用。";

static SHUTDOWN: AtomicBool = AtomicBool::new(false);

type Outcome = Result<(), String>;

// 仅在明确确认且各项检查成功后持有当次执行器。不会保存到配置或自启动项。
enum StartProtection {
    Strict,
    #[cfg(windows)]
    Consented(home_orders::Prepared),
}

fn main() -> ExitCode {
    // args() 遇到无法解码的路径会 panic 并可能把原文写到终端。
    let args = std::env::args_os()
        .skip(1)
        .map(|arg| {
            arg.into_string()
                .map_err(|_| "无法识别命令行参数的文字编码".to_owned())
        })
        .collect::<Result<Vec<_>, _>>();
    match args.and_then(dispatch) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("pmev-worker: {message}");
            ExitCode::FAILURE
        }
    }
}

fn dispatch(args: Vec<String>) -> Outcome {
    #[cfg(windows)]
    if let Some(request) = windows_start::parse(&args)? {
        return windows_start::run(request);
    }
    #[cfg(windows)]
    if let Some(command) = parse_compat_args(&args)? {
        return match command {
            CompatCommand::Check => home_compat::check(),
            CompatCommand::Benchmark(root) => home_compat::benchmark(&root),
        };
    }
    #[cfg(windows)]
    let (command, config, protection) = match order_args::parse(&args)? {
        Some(order_args::Command::Check) => return home_orders::protocol(),
        Some(order_args::Command::Start(path)) => {
            // 在读配置、凭据、初始化客户端或启动网络任务之前核对本机条件。
            let prepared = home_orders::accepted()?;
            if prepared.reduced {
                eprintln!("本次接单使用八项界面保护。缺少输入法隔离，受限进程可能加载输入法模块，隔离强度降低。仍须通过工具链、资源和中心资格检查。");
            } else {
                eprintln!("九项界面保护均可用，本次使用全部保护。");
            }
            (
                "start".to_owned(),
                path,
                StartProtection::Consented(prepared),
            )
        }
        None => {
            let (command, config) = parse_args(args)?;
            (command, config, StartProtection::Strict)
        }
    };
    #[cfg(not(windows))]
    let (command, config, protection) = {
        let (command, config) = parse_args(args)?;
        (command, config, StartProtection::Strict)
    };
    // 升级器靠它核对候选程序，因此不读配置、不碰磁盘。
    if command == "self-check" {
        println!("{}", self_updater::self_check_line(&version()));
        return Ok(());
    }
    if command == "help" {
        println!("{USAGE}");
        #[cfg(windows)]
        println!(
            "\nWindows 安装和更新检查命令\n  windows-job-check   离线核对任务隔离设置（不接受参数）\n\n{ORDER_USAGE}\n\n{COMPAT_USAGE}"
        );
        #[cfg(windows)]
        println!("\n{}", windows_start::USAGE);
        return Ok(());
    }
    #[cfg(windows)]
    if command == "windows-job-check" {
        windows_job_check::checked_sandbox().map_err(|failure| failure.protocol())?;
        println!("{}", windows_job_check::SUCCESS);
        return Ok(());
    }
    if command == "diagnose" {
        return diagnostics::run(config.as_deref());
    }
    if command == "check-trust-root" {
        let mut bytes = Vec::new();
        std::io::stdin()
            .take(65537)
            .read_to_end(&mut bytes)
            .map_err(|_| "无法读取信任根")?;
        if bytes.len() > 65536 {
            return Err("信任根超过 64 KiB".into());
        }
        let root: config::PackTrustRoot =
            serde_json::from_slice(&bytes).map_err(|_| "信任根格式无效")?;
        lean_engine::trust_root(&root).map_err(|_| "信任根公钥、命名空间或阈值无效")?;
        println!(
            "{}",
            serde_json::to_string(&root).map_err(|_| "无法输出信任根")?
        );
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    if matches!(
        command.as_str(),
        "start" | "benchmark" | "login" | "enroll" | "progress"
    ) {
        pmev_sandbox::linux_ns::suppress_core_dumps()
            .map_err(|error| format!("cannot limit worker core dumps: {error}"))?;
    }
    let dirs = Dirs::from_env(|name| std::env::var_os(name).map(PathBuf::from))
        .ok_or("cannot determine the home directory")?;
    let config_path = config.unwrap_or_else(|| dirs.config.join("config.json"));
    let load = || Config::load(&config_path).map_err(|error| error.to_string());
    match command.as_str() {
        "login" | "enroll" => {
            let file = token_file(&dirs);
            let _guard = Token::begin_enrollment(&file, std::env::var_os(TOKEN_ENV).is_some())?;
            if command == "login" {
                client::device::login(&load()?.server_url, &file)
            } else {
                enroll(&file)
            }
        }
        "progress" => EdgeClient::from_config(
            &load()?.server_url,
            std::env::var(TOKEN_ENV).ok(),
            &token_file(&dirs),
        )?
        .progress(),
        "status" => status(&dirs),
        "start" => start(&dirs, &load()?, protection, false),
        "benchmark" => benchmark(&dirs, &load()?),
        "cache-clean" => cache_clean(&dirs, &load()?),
        "upgrade" => upgrade(&dirs, &load()?),
        _ => Err(format!("unknown command\n\n{USAGE}")),
    }
}

#[cfg(windows)]
#[derive(Debug, Eq, PartialEq)]
enum CompatCommand {
    Check,
    Benchmark(PathBuf),
}

// 单次风险确认只在这个子命令的固定位置生效。解析失败时不能回到通用 --config 路径。
#[cfg(windows)]
fn parse_compat_args(args: &[String]) -> Result<Option<CompatCommand>, String> {
    let Some((command, rest)) = args.split_first() else {
        return Ok(None);
    };
    match (command.as_str(), rest) {
        ("windows-compat-check", []) => Ok(Some(CompatCommand::Check)),
        ("windows-compat-check", _) => Err("windows-compat-check 不接受参数".into()),
        ("windows-compat-benchmark", [accept, option, root])
            if accept == "--accept-ime-risk"
                && option == "--lean-dir"
                && compat_directory(root) =>
        {
            Ok(Some(CompatCommand::Benchmark(root.into())))
        }
        ("windows-compat-benchmark", _) => Err(format!("请按以下格式指定参数。\n{COMPAT_USAGE}")),
        _ => Ok(None),
    }
}

// 这里只检查路径写法，不访问文件系统。拒绝网络和设备前缀、盘符根目录及歧义片段。
#[cfg(windows)]
fn compat_directory(root: &str) -> bool {
    let [letter, b':', b'\\' | b'/', ..] = root.as_bytes() else {
        return false;
    };
    let path = &root[3..];
    let path = path.strip_suffix(['\\', '/']).unwrap_or(path);
    letter.is_ascii_alphabetic()
        && path.split(['\\', '/']).all(|part| {
            !part.is_empty()
                && !part.ends_with(['.', ' '])
                && !part.contains([':', '"', '<', '>', '|', '*', '?'])
                && !part.chars().any(char::is_control)
        })
}

/// 报错不回显参数：有人可能误把令牌写在命令行上。
fn parse_args(args: Vec<String>) -> Result<(String, Option<PathBuf>), String> {
    let mut args = args.into_iter();
    let command = match args.next().as_deref() {
        None | Some("help" | "--help" | "-h") => return Ok(("help".into(), None)),
        #[cfg(windows)]
        Some("windows-job-check") if !args.as_slice().is_empty() => {
            return Err("windows-job-check 不接受参数".into());
        }
        Some(command) => command.to_owned(),
    };
    match (args.next().as_deref(), args.next(), args.next()) {
        (None, ..) => Ok((command, None)),
        (Some("--config"), Some(path), None) => Ok((command, Some(path.into()))),
        _ => Err(format!("unexpected arguments\n\n{USAGE}")),
    }
}

fn version() -> semver::Version {
    let mut version = semver::Version::new(0, 0, 0);
    if let Ok(parsed) = semver::Version::parse(env!("CARGO_PKG_VERSION")) {
        version = parsed;
    }
    version
}

fn token_file(dirs: &Dirs) -> PathBuf {
    dirs.config.join("token")
}

fn enroll(file: &Path) -> Outcome {
    eprintln!("请粘贴访问令牌，然后结束输入：");
    let mut raw = String::new();
    std::io::stdin()
        .take(4096)
        .read_to_string(&mut raw)
        .map_err(|_| "cannot read the token from standard input")?;
    let token = Token::parse(&raw).map_err(|error| error.to_string())?;
    token.save(file).map_err(|error| error.to_string())?;
    println!(
        "已保存到 {}，节点编号 {}",
        file.display(),
        pmev_contract::edge_v2::edge_worker_id(token.expose())
    );
    Ok(())
}

fn status(dirs: &Dirs) -> Outcome {
    let file = dirs.state.join("status.json");
    let text = std::fs::read_to_string(&file)
        .map_err(|_| "未找到或无法读取心跳记录，当前连接和资格待确认")?;
    let value: serde_json::Value =
        serde_json::from_str(&text).map_err(|_| "the status file is damaged")?;
    let age = value["updated_at_ms"]
        .as_u64()
        .map(|at| client::system_now_ms().checked_sub(at));
    let display = format!("{value:#}");
    if display.contains("pmt_") {
        return Err("心跳记录可能包含访问令牌，已停止显示".into());
    }
    println!("{display}");
    match age {
        Some(Some(ms)) => println!(
            "上次成功心跳记录于 {} 秒前，当前连接和资格待确认",
            ms / 1000
        ),
        Some(None) => println!("记录时间晚于本机时钟，当前连接和资格待确认"),
        None => {}
    }
    Ok(())
}

// ---------------------------------------------------------------- start

fn start(
    dirs: &Dirs,
    config: &Config,
    protection: StartProtection,
    require_sandbox: bool,
) -> Outcome {
    // 令牌读走后就从环境里去掉，升级自检等子进程不会继承。此时还没有其他线程。
    let from_env = std::env::var(TOKEN_ENV).ok();
    std::env::remove_var(TOKEN_ENV);
    config::create_private_dir(&dirs.state).map_err(|error| format!("state directory: {error}"))?;

    // 都要在程序可能被替换之前取得。
    let bundled = config
        .kproof_export
        .is_none()
        .then(bundled_export)
        .flatten();
    let updater = config.update_feed_url.as_ref().and_then(|feed| {
        make_updater(feed, dirs)
            .map_err(|error| log!("self-update is disabled: {error}"))
            .ok()
    });
    let mut probation = false;
    if let Some(updater) = &updater {
        match updater.on_startup() {
            Ok(Startup::RolledBack { failed, restored }) => {
                log!("version {failed} did not work; restored {restored}, restarting");
                return Ok(());
            }
            Ok(Startup::Probation { version, starts }) => {
                probation = true;
                log!("trying new version {version} (start {starts})");
            }
            Ok(Startup::Normal) => {}
            Err(error) => log!("cannot read the update state: {error}"),
        }
    }

    let mut client = EdgeClient::from_config(&config.server_url, from_env, &token_file(dirs))?;
    if let Some(endpoint) = std::env::var_os("PMEV_R2_UPLOAD_ENDPOINT") {
        let endpoint = endpoint.to_str().ok_or("invalid PMEV_R2_UPLOAD_ENDPOINT")?;
        client = client.with_r2_upload_endpoint(endpoint)?;
    }
    let client = Arc::new(client);
    install_signal_handler()?;
    host::lower_priority();

    let store = open_store(dirs, config)?;
    let p2p = start_p2p(&config.p2p, store.clone());
    let (sandbox, toolchains) = ready_toolchains(dirs, config, protection, require_sandbox);
    let profile = profile(config)?;
    let threads = lean_threads(config, profile.cpu_logical_cores);
    let limits = if config.constrained_unpack {
        UnpackerLimits::constrained_edge()
    } else {
        UnpackerLimits::default()
    };
    let gate = InflightRawGate::with_workspace_limit(limits.max_inflight_raw_bytes, move || {
        host::host_memory().map_or(0, |memory| {
            unpack_workspace_limit(memory, profile.sandbox_cap_ram_mb)
        })
    });
    let mut engine = LeanEngine::new(
        EngineConfig {
            toolchains,
            store,
            jobs_root: jobs_root(dirs),
            fetcher: HttpFetcher::with_unpack_gate(
                fetch_config(&client, p2p.keep_packs()),
                limits,
                Arc::new(gate),
            )
            .with_delta_origin(config.delta_origin.as_deref())
            .map_err(|e| e.to_string())?,
            trust: match &config.pack_trust_root {
                Some(root) => {
                    let genesis = lean_engine::trust_root(root).map_err(|e| e.to_string())?;
                    let ledger = TrustRootLedger::open(genesis, dirs.state.join("trust-roots"))
                        .map_err(|error| format!("trust root ledger: {error}"))?;
                    log!("trust root ledger ready at v{}", ledger.version());
                    Some(ledger)
                }
                None => {
                    log!("no pack_trust_root: jobs that need dependency packs will be declined");
                    None
                }
            },
            trust_root_base_url: config.trust_root_base_url.clone(),
            threads,
            home: dirs.config.ancestors().nth(2).map(Path::to_owned),
        },
        sandbox,
    )
    .map_err(|error| format!("job directory: {error}"))?;
    engine.enable_p2p(p2p);
    engine.configure_upload_negotiation(client.kpz2_capability_flag(), client.is_plain_loopback());
    match pch_cache::PchCache::open(pch_cache::PchCacheConfig::new(dirs.cache.join("pch"))) {
        Ok(cache) => engine.enable_pch_cache(cache),
        Err(error) => log!("local PCH cache unavailable ({error}); continuing cold"),
    }
    engine.enable_draft_auto_module(config.draft_auto_module);
    let idle = loop_runner::JobEngine::capabilities(&engine).is_empty();
    let export = config.kproof_export.as_ref().or(bundled.as_ref());
    let export_check = export
        .filter(|_| !idle)
        .map(|export| enable_export(&mut engine, export, require_sandbox));
    check_startup_sandbox(&engine)?;
    match export_check {
        _ if idle => {}
        Some(Ok(())) => {}
        Some(Err(_)) if cfg!(windows) => log!("证明导出工具检查未通过，本机仅具备草稿验证能力。"),
        Some(Err(error)) => log!("certificate export is unusable, accepting drafts only: {error}"),
        None if cfg!(windows) => log!("没有证明导出工具，本机仅具备草稿验证能力。"),
        None => log!("no certificate export program: accepting drafts only"),
    }
    // 工具链被主人删掉时，干不了活不是新版的错。
    let regressed = probation
        && !config.toolchains.is_empty()
        && lost_ability(
            &recorded_capabilities(&dirs.state.join("status.json")),
            &loop_runner::JobEngine::capabilities(&engine),
            export.is_some_and(|export| fits_toolchains(export, config)),
        );
    if let (true, Some(updater)) = (regressed, &updater) {
        // 旧版能做的事新版做不了时，首次心跳会误确认新版，所以在此之前换回去。
        match updater.rollback() {
            Ok(_) => {
                log!("the new version can do less than the old one, which is restored; restarting");
                return Ok(());
            }
            Err(error) => log!("cannot restore the old version: {error}"),
        }
    }
    if idle && (require_sandbox || std::env::var("PMEV_REQUIRE_SANDBOX").as_deref() == Ok("1")) {
        return Err("no usable sandbox and toolchain".into());
    }
    if idle {
        log!("当前没有可用的沙箱与工具链组合，无法接单。将尝试连接中心进行维护。");
    }

    let probe = SystemHost {
        policy: config.yield_policy.clone(),
    };
    let settings = Settings {
        slots: config.slots,
        lean_threads: threads,
        max_memory_mb: config.max_memory_mb,
        status_file: Some(dirs.state.join("status.json")),
        ..Settings::default()
    };
    let gate = ActivityGate::new(&dirs.state).map_err(|error| error.to_string())?;
    let runner = Runner::new(client, &engine, &probe, profile, settings, &SHUTDOWN)
        .with_gate(gate)
        .with_on_online(|| {
            if let Some(Err(error)) = updater.as_ref().map(Updater::confirm_startup) {
                log!("cannot confirm the new version: {error}");
            }
        });
    std::thread::scope(|scope| {
        let installed = updater.as_ref().map(|updater| {
            let every = Duration::from_secs(u64::from(config.update_interval_hours) * 3600);
            let runner = &runner;
            scope.spawn(move || update_loop(updater, runner, every))
        });
        runner.run();
        engine.shutdown_p2p();
        // 守卫要持有到进程退出，防止换版后旧进程又领到任务。
        if let Some(Ok(Some(activated))) = installed.map(|thread| thread.join()) {
            log!("installed version {}; restarting", activated.version);
            std::process::exit(0);
        }
    });
    log!("stopped");
    Ok(())
}

/// 按本机配置启动 P2P；启动失败时降级为纯 HTTPS，不影响任务执行（D37 §5）。
fn start_p2p(config: &config::P2pConfig, store: LocalStore) -> p2p::WorkerP2p {
    match p2p::WorkerP2p::start(config, store) {
        Ok(p2p) => p2p,
        Err(error) => {
            log!("p2p failed to start ({error}); continuing with HTTPS only");
            p2p::WorkerP2p::disabled()
        }
    }
}

// One gate sums workspace across jobs, prewarming and peers. Sample live
// host/cgroup headroom for each admission and apply the profile cap once.
fn unpack_workspace_limit(memory: HostMemory, sandbox_cap_ram_mb: u32) -> u64 {
    memory
        .sandbox_cap()
        .min(u64::from(sandbox_cap_ram_mb) * MIB)
}

/// 中心本身是本机明文 HTTP 服务时，才允许从回环地址用 HTTP 取包（此时取包也不走代理）。
/// 其他地址始终要求 HTTPS，重定向的每一跳也一样。开启 P2P 时保留已校验整包供分享。
fn fetch_config(client: &EdgeClient, keep_packs: bool) -> FetchConfig {
    FetchConfig {
        allow_loopback_http: client.is_plain_loopback(),
        keep_packs,
        ..FetchConfig::default()
    }
}

/// 随本程序一起发布的导出程序，由已签名的清单给出哈希。
fn bundled_export() -> Option<KproofExport> {
    let found = std::env::current_exe()
        .and_then(std::fs::canonicalize)
        .map_err(|error| error.to_string())
        .and_then(|executable| {
            installed_component(&executable, "kproof-export").map_err(|error| error.to_string())
        });
    let component = found
        .map_err(|error| log!("cannot look up the certificate export program: {error}"))
        .ok()??;
    let Some(lean_version) = component.lean_version else {
        log!("the installed certificate export program names no Lean version");
        return None;
    };
    Some(KproofExport {
        program: component.program,
        sha256: component.sha256,
        lean_version,
    })
}

fn fits_toolchains(export: &KproofExport, config: &Config) -> bool {
    let suffix = format!(":v{}", export.lean_version);
    config.toolchains.keys().all(|name| name.ends_with(&suffix))
}

/// 上一个在线版本声明过的能力。读不出就当作没有，按正常流程确认新版。
fn recorded_capabilities(status: &Path) -> BTreeSet<String> {
    std::fs::read(status)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
        .and_then(|mut value| serde_json::from_value(value.get_mut("capabilities")?.take()).ok())
        .unwrap_or_default()
}

/// 完全不能干活，或导出程序本该可用却做不了正式档，才算新版的问题。`export_expected` 为假是
/// 主人没装对应版本的工具链或自己改了配置，此时换回旧版会让这台机器再也升不上来。
fn lost_ability(before: &BTreeSet<String>, now: &BTreeSet<String>, export_expected: bool) -> bool {
    let lost = before.difference(now).count();
    let regressed = lost > 0 && (now.is_empty() || export_expected);
    if regressed {
        log!("the new version lost {lost} previously reported capabilities");
    }
    regressed
}

fn install_signal_handler() -> Outcome {
    ctrlc::set_handler(|| {
        if SHUTDOWN.swap(true, Ordering::SeqCst) {
            std::process::exit(130);
        }
        eprintln!("pmev-worker: stopping; signal again to quit at once");
    })
    .map_err(|error| format!("cannot install the signal handler: {error}"))
}

fn jobs_root(dirs: &Dirs) -> PathBuf {
    dirs.cache.join("jobs")
}

fn tier_capacities(limit: u64, cold_mib: u32) -> (u64, u64) {
    // Never let the optional tier crowd out a maximum-size raw pack.
    let cold = (u64::from(cold_mib) * MIB).min(limit.saturating_sub(MAX_PACK_RAW_LEN));
    (limit - cold, cold)
}

/// 上限取配置值与“磁盘剩余空间减去预留”两者中较小的。
fn open_store(dirs: &Dirs, config: &Config) -> Result<LocalStore, String> {
    config::create_private_dir(&dirs.cache).map_err(|error| format!("cache directory: {error}"))?;
    let limit = u64::from(config.cache_max_gb) * GIB;
    let open = |capacity| {
        let (hot, cold) = tier_capacities(capacity, config.cold_cache_mib);
        if config.cold_cache_mib == 0 {
            LocalStore::open(dirs.cache.join("cas"), hot)
        } else {
            LocalStore::open_two_tier(dirs.cache.join("cas"), hot, cold)
        }
        .map_err(|error| match error {
            StoreError::Locked => "another pmev-worker is using this cache".to_owned(),
            error => format!("cache: {error}"),
        })
    };
    let store = open(limit)?;
    let free = fs4::available_space(&dirs.cache).map_err(|error| format!("disk space: {error}"))?;
    let room = store
        .usage()
        .used
        .saturating_add(store.cold_usage().map_or(0, |usage| usage.used))
        .saturating_add(free)
        .saturating_sub(u64::from(config.disk_reserve_gb) * GIB);
    if room >= limit {
        return Ok(store);
    }
    log!("disk is short: cache limited to {} MiB", room / MIB);
    drop(store);
    open(room)
}

/// 沙箱或工具链不可用时返回空表，不领单，也不会降级为无沙箱执行。
fn ready_toolchains(
    dirs: &Dirs,
    config: &Config,
    protection: StartProtection,
    require_prepared: bool,
) -> (Box<dyn SandboxRunner>, BTreeMap<String, Toolchain>) {
    let mut ready = BTreeMap::new();
    let checked: Result<Box<dyn SandboxRunner>, String> = match protection {
        #[cfg(windows)]
        StartProtection::Consented(prepared) => Ok(prepared.runner),
        #[cfg(windows)]
        StartProtection::Strict => windows_job_check::checked_sandbox()
            .map(|sandbox| Box::new(sandbox) as Box<dyn SandboxRunner>)
            .map_err(|failure| failure.message()),
        #[cfg(not(windows))]
        StartProtection::Strict => Sandbox::new()
            .map(|sandbox| Box::new(sandbox) as Box<dyn SandboxRunner>)
            .map_err(|error| error.to_string()),
    };
    let sandbox: Box<dyn SandboxRunner> = match checked {
        Ok(sandbox) => {
            preload::with_mmap_lock(sandbox, config.mmap_lock, &dirs.cache.join("preload"))
        }
        Err(error) => {
            log!("sandbox unavailable: {error}");
            return (Box::new(NoSandbox), ready);
        }
    };
    if let Err(error) = host::allow_cas(&dirs.cache.join("cas")) {
        if cfg!(windows) {
            log!("未能为沙箱设置缓存读取权限。");
        } else {
            log!("cannot make the cache readable for the sandbox: {error}");
        }
        return (sandbox, ready);
    }
    let scratch = dirs.cache.join("probe");
    for (index, (name, root)) in config.toolchains.iter().enumerate() {
        let located = Toolchain::locate(name, root);
        #[cfg(windows)]
        let located = located.map_err(|_| "未能定位 Lean 工具链。".to_owned());
        let checked = located.and_then(|toolchain| {
            check_tool_access(&toolchain.root, require_prepared).map_err(|error| {
                if cfg!(windows) {
                    "未能为沙箱设置工具链读取权限。".to_owned()
                } else {
                    error.to_string()
                }
            })?;
            toolchain.probe(&*sandbox, &scratch)?;
            Ok(toolchain)
        });
        match checked {
            Ok(toolchain) => {
                ready.insert(name.clone(), toolchain);
            }
            Err(error) if cfg!(windows) => log!("跳过第 {} 项 Lean 工具链。{error}", index + 1),
            Err(error) => log!("toolchain {name} is unusable: {error}"),
        }
    }
    (sandbox, ready)
}

// 工具链和导出探测本身也运行 Job，失败可能撤销整个兼容会话。
// 在报告能力或确认新版之前，先排除已失效的执行器。
fn check_startup_sandbox(engine: &LeanEngine) -> Outcome {
    if loop_runner::JobEngine::ready_for_claim(engine) {
        return Ok(());
    }
    engine.shutdown_p2p();
    Err("启动检查期间 Windows 沙箱保护失效，已停止接单。请查明原因后手动重新启动矿机。".into())
}

fn check_tool_access(
    root: &std::path::Path,
    _prepared: bool,
) -> Result<(), pmev_sandbox::outcome::SandboxError> {
    #[cfg(windows)]
    if _prepared {
        return host::Sandbox::check_existing_grant(root);
    }
    host::allow_toolchain(root)
}

fn enable_export(
    engine: &mut LeanEngine,
    export: &KproofExport,
    require_prepared: bool,
) -> Outcome {
    #[cfg(windows)]
    let guard = if require_prepared {
        if export.lean_version != "4.36.0" || !export.program.to_str().is_some_and(compat_directory)
        {
            return Err("请核对导出器的本机路径和 Lean 版本。".into());
        }
        Some(windows_start::pin(&export.program)?)
    } else {
        None
    };
    let tool = ExportTool::locate(&export.program, &export.sha256, &export.lean_version)?;
    #[cfg(windows)]
    let tool = tool.keep_program(guard);
    check_tool_access(tool.dir(), require_prepared).map_err(|error| error.to_string())?;
    engine.enable_export(Box::new(tool))
}

struct NoSandbox;

impl SandboxRunner for NoSandbox {
    fn run(
        &self,
        _: &pmev_sandbox::limits::ExecSpec,
        _: &pmev_sandbox::limits::Limits,
        _: &AtomicBool,
    ) -> Result<pmev_sandbox::outcome::ExecReport, pmev_sandbox::outcome::SandboxError> {
        Err(pmev_sandbox::outcome::SandboxError::unsupported(
            "sandbox",
            "not available on this host",
        ))
    }
}

fn logical_cores() -> u16 {
    let visible = std::thread::available_parallelism()
        .map_or(1, |n| u16::try_from(n.get()).unwrap_or(u16::MAX));
    #[cfg(target_os = "linux")]
    if let Ok(groups) = std::fs::read_to_string("/proc/self/cgroup") {
        return quota_threads(visible, Path::new("/sys/fs/cgroup"), &groups);
    }
    visible
}

/// Round fractional quotas down, with one runnable thread for a sub-CPU quota.
#[cfg(any(target_os = "linux", test))]
fn quota_threads(visible: u16, mount: &Path, groups: &str) -> u16 {
    let Some(group) = groups.lines().find_map(|line| line.strip_prefix("0::/")) else {
        return visible;
    };
    let mut limit = visible;
    let mut dir = mount.to_owned();
    for component in Path::new(group).components() {
        let std::path::Component::Normal(name) = component else {
            return 1;
        };
        dir.push(name);
    }
    for path in dir.ancestors().take_while(|path| path.starts_with(mount)) {
        let Ok(raw) = std::fs::read_to_string(path.join("cpu.max")) else {
            continue;
        };
        let mut fields = raw.split_whitespace();
        let mut number = || fields.next()?.parse::<u64>().ok();
        if let (Some(quota), Some(period)) = (number(), number()) {
            let cores = quota.checked_div(period).unwrap_or(1).max(1);
            limit = limit.min(u16::try_from(cores).unwrap_or(u16::MAX));
        }
    }
    limit
}

const MAX_AUTO_LEAN_THREADS: u16 = 8;

fn lean_threads_for(configured: Option<u16>, cores: u16, slots: u16) -> u16 {
    let cores = cores.max(1);
    let slots = slots.max(1);
    let share = (cores / 2 / slots).clamp(1, MAX_AUTO_LEAN_THREADS);
    configured.unwrap_or(share).clamp(1, cores)
}

fn lean_threads(config: &Config, cores: u16) -> u16 {
    let threads = lean_threads_for(config.lean_threads, cores, config.slots);
    let slots = config.slots.min(cores / threads);
    if slots < config.slots || config.lean_threads.is_some_and(|n| n > threads) {
        log!("thread_bound: {} slots requested, {:?} lean_threads, {cores} CPU threads available, using {slots} slots × {threads} threads", config.slots, config.lean_threads);
    }
    if config.lean_threads.is_some() && threads > MAX_AUTO_LEAN_THREADS {
        log!(
            "warning: explicit lean_threads={threads} exceeds recommended cap ({MAX_AUTO_LEAN_THREADS}); high Lean thread counts can hit sandbox/container pids limits"
        );
    }
    threads
}

fn profile(config: &Config) -> Result<NodeProfile, String> {
    let memory = host::host_memory().map_err(|error| error.to_string())?;
    let total = u32::try_from(memory.total_bytes / MIB).unwrap_or(u32::MAX);
    let zram = u32::try_from(host::usable_swap() / MIB).unwrap_or(u32::MAX);
    let profile = profile_for(config, total, zram, logical_cores())?;
    if total < MemoryTier::T1_FULL_RAM_MB {
        log!(
            "low-memory T1: {total} MiB effective RAM, at most {} MiB shared by all jobs",
            profile.sandbox_cap_ram_mb
        );
    }
    Ok(profile)
}

fn profile_for(config: &Config, total: u32, zram: u32, cores: u16) -> Result<NodeProfile, String> {
    let memory_tier = MemoryTier::from_total_ram_mb(total).ok_or_else(|| {
        format!(
            "detected {total} MiB effective RAM, need at least {} MiB after system reservations and cgroup limits (8 GiB class)",
            MemoryTier::MIN_HOME_RAM_MB
        )
    })?;
    // A full Mathlib import on a busy 8 GiB Linux desktop can spend the
    // entire ordinary lease refaulting clean pages. Advertise enough for
    // narrow leaves by default. An explicit limit can opt into larger jobs,
    // still subject to the live host budget and cgroup hard limits.
    let default_mb = if cfg!(target_os = "linux") && total <= 8 * 1024 {
        2_816
    } else {
        total / 2
    };
    Ok(NodeProfile {
        display_name: config.display_name.clone(),
        client_version: env!("CARGO_PKG_VERSION").into(),
        memory_tier,
        total_ram_mb: total,
        sandbox_cap_ram_mb: (total / 2).min(config.max_memory_mb.unwrap_or(default_mb)),
        zram_cap_mb: zram.min(memory_tier.zram_mb()),
        cpu_logical_cores: cores,
        isp_region_tag: config.isp_region_tag.clone(),
    })
}

// ---------------------------------------------------------------- 升级

fn make_updater(feed: &str, dirs: &Dirs) -> Result<Updater, UpdateError> {
    Updater::with_embedded_root(UpdaterConfig::for_current_exe(
        feed.to_owned(),
        dirs.state.clone(),
    )?)
}

/// 换版成功时返回守卫并请求退出。
fn update_loop(
    updater: &Updater,
    runner: &Runner<'_, LeanEngine>,
    every: Duration,
) -> Option<self_updater::Activated> {
    let mut wait = Duration::from_secs(60);
    while sleep_until_shutdown(wait) {
        wait = every;
        let artifact = match updater.check() {
            Ok(Check::Available(release)) => {
                log!("version {} is available", release.version());
                updater.download(&release, &|| SHUTDOWN.load(Ordering::SeqCst))
            }
            Ok(_) => continue,
            Err(error) => Err(error),
        };
        let artifact = match artifact {
            Ok(artifact) => artifact,
            Err(error) => {
                log!("update check failed: {error}");
                continue;
            }
        };
        // 停止领新任务，等手上的任务跑完再换。
        runner.pause_claims(true);
        let result = loop {
            match updater.activate(&artifact) {
                Err(UpdateError::Busy) if sleep_until_shutdown(Duration::from_secs(1)) => {}
                result => break result,
            }
        };
        match result {
            Ok(activated) => {
                SHUTDOWN.store(true, Ordering::SeqCst);
                return Some(activated);
            }
            Err(error) => {
                log!("update failed: {error}");
                runner.pause_claims(false);
            }
        }
    }
    None
}

/// 返回 `false` 表示正在退出。
fn sleep_until_shutdown(wait: Duration) -> bool {
    let until = Instant::now() + wait;
    while !SHUTDOWN.load(Ordering::SeqCst) {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return true;
        }
        std::thread::sleep(left.min(Duration::from_millis(200)));
    }
    false
}

fn upgrade(dirs: &Dirs, config: &Config) -> Outcome {
    let feed = config
        .update_feed_url
        .as_deref()
        .ok_or("update_feed_url is not configured")?;
    let text = |error: UpdateError| error.to_string();
    let updater = make_updater(feed, dirs).map_err(text)?;
    match updater.check().map_err(text)? {
        Check::UpToDate => println!("已是最新版本 {}", version()),
        Check::PreviouslyFailed(version) => {
            println!("版本 {version} 曾在本机启动失败，等待下一个版本");
        }
        Check::RestartPending => println!("新版本已安装，重启 worker 后生效"),
        Check::Available(release) => {
            let size = release.size() / MIB;
            println!("正在下载 {}（{size} MiB）", release.version());
            let artifact = updater.download(&release, &|| false).map_err(text)?;
            let activated = updater.activate(&artifact).map_err(text)?;
            println!("已安装 {}，重启 worker 后生效", activated.version);
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- 其他命令

fn cache_clean(dirs: &Dirs, config: &Config) -> Outcome {
    let capacity = u64::from(config.cache_max_gb) * GIB;
    let store =
        LocalStore::open_two_tier(dirs.cache.join("cas"), capacity, u64::MAX).map_err(|error| {
            match error {
                StoreError::Locked => "stop the running worker first".to_owned(),
                error => format!("cache: {error}"),
            }
        })?;
    let before = store.usage().used + store.cold_usage().map_or(0, |u| u.used);
    // The store lock excludes any live worker. Remove abandoned hard links first.
    #[cfg(target_os = "linux")]
    lean_engine::remove_stale_jobs(&jobs_root(dirs))
        .map_err(|error| format!("job directory: {error}"))?;
    let after = store.shrink_to(0) + store.shrink_cold_to(0);
    println!("已释放 {} MiB", before.saturating_sub(after) / MIB);
    Ok(())
}

/// 用固定的小程序测一遍，不联系中心。
fn benchmark(dirs: &Dirs, config: &Config) -> Outcome {
    config::create_private_dir(&dirs.cache).map_err(|error| format!("cache directory: {error}"))?;
    // 占住缓存目录，避免与正在运行的 worker 互相干扰。
    let _store = open_store(dirs, config)?;
    let (sandbox, toolchains) = ready_toolchains(dirs, config, StartProtection::Strict, false);
    if toolchains.is_empty() {
        return Err("no usable sandbox and toolchain".into());
    }
    let names: BTreeSet<&String> = toolchains.keys().collect();
    for name in names {
        let report = toolchains[name].benchmark(
            &*sandbox,
            &dirs.cache.join("probe"),
            lean_threads(config, logical_cores()),
        )?;
        println!(
            "{name}：{:.1} 秒，峰值内存 {} MiB",
            report.wall_time.as_secs_f64(),
            report.peak_memory_bytes / MIB
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Result<(String, Option<PathBuf>), String> {
        parse_args(list.iter().map(|arg| (*arg).to_owned()).collect())
    }

    #[test]
    fn plain_http_packs_need_a_plain_loopback_server() {
        let token = Token::parse("pmt_unit_test_token").unwrap();
        for (server, expected) in [
            ("http://127.0.0.1:8792", true),
            ("HTTP://[::1]:1/prefix", true),
            ("https://127.0.0.1:8792", false),
            ("https://edge.example.org", false),
        ] {
            let client = EdgeClient::new(server, &token).unwrap();
            let cfg = fetch_config(&client, false);
            assert_eq!(cfg.allow_loopback_http, expected, "{server}");
            assert!(!cfg.keep_packs);
            assert!(fetch_config(&client, true).keep_packs);
        }
    }

    #[test]
    fn recorded_capabilities_tolerate_damaged_files() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("status.json");
        assert!(recorded_capabilities(&file).is_empty());
        for (text, expected) in [
            (r#"{"capabilities":["lean4:l1-draft"]}"#, 1),
            (r#"{"capabilities":[]}"#, 0),
            (r#"{"capabilities":"x"}"#, 0),
            ("{}", 0),
            ("{", 0),
        ] {
            std::fs::write(&file, text).unwrap();
            assert_eq!(recorded_capabilities(&file).len(), expected, "{text}");
        }
    }

    #[test]
    fn a_new_version_must_keep_the_abilities_of_the_old_one() {
        let set = |list: &[&str]| list.iter().map(|name| (*name).to_owned()).collect();
        let (none, draft, formal) = (set(&[]), set(&["draft"]), set(&["draft", "formal"]));
        let unknown = set(&["private-history-name"]);
        for (before, now, export_expected, lost) in [
            (&unknown, &none, false, true),
            (&formal, &draft, true, true),
            (&draft, &none, true, true),
            (&draft, &formal, true, false),
            (&none, &none, true, false),
            (&formal, &draft, false, false),
            (&formal, &none, false, true),
            (&draft, &none, false, true),
            (&none, &none, false, false),
        ] {
            let result = lost_ability(before, now, export_expected);
            assert_eq!(result, lost, "{before:?} {now:?}");
        }
    }

    #[test]
    fn the_export_program_has_to_match_every_toolchain() {
        let root = if cfg!(windows) { "C:/t" } else { "/t" };
        let config = |names: &[&str]| {
            let toolchains: BTreeMap<_, _> = names
                .iter()
                .map(|v| (format!("leanprover/lean4:v{v}"), root))
                .collect();
            let text = serde_json::json!({"server_url": "https://e.org", "toolchains": toolchains});
            Config::parse(text.to_string().as_bytes()).unwrap()
        };
        let export = KproofExport {
            program: root.into(),
            sha256: String::new(),
            lean_version: "4.36.0".into(),
        };
        assert!(fits_toolchains(&export, &config(&["4.36.0"])));
        assert!(!fits_toolchains(&export, &config(&["4.36.0", "4.37.0"])));
        assert!(!fits_toolchains(&export, &config(&["4.36.0-rc1"])));
    }

    #[test]
    fn command_line_refuses_tokens_without_echoing_them() {
        assert_eq!(args(&[]).unwrap().0, "help");
        assert_eq!(args(&["start"]).unwrap(), ("start".into(), None));
        assert_eq!(
            args(&["start", "--config", "x.json"]).unwrap().1,
            Some("x.json".into())
        );
        for bad in [
            &["enroll", "pmt_secret"][..],
            &["start", "--token", "pmt_secret"],
            &["start", "--config"],
            &["start", "--config", "x", "pmt_secret"],
        ] {
            let error = args(bad).unwrap_err();
            assert!(!error.contains("pmt_secret"), "{error}");
        }
        let error = dispatch(vec!["pmt_secret".into()]).unwrap_err();
        assert!(!error.contains("pmt_secret"), "{error}");
    }

    #[cfg(windows)]
    #[test]
    fn windows_job_check_takes_no_arguments() {
        let check = "windows-job-check";
        assert_eq!(args(&[check]).unwrap(), (check.into(), None));
        for bad in [
            &[check, "private-value"][..],
            &[check, "--config"],
            &[check, "--config", "private-value"],
            &[check, "--config", "x", "private-value"],
        ] {
            assert!(!args(bad).unwrap_err().contains("private-value"));
        }
    }

    #[test]
    fn config_parsing_still_accepts_self_check_and_management_commands() {
        for command in ["self-check", "diagnose", "upgrade", "status", "cache-clean"] {
            assert_eq!(
                args(&[command, "--config", "x.json"]).unwrap(),
                (command.into(), Some("x.json".into()))
            );
        }
    }

    #[test]
    fn self_check_line_names_the_build_version() {
        let line = self_updater::self_check_line(&version());
        assert_eq!(
            line,
            concat!("pmev-worker ", env!("CARGO_PKG_VERSION"), " self-check ok")
        );
    }

    #[test]
    fn cache_clean_reclaims_cold_frames_even_after_disabling_tiering() {
        let root = tempfile::tempdir().unwrap();
        let dirs = Dirs::from_env(|_| Some(root.path().to_owned())).unwrap();
        let mut config = Config::parse(
            br#"{
            "server_url":"https://e.org","cache_max_gb":4,"disk_reserve_gb":0,
            "cold_cache_mib":512,"constrained_unpack":true,"delta_origin":"https://delta.example.com"
        }"#,
        )
        .unwrap();
        assert!(config.constrained_unpack);
        assert_eq!(
            config.delta_origin.as_deref(),
            Some("https://delta.example.com")
        );
        let store = open_store(&dirs, &config).unwrap();
        assert_eq!(store.cold_usage().unwrap().capacity, 512 * MIB);
        let hash = blake3::hash(b"raw");
        let path = store.put_bytes(hash, b"raw").unwrap().path();
        let cold = store
            .root()
            .join(".cold")
            .join(format!("{}.pmoz", hash.to_hex()));
        std::fs::copy(&path, &cold).unwrap();
        assert!(cache_clean(&dirs, &config).is_err());
        drop(store);
        config.cold_cache_mib = 0;
        cache_clean(&dirs, &config).unwrap();
        assert!(!cold.exists() && !path.exists());
        assert!(open_store(&dirs, &config).unwrap().cold_usage().is_none());
    }

    #[test]
    fn cold_budget_is_inside_the_disk_ceiling_and_preserves_hot_space() {
        assert_eq!(
            tier_capacities(6 * GIB, 512),
            (6 * GIB - 512 * MIB, 512 * MIB)
        );
        assert_eq!(tier_capacities(3 * GIB, u32::MAX), (2 * GIB, GIB));
        assert_eq!(tier_capacities(GIB, 512), (GIB, 0));
        assert_eq!(tier_capacities(6 * GIB, 0), (6 * GIB, 0));
    }

    #[test]
    fn unpack_workspace_uses_the_full_profile_even_when_thread_bound() {
        let mut config = Config::parse(br#"{"server_url":"https://e.org"}"#).unwrap();
        for (total, slots, cores) in [(16_384, 8, 16), (65_536, 64, 8)] {
            config.slots = slots;
            let profile = profile_for(&config, total, 0, cores).unwrap();
            let total_bytes = u64::from(total) * MIB;
            let idle = HostMemory {
                total_bytes,
                available_bytes: total_bytes,
            };
            let cap = unpack_workspace_limit(idle, profile.sandbox_cap_ram_mb);
            assert_eq!(cap, total_bytes / 2);
            assert_eq!(unpack_workspace_limit(idle, 3_072), 3 * GIB);
            let busy = HostMemory {
                available_bytes: 5 * GIB,
                ..idle
            };
            assert_eq!(
                unpack_workspace_limit(busy, profile.sandbox_cap_ram_mb),
                3 * GIB
            );
        }
    }

    #[test]
    fn home_profiles_use_effective_memory_without_rounding_up_to_a_tier_size() {
        let mut config = Config::parse(br#"{"server_url":"https://e.org"}"#).unwrap();
        let min = MemoryTier::MIN_HOME_RAM_MB;
        let error = profile_for(&config, min - 1, 0, 4).unwrap_err();
        assert!(error.contains(&(min - 1).to_string()));
        assert!(error.contains(&min.to_string()));
        for total in [min, 7_823, 8_192, MemoryTier::T1_FULL_RAM_MB, 16_384] {
            let profile = profile_for(&config, total, 16_384, 4).unwrap();
            assert_eq!(profile.memory_tier, MemoryTier::T1_16G);
            assert_eq!(profile.total_ram_mb, total);
            let expected = if cfg!(target_os = "linux") && total <= 8_192 {
                2_816
            } else {
                total / 2
            };
            assert_eq!(profile.sandbox_cap_ram_mb, expected);
            assert_eq!(profile.zram_cap_mb, 0);
            assert_eq!(profile.cpu_logical_cores, 4);
        }
        for (limit, expected) in [(2_048, 2_048), (4_096, 4_096), (8_192, 4_096)] {
            config.max_memory_mb = Some(limit);
            assert_eq!(
                profile_for(&config, 8_192, 0, 4)
                    .unwrap()
                    .sandbox_cap_ram_mb,
                expected
            );
        }
        config.max_memory_mb = Some(3_072);
        assert_eq!(
            profile_for(&config, 8_192, 0, 4)
                .unwrap()
                .sandbox_cap_ram_mb,
            3_072
        );
    }

    #[test]
    fn lean_threads_auto_caps_at_safe_default_while_honoring_explicit_override() {
        assert_eq!(lean_threads_for(None, 48, 1), MAX_AUTO_LEAN_THREADS);
        assert_eq!(lean_threads_for(None, 48, 2), MAX_AUTO_LEAN_THREADS);
        assert_eq!(lean_threads_for(None, 12, 1), 6);
        assert_eq!(lean_threads_for(None, 4, 2), 1);
        assert_eq!(lean_threads_for(None, 1, 1), 1);
        assert_eq!(lean_threads_for(Some(16), 48, 1), 16);
        assert_eq!(lean_threads_for(Some(64), 48, 1), 48);
        assert_eq!(lean_threads_for(Some(1), 48, 1), 1);
    }
}
