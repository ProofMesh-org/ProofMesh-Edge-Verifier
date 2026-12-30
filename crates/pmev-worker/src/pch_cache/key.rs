use std::ffi::OsString;
use std::io;
use std::path::Path;

use pmev_cas::Hash;
use pmev_sandbox::limits::MIB;

use super::files::hash_regular_file;
use super::HeaderKind;

/// 参与快照键计算的完整安全输入。
pub struct SnapKeyInputs<'a> {
    pub toolchain_version: &'a str,
    pub toolchain_root: &'a Path,
    pub toolchain_exe_hash: Hash,
    pub base_view_key: Hash,
    pub stable_lib_dir: Option<&'a Path>,
    pub lean_d_options: &'a [&'a str],
    pub setup_hash: Option<Hash>,
    pub trust_flag: Option<u32>,
    pub header_kind: HeaderKind,
    pub canonical_header: &'a str,
}

/// 计算带长度前缀的 BLAKE3 本地快照键（`pmev-local-pch-v4`）。
pub fn derive_snap_key(inputs: &SnapKeyInputs<'_>) -> Hash {
    let mut sorted_opts: Vec<&str> = inputs
        .lean_d_options
        .iter()
        .copied()
        .filter(|opt| !opt.is_empty())
        .collect();
    sorted_opts.sort_unstable();
    sorted_opts.dedup();

    let mut hasher = blake3::Hasher::new();
    let feed = |h: &mut blake3::Hasher, part: &[u8]| {
        h.update(&(part.len() as u64).to_le_bytes());
        h.update(part);
    };

    feed(&mut hasher, b"pmev-local-pch-v4");
    feed(&mut hasher, inputs.toolchain_version.as_bytes());
    feed(
        &mut hasher,
        inputs.toolchain_root.to_string_lossy().as_bytes(),
    );
    hasher.update(inputs.toolchain_exe_hash.as_bytes());
    hasher.update(inputs.base_view_key.as_bytes());
    match inputs.stable_lib_dir {
        Some(dir) => {
            hasher.update(&[1]);
            feed(&mut hasher, dir.to_string_lossy().as_bytes());
        }
        None => {
            hasher.update(&[0]);
        }
    }
    hasher.update(&(sorted_opts.len() as u64).to_le_bytes());
    for opt in sorted_opts {
        feed(&mut hasher, opt.as_bytes());
    }
    match inputs.setup_hash {
        Some(hash) => {
            hasher.update(&[1]);
            hasher.update(hash.as_bytes());
        }
        None => {
            hasher.update(&[0]);
        }
    }
    match inputs.trust_flag {
        Some(trust) => {
            hasher.update(&[1]);
            hasher.update(&trust.to_le_bytes());
        }
        None => {
            hasher.update(&[0]);
        }
    }
    let kind_tag = match inputs.header_kind {
        HeaderKind::Classic => 0u8,
        HeaderKind::Module => 1u8,
    };
    hasher.update(&[kind_tag]);
    feed(&mut hasher, inputs.canonical_header.as_bytes());
    hasher.finalize()
}

/// 从 `lean` 参数切片中提取并规范化全部 `-D*` 选项（支持 `-Dfoo=bar` 与 `-D foo=bar`）。
pub fn extract_d_options(args: &[OsString]) -> Vec<String> {
    let mut opts = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].to_string_lossy();
        if arg == "-D" {
            if let Some(next) = args.get(i + 1) {
                opts.push(format!("-D{}", next.to_string_lossy()));
                i += 2;
                continue;
            }
        } else if arg.starts_with("-D") && arg.len() > 2 {
            opts.push(arg.into_owned());
        }
        i += 1;
    }
    opts.sort_unstable();
    opts.dedup();
    opts
}

/// 从 `lean` 参数切片中提取 `--setup` 内容哈希与 `--trust` / `-t` 级别。
///
/// 遇非法 `--trust` 值或缺失参数时按 fail-closed 返回 `Err`，由调用方安全回退冷编（绝不静默忽略）。
pub fn extract_setup_and_trust(args: &[OsString]) -> io::Result<(Option<Hash>, Option<u32>)> {
    let invalid = |msg: &'static str| io::Error::new(io::ErrorKind::InvalidInput, msg);
    let parse_trust = |raw: &str| {
        raw.parse::<u32>()
            .map_err(|_| invalid("invalid --trust value"))
    };
    let mut setup_hash = None;
    let mut trust_flag = None;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].to_string_lossy();
        if let Some(path) = arg.strip_prefix("--setup=") {
            setup_hash = Some(hash_regular_file(Path::new(path), 16 * MIB)?);
        } else if arg == "--setup" {
            let next = args
                .get(i + 1)
                .ok_or_else(|| invalid("missing path after --setup"))?;
            setup_hash = Some(hash_regular_file(Path::new(next), 16 * MIB)?);
            i += 2;
            continue;
        } else if let Some(val) = arg.strip_prefix("--trust=") {
            trust_flag = Some(parse_trust(val)?);
        } else if arg == "--trust" || arg == "-t" {
            let next = args
                .get(i + 1)
                .ok_or_else(|| invalid("missing value after --trust/-t"))?;
            trust_flag = Some(parse_trust(&next.to_string_lossy())?);
            i += 2;
            continue;
        } else if let Some(val) = arg.strip_prefix("-t") {
            if !val.is_empty() {
                trust_flag = Some(parse_trust(val)?);
            }
        }
        i += 1;
    }
    Ok((setup_hash, trust_flag))
}
