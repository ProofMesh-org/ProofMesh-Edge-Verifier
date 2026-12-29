//! 本次体检进程可见的资源，后台服务的实际限制可能不同。

use std::env::consts::{ARCH, OS};

use pmev_sandbox::limits::{GIB, MIB};

pub(super) fn describe(dirs: Option<&crate::config::Dirs>) -> String {
    let parallelism =
        std::thread::available_parallelism().map_or_else(|_| "未知".to_owned(), |n| n.to_string());
    let memory = crate::host::host_memory().ok();
    let total = size(memory.map(|m| m.total_bytes));
    let available = size(memory.map(|m| m.available_bytes));
    let memory_label = if cfg!(windows) {
        "主机物理内存"
    } else {
        "有效内存总量"
    };
    let cap = size(memory.map(|m| m.sandbox_cap()));
    let disk = size(dirs.and_then(|dirs| super::available_bytes(&dirs.cache).ok()));

    format!(
        "系统 {OS}，程序架构 {ARCH}，本次体检可用并行度 {parallelism}\n\
         {memory_label} {total}，可用 {available}，沙箱理论安全上限 {cap}\n\
         本账号默认缓存目录所在磁盘可用空间 {disk}"
    )
}

// 向下取整，避免高估可用空间或内存上限。
fn size(bytes: Option<u64>) -> String {
    match bytes {
        None => "未知".to_owned(),
        Some(n) if n >= GIB => format!("{}.{} GiB", n / GIB, n % GIB * 10 / GIB),
        Some(n) if (1..MIB).contains(&n) => "不足 1 MiB".to_owned(),
        Some(n) => format!("{} MiB", n / MIB),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_unknown_empty_and_rounded_down_sizes() {
        assert_eq!(size(None), "未知");
        assert_eq!(size(Some(0)), "0 MiB");
        assert_eq!(size(Some(MIB - 1)), "不足 1 MiB");
        assert_eq!(size(Some(GIB - 1)), "1023 MiB");
        assert_eq!(size(Some(2 * GIB - 1)), "1.9 GiB");
    }
}
