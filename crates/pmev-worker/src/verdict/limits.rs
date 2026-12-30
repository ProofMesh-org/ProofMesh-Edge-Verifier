use super::Verdict;
use crate::loop_runner::infra_fault;
use pmev_contract::edge_v2::{EdgeResult, MemorySample, OomReport, OomTrigger};
use pmev_contract::pm_v1::FailureClass;
use pmev_sandbox::limits::MIB;
use pmev_sandbox::outcome::{ExecReport, KillReason, Termination};

fn to_mb(bytes: u64) -> u32 {
    u32::try_from(bytes / MIB).unwrap_or(u32::MAX)
}

/// 触到内存上限。只有确实按任务要求的上限运行过，才能说“需要更大的机器”。
fn out_of_memory(report: &ExecReport, want: u64, trigger: OomTrigger) -> Verdict {
    if report.memory_limit_bytes < want {
        return Verdict::resource("the host could not provide the requested memory");
    }
    let peak = to_mb(report.peak_memory_bytes);
    if peak == 0 {
        return Verdict::resource("the sandbox did not record a reportable memory peak");
    }
    let at_ms = u64::try_from(report.wall_time.as_millis()).unwrap_or(u64::MAX);
    Verdict::Fault(
        EdgeResult::OomExceededTier(OomReport {
            trigger,
            peak_rss_mb: peak,
            // 沙箱只给出峰值，不单独统计压缩交换，也没有过程曲线。
            peak_zram_mb: 0,
            samples: vec![MemorySample {
                at_ms,
                rss_mb: peak,
            }],
        })
        .into(),
    )
}

const LEAN_MEMORY_EXHAUSTED: &str = "Lean reported memory exhaustion";

/// 只认诊断本身，不能把语法错误里引用的字符串或多行文本当成另一条诊断。
pub(super) fn lean_limit(text: &str) -> Option<&'static str> {
    let text = text.trim();
    let text = text.strip_prefix("(kernel) ").unwrap_or(text);
    if matches!(
        text,
        "excessive memory consumption detected" | "lean::memory_exception" | "std::bad_alloc"
    ) || text.starts_with("excessive memory consumption detected at '")
    {
        return Some(LEAN_MEMORY_EXHAUSTED);
    }
    // 心跳是 -DmaxHeartbeats 的计算预算，与沙箱的墙钟超时分开。
    let first = text
        .strip_prefix("(deterministic) timeout")?
        .lines()
        .next()?;
    first
        .contains("maximum number of heartbeats")
        .then_some("Lean reached the heartbeat limit")
}

/// libc++abi 和 libstdc++ 的异常终止消息只从 stderr 识别。
fn stderr_limit(stderr: &str) -> Option<&'static str> {
    stderr.lines().find_map(|line| {
        let line = line.trim();
        let exception = line
            .strip_prefix("libc++abi: terminating due to ")
            .or_else(|| line.strip_prefix("libc++abi: terminating with "))
            .or_else(|| line.strip_prefix("terminate called after throwing an "))
            .unwrap_or(line);
        let kind = exception
            .split_once(": ")
            .map_or(exception, |(kind, _)| kind);
        if matches!(
            kind,
            "uncaught exception of type lean::memory_exception"
                | "uncaught exception of type std::bad_alloc"
                | "instance of 'lean::memory_exception'"
                | "instance of 'std::bad_alloc'"
        ) {
            return Some(LEAN_MEMORY_EXHAUSTED);
        }
        lean_limit(line.strip_prefix("what():").unwrap_or(line))
    })
}

/// 与证明内容无关的结局。返回 `None` 时应继续看编译器消息。
pub fn stopped_by_limits(report: &ExecReport, memory_bytes: u64) -> Option<Verdict> {
    Some(match report.termination {
        Termination::Killed(KillReason::MemoryLimit) => {
            out_of_memory(report, memory_bytes, OomTrigger::MemoryMax)
        }
        Termination::Killed(KillReason::MemoryPressure) => {
            out_of_memory(report, memory_bytes, OomTrigger::PsiThrash)
        }
        // 决策 D12：增长过快和写盘超限是资源问题，不判证明有错。
        Termination::Killed(KillReason::MemoryGrowth) => Verdict::resource("memory grew too fast"),
        Termination::Killed(KillReason::FileSizeLimit) => {
            Verdict::resource("output exceeded the file size limit")
        }
        Termination::Killed(KillReason::WallTimeout) => Verdict::Fault(infra_fault(
            FailureClass::Timeout,
            "the job exceeded its time limit",
        )),
        Termination::Killed(KillReason::Cancelled) => {
            Verdict::environment("the job was stopped on this node")
        }
        _ if report.stdout.truncated || report.stderr.truncated => {
            Verdict::resource("compiler output exceeded the limit")
        }
        Termination::Exited(0) => return None,
        _ if report.resource_limited() => Verdict::resource("a sandbox limit was reached"),
        // Lean 的 -M 统计 RSS，含映射文件。它和分配失败都不能证明沙箱触顶。
        _ => {
            let stderr = String::from_utf8_lossy(&report.stderr.bytes);
            return stderr_limit(&stderr).map(Verdict::resource);
        }
    })
}
