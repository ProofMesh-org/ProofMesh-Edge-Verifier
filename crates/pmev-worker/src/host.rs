//! 宿主机探测和各平台沙箱的统一入口。
//!
//! 让出策略在各平台能做到的程度：
//! - Linux（含 WSL2）：电量读 `/sys/class/power_supply`；没有通用的键鼠空闲接口，
//!   用 `/proc/pressure/cpu` 判断机器是否正忙，只在自己没有任务时采信。
//! - Windows：读键鼠空闲时间和电源状态。以服务方式运行在会话 0 时看不到键鼠，只看电源。
//! - 其他平台没有沙箱，不领单。

use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use pmev_sandbox::limits::{ExecSpec, HostMemory, Limits};
use pmev_sandbox::outcome::{ExecReport, SandboxError};

use crate::config::YieldPolicy;
use crate::loop_runner::{Hold, HostProbe};

/// 在沙箱里运行一个命令。测试用替身实现它。
pub trait SandboxRunner: Send + Sync {
    /// 需要持续核对运行条件的沙箱在这里复查，实际执行仍由 run 独立把关。
    fn ready_for_claim(&self) -> bool {
        true
    }

    fn run(
        &self,
        spec: &ExecSpec,
        limits: &Limits,
        cancel: &AtomicBool,
    ) -> Result<ExecReport, SandboxError>;
}

#[cfg(target_os = "linux")]
mod platform {
    use super::*;
    pub use pmev_sandbox::linux_cgroup::host_memory;
    use pmev_sandbox::linux_cgroup::swap_devices;
    pub use pmev_sandbox::linux_ns::Sandbox;
    use std::collections::BTreeMap;
    use std::ffi::OsString;

    /// 只用内存压缩交换；有磁盘交换时干脆不用，免得把任务换到磁盘上。
    pub fn usable_swap() -> u64 {
        swap_devices().map_or(0, |swap| {
            if swap.other_bytes == 0 {
                swap.zram_bytes
            } else {
                0
            }
        })
    }

    pub const MEASURES_PRESSURE: bool = true;

    pub fn base_environment(_scratch: &Path) -> Result<BTreeMap<OsString, OsString>, SandboxError> {
        Ok(BTreeMap::from([("LANG".into(), "C.UTF-8".into())]))
    }

    pub fn allow_toolchain(_root: &Path) -> Result<(), SandboxError> {
        Ok(())
    }

    pub fn allow_cas(_root: &Path) -> Result<(), SandboxError> {
        Ok(())
    }

    /// 手动启动时没有 systemd 的 `Nice=`，自己降低优先级，沙箱会继承。
    pub fn lower_priority() {
        // A packaged service already starts at Nice=10. An additional
        // relative nice(10) would demote it to 19 on every fresh launch.
        if rustix::process::getpriority_process(None).is_ok_and(|nice| nice < 10) {
            let _ = rustix::process::setpriority_process(None, 10);
        }
    }
}

#[cfg(windows)]
mod platform {
    use super::*;
    pub use pmev_sandbox::windows_job::{base_environment, host_memory, Sandbox};
    use pmev_sandbox::windows_job::{grant_cas_read, grant_read_only};

    pub fn usable_swap() -> u64 {
        0
    }

    pub const MEASURES_PRESSURE: bool = false;

    pub fn allow_toolchain(root: &Path) -> Result<(), SandboxError> {
        grant_read_only(root)
    }

    pub fn allow_cas(root: &Path) -> Result<(), SandboxError> {
        grant_cas_read(root)
    }

    /// 沙箱的 JobObject 固定为普通优先级：能效核占满时，低优先级的进程会长时间
    /// 得不到时间片，被误判为超时。因此这里不降低优先级，靠让出策略和并发上限。
    pub fn lower_priority() {}
}

#[cfg(not(any(target_os = "linux", windows)))]
mod platform {
    use super::*;
    use std::collections::BTreeMap;
    use std::ffi::OsString;

    pub struct Sandbox(());

    impl Sandbox {
        pub fn new() -> Result<Self, SandboxError> {
            Err(unsupported())
        }
        pub fn run(
            &self,
            _: &ExecSpec,
            _: &Limits,
            _: &AtomicBool,
        ) -> Result<ExecReport, SandboxError> {
            Err(unsupported())
        }
    }

    fn unsupported() -> SandboxError {
        SandboxError::unsupported("sandbox", "no sandbox for this platform")
    }

    pub fn host_memory() -> Result<HostMemory, SandboxError> {
        Err(unsupported())
    }
    pub fn usable_swap() -> u64 {
        0
    }
    pub const MEASURES_PRESSURE: bool = false;
    pub fn base_environment(_: &Path) -> Result<BTreeMap<OsString, OsString>, SandboxError> {
        Err(unsupported())
    }
    pub fn allow_toolchain(_: &Path) -> Result<(), SandboxError> {
        Err(unsupported())
    }
    pub fn allow_cas(_: &Path) -> Result<(), SandboxError> {
        Err(unsupported())
    }
    pub fn lower_priority() {}
}

pub use platform::{
    allow_cas, allow_toolchain, base_environment, host_memory, lower_priority, usable_swap,
    Sandbox, MEASURES_PRESSURE,
};

impl SandboxRunner for Sandbox {
    fn run(
        &self,
        spec: &ExecSpec,
        limits: &Limits,
        cancel: &AtomicBool,
    ) -> Result<ExecReport, SandboxError> {
        Sandbox::run(self, spec, limits, cancel)
    }
}

// ---------------------------------------------------------------- 让出策略

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Activity {
    pub input_idle: Option<Duration>,
    /// CPU 压力的 `some avg10` 百分比。
    pub cpu_pressure: Option<u8>,
    pub on_battery: Option<bool>,
    pub battery_percent: Option<u8>,
}

/// 有任务在等 CPU 的时间超过此比例，说明主人正在做重活。
const BUSY_CPU_PRESSURE: u8 = 25;

/// 测不到的项目不作判断。
pub fn decide(policy: &YieldPolicy, activity: &Activity, own_jobs: bool) -> Option<Hold> {
    if activity.on_battery == Some(true) {
        let low = activity
            .battery_percent
            .is_some_and(|percent| percent < policy.min_battery_percent);
        if low {
            return Some(Hold::LowBattery);
        }
        if policy.pause_on_battery {
            return Some(Hold::OnBattery);
        }
    }
    let typing = activity
        .input_idle
        .is_some_and(|idle| idle < Duration::from_secs(policy.idle_secs));
    let busy = !own_jobs
        && activity
            .cpu_pressure
            .is_some_and(|percent| percent >= BUSY_CPU_PRESSURE);
    (policy.when_active && (typing || busy)).then_some(Hold::OwnerActive)
}

pub struct SystemHost {
    pub policy: YieldPolicy,
}

impl HostProbe for SystemHost {
    fn memory(&self) -> Option<HostMemory> {
        host_memory().ok()
    }

    fn hold(&self, own_jobs: bool) -> Option<Hold> {
        decide(&self.policy, &activity(), own_jobs)
    }

    fn memory_pressure(&self) -> f64 {
        pressure("/proc/pressure/memory").unwrap_or(0.0)
    }
}

#[cfg(not(windows))]
fn activity() -> Activity {
    let (on_battery, battery_percent) = battery(Path::new("/sys/class/power_supply"));
    Activity {
        input_idle: None,
        cpu_pressure: pressure("/proc/pressure/cpu").map(|percent| percent as u8),
        on_battery,
        battery_percent,
    }
}

#[cfg(windows)]
fn activity() -> Activity {
    let seen = pmev_sandbox::windows_job::host_activity();
    Activity {
        input_idle: seen.input_idle,
        cpu_pressure: None,
        on_battery: seen.on_battery,
        battery_percent: seen.battery_percent,
    }
}

fn pressure(path: &str) -> Option<f64> {
    parse_pressure(&std::fs::read_to_string(path).ok()?)
}

fn parse_pressure(text: &str) -> Option<f64> {
    let line = text.lines().find_map(|line| line.strip_prefix("some "))?;
    let value: f64 = line
        .split_whitespace()
        .find_map(|field| field.strip_prefix("avg10="))?
        .parse()
        .ok()?;
    (0.0..=100.0).contains(&value).then_some(value)
}

/// 有多块电池时取最低的电量。只统计给整机供电的电池，不算鼠标和耳机。
#[cfg_attr(windows, allow(dead_code))]
fn battery(root: &Path) -> (Option<bool>, Option<u8>) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return (None, None);
    };
    let mut on_battery = None;
    let mut percent: Option<u8> = None;
    for entry in entries.flatten().take(64) {
        let read = |name: &str| std::fs::read_to_string(entry.path().join(name)).ok();
        let is = |name: &str, value: &str| read(name).is_some_and(|text| text.trim() == value);
        if !is("type", "Battery") || is("scope", "Device") {
            continue;
        }
        let discharging = is("status", "Discharging");
        on_battery = Some(on_battery.unwrap_or(false) || discharging);
        if let Some(value) = read("capacity").and_then(|text| text.trim().parse::<u8>().ok()) {
            percent = Some(percent.map_or(value, |old| old.min(value)));
        }
    }
    (on_battery, percent)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_owner_comes_first_when_it_can_be_measured() {
        let policy = YieldPolicy::default();
        let idle = |secs| Activity {
            input_idle: Some(Duration::from_secs(secs)),
            ..Activity::default()
        };
        assert_eq!(decide(&policy, &Activity::default(), false), None);
        assert_eq!(decide(&policy, &idle(119), true), Some(Hold::OwnerActive));
        assert_eq!(decide(&policy, &idle(120), true), None);
        let busy = Activity {
            cpu_pressure: Some(BUSY_CPU_PRESSURE),
            ..Activity::default()
        };
        assert_eq!(decide(&policy, &busy, false), Some(Hold::OwnerActive));
        // 自己的编译造成的压力不算主人在用。
        assert_eq!(decide(&policy, &busy, true), None);
        let never = YieldPolicy {
            when_active: false,
            ..policy
        };
        assert_eq!(decide(&never, &idle(0), false), None);
    }

    #[test]
    fn battery_rules_apply_only_while_discharging() {
        let policy = YieldPolicy::default();
        let state = |on_battery, battery_percent| Activity {
            on_battery,
            battery_percent,
            ..Activity::default()
        };
        let hold = |a| decide(&policy, &a, false);
        assert_eq!(hold(state(Some(true), Some(39))), Some(Hold::LowBattery));
        assert_eq!(hold(state(Some(true), Some(40))), Some(Hold::OnBattery));
        assert_eq!(hold(state(Some(true), None)), Some(Hold::OnBattery));
        assert_eq!(hold(state(Some(false), Some(1))), None);
        assert_eq!(hold(state(None, Some(1))), None);
    }

    #[test]
    fn parses_pressure_and_battery_files() {
        let text = "some avg10=12.50 avg60=1.00 avg300=0.10 total=1\nfull avg10=99.00 total=1\n";
        assert_eq!(parse_pressure(text), Some(12.5));
        for bad in [
            "",
            "full avg10=1.0",
            "some avg10=x",
            "some avg10=101",
            "some avg10=NaN",
        ] {
            assert_eq!(parse_pressure(bad), None, "{bad}");
        }
        let dir = tempfile::tempdir().unwrap();
        let supply = |name: &str, files: &[(&str, &str)]| {
            let path = dir.path().join(name);
            std::fs::create_dir(&path).unwrap();
            for (file, text) in files {
                std::fs::write(path.join(file), text).unwrap();
            }
        };
        assert_eq!(battery(&dir.path().join("missing")), (None, None));
        supply("AC", &[("type", "Mains\n"), ("online", "0\n")]);
        supply(
            "mouse",
            &[
                ("type", "Battery\n"),
                ("scope", "Device\n"),
                ("status", "Discharging\n"),
                ("capacity", "3\n"),
            ],
        );
        assert_eq!(battery(dir.path()), (None, None));
        supply(
            "BAT0",
            &[
                ("type", "Battery\n"),
                ("status", "Full\n"),
                ("capacity", "100\n"),
            ],
        );
        supply(
            "BAT1",
            &[
                ("type", "Battery\n"),
                ("status", "Discharging\n"),
                ("capacity", "55\n"),
            ],
        );
        assert_eq!(battery(dir.path()), (Some(true), Some(55)));
    }
}
