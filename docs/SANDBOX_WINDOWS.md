# Windows 沙箱：实测记录与接手说明

对应代码：`crates/pmev-sandbox/src/windows_job.rs`、`workspace_asm.rs`。决定见 `DECISIONS.md` 的 D7、D23、D26。
下文的历史实测数据来自一台 i7-14650HX（8P+8E，24 个逻辑处理器，CPU 16-23 为 E 核）、Windows 10.0.28000、非管理员账户，测量时机器上还有其他并行构建。

## 隔离方式

- 每次运行用一个随机的 AppContainer 身份，不给任何网络能力，也不注册配置文件，所以不留注册表项和用户目录。
- 令牌由未公开的 `NtCreateLowBoxToken` 生成：未注册配置文件时，公开的 `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES` 会让 CreateProcess 返回错误 2。
- 没有改防火墙。计划书写的是受限令牌加防火墙规则，这里改用 AppContainer。断网依赖系统的 BFE 与 MpsSvc 服务，任一未运行时返回 `Unsupported`。
- 启动后在程序运行前核对令牌、job、处理器集合和只读目录的有效权限，不符即不运行。
- 沙箱内程序须自带非系统 DLL。例如 `vcruntime140.dll` 不允许 AppContainer 读取，缺少时程序以 0xC0000022 退出。

## 空 Job 检查与实际运行

Windows 11 21H2 的一台 22000.258 设备曾拒绝完整 UI 限制。[微软 MXC 的兼容性记录](https://github.com/microsoft/mxc/blob/4fc94718fdc1233229be5c2b206a7bed4fff27f8/src/mxc-sdk/src/backends/process_container/common/job_object.rs#L98-L112)也记录了 20348 拒绝、22631 接受输入法限制。22621 是该项目的经验分界，首次支持的确切修订号未确认。

兼容接单只允许内核版本 10.0、内部版本 10240 至 22000（含）的 Windows 客户端申请八项模式。版本范围是保守的项目选择，不能代替实际检查。系统版本或类型无法确认、Windows Server、较新系统、中心和任何默认运行均要求九项。

Windows 上，`Sandbox::new()` 检查 BFE、MpsSvc 服务并选择可用处理器。同一实例的 `probe_job()` 检查完整限制，`probe_home_job()` 还可区分输入法（IME）保护是否单独受阻。检查用 1 GiB 和 256 个活动进程作为上限，不预留任务内存、不改目录权限、不启动子进程或 Lean。完整检查通过只说明当时能给空 Job 设置并读回这组保护。

| 失败环节 | `SandboxError` 中的标识 |
|---|---|
| 初始化 | `Unsupported.capability` 为 `network_isolation` 或 `cpu_affinity`，或 `Io.context` 为 `list processors` 或 `query processor affinity` |
| 创建 Job、创建完成端口 | `job_create`、`job_port_create` |
| 设置限制、设置 UI、关联端口、设置 CPU | `job_limits_set`、`job_ui_set`、`job_port_associate`、`job_cpu_set` |
| 查询扩展限制、UI、CPU | `job_limits_query`、`job_ui_query`、`job_cpu_query` |
| 内存换算失败，或查询成功但长度或内容不符 | `job_limits_verify`、`job_ui_verify`、`job_cpu_verify` |

以上标识由沙箱接口返回。调用方可能只显示固定摘要，空 Job 的阶段提示也不能定位之后每一次工具链运行失败。

Job 系统调用失败时，`Io.context` 指明失败步骤，`source.raw_os_error()` 可提供该次错误码。`*_verify` 属于 `Unsupported.capability`，没有系统错误码。错误 87 只表示参数无效。即使出现在 `job_ui_set`，也不能据此认定 IME 位不受支持。

`probe_home_job()` 每步新建并销毁空 Job。只有完整九项在 `job_ui_set` 报 87、其余八项及资源和 CPU 检查全部通过、单独 IME 和再次请求完整九项都在同一步报 87，才返回 `ImeUnavailable`。完整检查成功即用全部保护。绑定变化或其他异常均不允许少用一项。`windows-job-check` 将 `ImeUnavailable` 报为失败，协议行是 `pmev-worker: PMEV_WINDOWS_JOB_ERROR_V1 job_ime_unavailable 87`。

缺少 IME 隔离时，输入法模块可能被加载到受限进程。只有符合版本条件、检查确认只缺这一项且用户明确接受这次风险时，家用节点才有以下选择。

- [离线验证](worker/windows-compat.md)只执行内置的 Lean 4.36.0 版本检查和单线程求和。每次启动 Lean 前重新检查，结果变化就停止。
- [手动安装与接单](worker/windows-orders.md)分开确认。安装器的 `-AcceptImeRisk` 只允许本次预检接受兼容结果，不保存授权。`start --accept-ime-risk` 为这一个进程选择执行器，仍优先九项。普通启动、自更新、普通 `benchmark` 和中心没有此例外。

接单复用原有的工具链校验、资源限制、租约、执行、导出和提交。八项会话在启动探测后、心跳、领取、开工及实际执行前复查。每个实际 Job 仍核对保护读回值。条件变化时停止新单，未开工的任务退回，已开工却不能执行的任务上报环境故障。普通内存不足仍按原有资源策略等待或退单。中心的独立复核规则保持不变。

离线验证的两种保护设置都不附带共享缓存的读取能力。工具链须来自可信的专用目录，已有与该路径绑定的沙箱读执行授权。验证前核对程序和库文件位置，执行前复核授权，查询用户目录权限前先检查本地路径。程序只为新建的临时工作目录设置执行所需权限。输入写入失败、输出被截断、进程数量超限或临时空间耗尽，都不能报验证成功。这些检查无法证明工具链来源或补回缺少的 IME 保护。

设置完成后在同一 Job 上依次查询以下三项，返回长度须与本机对应结构大小相等。完成端口关联（类 7）只检查调用结果。

- 扩展限制（类 9）须保留 `KILL_ON_JOB_CLOSE`、`JOB_MEMORY`、`ACTIVE_PROCESS`、`DIE_ON_UNHANDLED_EXCEPTION` 和 `PRIORITY_CLASS`。只允许额外的普通亲和性标志，不接受子集亲和性或允许脱离 Job 的标志。内存、进程数和 `NORMAL_PRIORITY_CLASS` 须与设置值相符。
- UI（类 4）在常规 `probe_job()` 和 `run()` 中须覆盖 `JOB_OBJECT_UILIMIT_ALL` 的全部位。编译时保证该常量至少含 `0x1ff`。只有完整掩码恰为 `0x1ff`、IME 恰为 `0x100` 时才允许请求子集，子集读回值须与请求完全一致。
- CPU（类 14）须恰好返回一条 `GROUP_AFFINITY`，组号和非零掩码均须与请求一致。

仅当 `GetSystemCpuSetInformation` 填充列表时返回 `ERROR_INSUFFICIENT_BUFFER` 且所需长度严格增加，才额外重取，最多两次。这只处理询长后列表增大造成的误拒。未知类型按合法的 `Size` 跳过，记录残缺、长度异常或其他错误均停止。单组选择、最快类别、允许集合和份额不变，同一 Job 上的设置和查询不重试。

每次 `run` 都复查服务，并按本次预算和进程上限重新配置、核验 Job。内存按系统页大小向下取整，无法安全换算或取整后不足 64 MiB 时拒绝运行。原预算保留至 Job 销毁，读回、报告上限和峰值截顶均按实际下发值计算。

父 Job 的约束仍可能阻止进程创建。子进程创建后，`verify_isolation` 在挂起状态独立核对 Job 归属、CPU 组和掩码、AppContainer 令牌及只读权限，失败时不恢复运行。空 Job 检查不能验证这些条件、实际网络隔离、工具链、资源余量或接单授权。已有 Linux 或 WSL2 环境可参阅[独立 Linux 版的安装条件](PILOT_ACCOUNT.md)。Windows 版不会自动切换后端。

## 处理器集合

默认从允许使用的最快一类逻辑处理器中选择单组，取该组的 50%，至少一个。`Sandbox::with_cpu_percent` 接受 1 至 100。Job 设置失败返回 `Io`（`job_cpu_set`），读回不符返回 `Unsupported`（`job_cpu_verify`）。

沙箱内 24 个忙线程，沙箱外 NORMAL 探针每 5 ms 唤醒一次并工作 200 微秒，各 5 秒，交替 4 轮，背景 CPU 46% 至 48%。单位毫秒：

| 负载 | 4 轮中位数 | P99 范围 | 最大值范围 |
|---|---|---|---|
| 无 | 5.3, 5.2, 3.8, 6.9 | 8.7–12.8 | 11.0–16.3 |
| 不限（沙箱外忙线程） | 14.5, 14.6, 14.1, 15.2 | 27.4–33.4 | 29.5–35.6 |
| 25% | 3.8, 3.1, 5.3, 6.8 | 9.0–16.5 | 10.8–24.5 |
| 50%（默认） | 4.0, 3.9, 5.9, 6.7 | 8.1–15.7 | 10.3–17.7 |
| 100% | 6.6, 4.3, 6.7, 6.7 | 7.3–11.6 | 7.6–14.3 |

- 50% 时沙箱内线程最长停顿 11 至 24 ms，没有饿死。
- 复测（占满全部核心数分钟）：`PMEV_ROUNDS=4 cargo test -p pmev-sandbox --test windows_job foreground_latency -- --ignored --nocapture`
- CPU 速率控制的权重和 50% 硬上限对 job 外的程序没有可见的让位效果，已弃用。
- 同构 CPU、1 至 4 核、64 核、双处理器组、混合双组只有注入拓扑的单元测试，没有在实机上验证。

## E 核饿死

曾把 job 固定为 BELOW_NORMAL。E 核被 NORMAL 线程占满时，Windows 仍把低优先级线程留在 E 核上，线程一直处于 Ready，CPU 用时为 0，其他核心空闲也不调度；加 HighQoS 没有改善。现在用 NORMAL。

复现（无需管理员，掩码按机器调整）：

```
powershell -NoProfile -ExecutionPolicy Bypass -File crates\pmev-sandbox\tests\efficiency_core_starvation.ps1 -EfficiencyMask 0xFF0000
```

2026-12-25 用系统自带的 `where.exe` 实跑 3 轮：NORMAL 为 2389、719、750 ms 完成；BELOW_NORMAL 3 次都在 5 秒后仍未运行，线程为 `Ready/6`，CPU 0 ms。

## 管道句柄泄漏（已修）

创建子进程时管道句柄会短暂可继承。同一进程别处恰好用 `std::process::Command` 启动程序时，该程序会继承写端，原实现因此每个流最多多等 5 秒，并把输出误标为截断。现在 job 内进程全部结束后主动取消读写线程，管道中的剩余数据仍会读完。回归测试：`pipes_held_by_an_unrelated_program_do_not_delay_or_lose_output`。

## 真实 Lean

```
$env:PMEV_LEAN_TOOLCHAIN = '<Lean 4.36.0 安装目录>'
cargo test -p pmev-sandbox --test windows_lean -- --ignored --nocapture
```

工具链从 https://github.com/leanprover/lean4/releases/tag/v4.36.0 下载 Windows 版并解压，目录下应有 `bin\lean.exe`。测试复制约 600 MB，结束后删除。

2026-12-25 结果，上限 1024 MiB：编译 A 与经硬链接导入 A 的 B 均成功，峰值 440 与 442 MiB；错误证明被 Lean 拒绝；`#eval` 读沙箱外文件、写和删 CAS 硬链接均被拒，CAS 内容不变。只测了 `Init`，没有测 Mathlib。

## 已知限制

- Windows 没有单文件大小的内核限制，磁盘上限靠轮询，两次采样之间会超出一些；实测 60 至 490 ms 内击毙。
- 内存上限只计提交内存，不计映射的文件。没有内存压力指标，`pressure` 非空时返回 `Unsupported`。
- 恶意程序可能用 OWNER RIGHTS 权限项建出非管理员宿主删不掉的目录，此时 `run` 返回 `Io` 错误并留下垃圾目录。这是推断，没有测过。
- 机器磁盘或进程创建整体卡顿时，准备和清理会变慢数秒。对照监视显示沙箱外启动 `whoami.exe` 在同一时刻也卡 6 秒，原因没有查明。`wall_time` 只计程序运行的时间。
- 只在一台机器和一个 Windows 版本上测过。
