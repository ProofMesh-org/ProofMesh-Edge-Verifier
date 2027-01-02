# pmev-worker 测试与现状

边缘节点的源码在 `crates/pmev-worker`。`loop_runner.rs` 负责领单、续租和提交，`lean_engine.rs` 负责取包、拼工作区和运行 Lean，`verdict.rs` 把 Lean 的输出归类为结果。自升级见 `deploy/release/README.md`。

刚安装矿机，可以先看[首单确认卡](first-task.md)，了解如何确认领题、提交和中心复核结果。

如果矿机显示在线却接不到任务，先看 [离线体检和排查方法](diagnose.md)。`pmev-worker diagnose` 只读取本机资料，保留原有 `status` 和 `self-check` 的用途。

## 从旧 Verifier 迁移槽位和线程

在 worker 的 JSON 配置文件里设置以下字段，再重启进程。worker 不读取旧环境变量。

| 旧 Verifier | PMEV | 默认行为 |
|---|---|---|
| `PM_VERIFY_MAX_CONCURRENCY` | `slots` | 旧版上限默认 4，按资源缩减。PMEV 默认 1，允许 1 至 64。 |
| `PM_VERIFY_LEAN_THREADS` | `lean_threads` | 旧版按单槽 CPU 配额向上取整，自动最多 8 线程。PMEV 省略此字段时，把可用 CPU 线程的一半平分给配置的槽位，向下取整，每槽 1 至 8 线程。 |

例如在 24 线程的机器上，配置 `"slots": 4` 并省略 `lean_threads`，每份任务自动使用 3 线程。若配置 `"slots": 8, "lean_threads": 24`，worker 保留每份 24 线程，只启动 1 个执行槽，并记录 `thread_bound`。显式线程数须为正，最多取可用线程数。实际槽位上限为配置槽数与「可用线程数除以每份线程数，向下取整」的较小者。

启动时按进程可见并行度计算，在 Linux 上还取当前 cgroup v2 及可见祖先中最紧的 `cpu.max`。例如 3.5 核按 3 线程计算，不足 1 核保留一个线程，由内核限时。调整 CPU 配额后重启 worker 使新上限生效。

旧版依据见 [并发预算](https://github.com/ProofMesh-org/ProofMesh-Verifier/blob/ba280a24e3254409b953487768234a5f1331dfa8/rust/crates/pm-executor/src/resources.rs#L7-L53)和[线程选择](https://github.com/ProofMesh-org/ProofMesh-Verifier/blob/ba280a24e3254409b953487768234a5f1331dfa8/rust/crates/pm-executor/src/settings.rs#L41-L66)。

### 内存与容量

- 全部槽共享 `min(可用内存 × 60%, 总内存 × 50%, max_memory_mb)`，未设用户上限时沿用节点默认值。报价前先把可用量打八五折，领到租约时重新读取内存，按实际 cap 累计预留。可用量下降时停止超额接单，已有租约归还时释放额度。
- 有效槽数至少 2 且预算至少 6,144 MiB 时，各档均可分槽。每份普通 L1 或草稿叶子至少留 3,072 MiB。空闲充足的 32、64、128 GiB 节点开 4 槽，首单分别报价 4、8、16 GiB。单槽和 8 GiB 节点沿用整额报价，Linux 有效内存不超过 8 GiB 时默认上限为 2,816 MiB。
- 整包 `import Mathlib`、重档、升档或估计超过 3,072 MiB 的任务等整额报价。空闲时分槽空答，或连续接满 16 份分槽任务并排空后，给整额任务一次机会。节点始终只挂一个领单请求。
- `pmev-worker status` 中 `slots` 为配置值，`effective_slots` 为 CPU 允许的槽位上限，`lean_threads` 为实际每份线程数，`reserved_memory_mb` 是预留量。心跳和本地状态的 `sandbox_slots_free` 还考虑剩余内存。`resource_constraint` 为 `memory_bound`、`thread_bound`、`single_slot_whole_budget` 或 `null`，当前仅写本地状态，留给容量接口使用。
- 先升级中心，再升级 worker。旧中心会忽略新的领单过滤头，无法按轻重任务区分报价。升级前已排队的任务保留入队时的内存估计。

### 心跳混合部署

`/edge/v2/heartbeat` 的基础 JSON 保持旧字段和严格解析。容量扩展通过 `x-pmev-capacity-report` 请求头协商，worker 只在中心返回 `x-pmev-accept-capacity-report: v1` 后发送。旧中心会收到可解析的基础心跳，旧 worker 不发送扩展时中心把容量视为未知，并在 `/v1/stats` 中省略该 worker 的扩展容量字段。容量未知不会被解释成零槽。

worker 仍在启动后首次收到成功的心跳响应时标记在线。以往，容量报告通常要等到下一次定时心跳。现在仅在这次握手时，若中心确认支持容量扩展、本机可接单，且本次未带容量报告或因 `heartbeat_failed` 报了零槽，worker 会在首次领单前重新采样并补报，最多额外发送一次心跳请求。旧中心不触发补报。准入条件不变，补报成功也不保证能领到任务。

旧版 `pm-worker` 使用另一套协议和队列语义，不能直接接入 Edge v2。混合部署时先升级中心，确认扩展协商成功，再逐批升级 `pmev-worker`。回滚时 worker 会在下一次心跳看不到协商响应后停止发送扩展头，基础心跳和 Host v1 `/v1/stats` 继续可用。

## 常规测试

```
cargo clippy -p pmev-worker --all-targets -- -D warnings
cargo test -p pmev-worker
```

不需要 Lean 或外部网络。多槽回归测试通过回环端口运行真实中心和 worker 领单循环，模拟 Host 身份、内存和 Lean 执行。其他运行器测试使用假中心。

## 真机测试

这组测试用真实的沙箱、Lean 和导出程序跑完整流程，默认忽略。需要两个环境变量：

| 变量 | 内容 | 来源 |
|---|---|---|
| `PMEV_TEST_LEAN` | Lean 4.36.0 的安装目录，下面有 `bin` 和 `lib` | <https://github.com/leanprover/lean4/releases/tag/v4.36.0> |
| `PMEV_TEST_EXPORT` | `kproof-export` 程序，所在目录里不能有别的文件 | 见 `tools/kproof-export/README.md` |

Windows：

```
$env:PMEV_TEST_LEAN = '<目录>'; $env:PMEV_TEST_EXPORT = '<程序>'
cargo test -p pmev-worker real_ -- --ignored --nocapture --test-threads=1
```

Windows 沙箱会给 Lean 目录永久加一条只读权限，请用专用副本。副本可以删去 `src`、`include`、`share` 以及 `.a`、`.ilean`、`.c`、`.h`、`.lib` 文件，剩约 2.5 GB。

Linux 上要以普通用户运行，并处在可委派的 cgroup 里：

```
systemd-run --user --scope -p Delegate=yes -- \
  cargo test -p pmev-worker real_ -- --ignored --nocapture --test-threads=1
```

## 在高负载下查偶发失败

先 `cargo test -p pmev-worker --no-run` 得到测试程序，进入 `crates/pmev-worker`，再执行：

```
for i in $(seq 48); do (while :; do :; done) & done
for i in $(seq 6); do <测试程序> || echo "run $i failed"; done
kill $(jobs -p)
```

2026-12-25 在 24 线程的机器上（WSL2）连跑 6 轮，`loop_runner` 的用例没有失败。`self_updater::tests::accepts_signed_release_for_this_target` 失败一次，报 `HttpStatus(404)`，原因未查明。

此前大凭证上传的用例会超时，原因是开发配置下 SHA-256 未优化，每秒只有约 25 MB。根 `Cargo.toml` 因此单独优化了 `sha2`，请保留。

## olean 地址锁

`preload/aegis_mmap_lock.c` 编译后嵌入 worker，由 `preload.rs` 按需加载到 Linux 沙箱内。每次运行前逐字节核对磁盘上的库，缺失或不符就不加载，并记一次日志。配置项 `mmap_lock` 可取 `auto`、`on`、`off`，缺省的 `auto` 只在地址空间不超过 39 位时启用。

x86_64 上测不出收益。以下是 2026-12-25 在 WSL2 中用 Lean 4.36.0 只加载 `Init` 的结果，每种 40 次：

| 情形 | 耗时中位数 | 四分位区间 | 最大常驻内存 |
|---|---|---|---|
| 原版 olean | 185.1 ms | 166.7 至 200.2 | 463.9 MiB |
| 重定位后的 olean | 174.0 ms | 156.8 至 184.4 | 463.9 MiB |
| 重定位加地址锁 | 182.5 ms | 166.5 至 192.9 | 464.7 MiB |
| 原版加地址锁 | 180.0 ms | 171.4 至 193.4 | 464.6 MiB |

原因是 47 位地址空间足够大，没有地址锁时文件也能映射到指定位置。没有在 39 位的 ARM64 设备上测过，也没有测过加载 Mathlib 的情形。复测用 [mmap_lock_bench.py](mmap_lock_bench.py)，参数见文件开头。

按 musl 目标构建 worker 时嵌入 glibc 动态库的做法没有实测。交叉编译 aarch64 需要 `aarch64-linux-gnu-gcc`。构建时不要把通用变量 `CC` 设成 `musl-gcc`，否则地址锁会用错编译器。

## 可选的节点互传

默认构建不含节点互传（P2P）。只有编译时启用 `p2p` 功能、本机也开启 `p2p.enabled` 时，矿机才会尝试节点互传。开启后其他节点可看到本机公网 IP。要求见 D37 和 `docs/CAS_P2P.md`。

## 没有接入的部分

- 取包策略 B（按画像决定下载还是本地编译）：worker 能编译中心下发的源码依赖，但只核对公开 olean 的 BLAKE3。D38 要求三件套全部核对，这一点没做。中心目前也不下发源码依赖。
- 心跳里的 `prewarm_packs` 被忽略。实时内存和 zram 用量报 0，因为沙箱不提供实时读数。

## 已知限制

- Windows 沙箱内的进程用普通优先级运行，靠限制可用核心让位给机主（D26）。worker 作为服务运行在会话 0 时看不到键鼠活动，只按电量让出。
- 任务开工后机主回来，任务会跑完，不会中止；电量不足时才中止。
- 从领单到收到任务，空闲内存减少超过 15% 时，任务仍会因内存不足被谢绝。
- 凭证编码后超过 16 MiB 时分块上传。本机中心已用模拟大文件验证排队、接收和超限上报。完整的 Lean 复核只测过小凭证。
- 关机时上报未完成的上传，只有几秒时间；机器极忙时可能来不及，租约会自然过期。
