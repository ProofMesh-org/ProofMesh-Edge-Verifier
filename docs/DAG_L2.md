# 多模块证明：`POST /v1/enqueue-dag`

对应计划书第 6 章与 M6，健全性条件见 [DECISIONS.md](DECISIONS.md) 的 D30 与修订它的 D39。
纯逻辑在 `crates/pmev-scheduler/src/dag_l2.rs`，HTTP 在 `crates/pmev-server/src/dag_api.rs`，持久化在 `crates/pmev-store/src/dag_repo.rs`。

## 现状

| 部分 | 状态 |
| --- | --- |
| 清单校验、拓扑序、就绪推进、失败传播、D39 空 `assumed` 证书核对与根闭包结案、重启恢复 | 已实现并测试（`pmev-scheduler/src/dag_l2.rs`） |
| 存储层 D39 门禁（`Store::complete` 拦截 `lean4:dag-module` 及普通路径 `lean4:dag-l2` passed、`conclude_dag_module`、`complete_dag_passed`、`open_dags_after`、`job_status`/`lane_stats` 隐藏内部模块） | 已实现并测试（`pmev-store`） |
| 提交与查询接口、原子入库、重放与冲突 | 已实现并测试（`pmev-server/src/dag_api.rs`），独立监听，默认关闭 |
| 中心编译定义模块、生成封口模块、核验完整类型摘要 | 已实现并测试（`pmev-server/src/dag_driver.rs` 的 `SandboxDagCompiler`） |
| 合成闭包、题面锁与内核复核（支持 D46 官方单内核及可选 `sieve` 双内核） | 已实现并测试（`ArbiterDagClosureReviewer` 接入 `dag_closure`、`Frozen::from_module_kproofs`、`ReplayPool` 与可选 `KernelPool`） |
| 崩溃安全自动驱动与 `lean4:dag-l2` 结案签发（含 D29 期限、D33/D40/D41 拒证处理、签出 `passed`/`failed`/`infra_fault`） | 已实现并测试（`DagDriver`）；`edge_api/settle.rs` 的 `Settler` 已显式跳过 `lean4:dag-module` |
| 派单、边缘执行、启动与恢复 | 已接入，WSL2 真实双分支、重启续跑和侧车负例见文末。西邮与 Mathlib 长链待测 |

## 仅在隔离环境启用

默认关闭。原有 Host 三接口不接收 DAG 任务。普通 `PM_VERIFY_CAPABILITY` 和 `PM_VERIFY_LANES` 不得填 DAG 能力。独立入口接受[受控语法 Mode-M](MODE_M.md)，不会运行用户提供的 Lake 项目。

| 变量 | 约束 |
| --- | --- |
| `PM_VERIFY_DAG_ENABLED` | 显式设为 `1` 才创建专用监听器 |
| `PM_VERIFY_DAG_BIND` | 独立回环地址和端口，不能与其他监听器共用 |
| `PM_VERIFY_DAG_ENVIRONMENT` | 已配置的边缘和中心复核环境，使用同一工具链、受信基座和签名根 |
| `PM_VERIFY_DAG_WORKER_ID` | 用于根回执的中心身份 |
| `PM_VERIFY_DAG_SUBMIT_TOKEN`、`PM_VERIFY_DAG_RECEIPT_KEY` | 通过受控渠道分别提供，独立于普通通道，禁止把值放入命令、日志或版本库 |

启动前检查边缘鉴权、签名包、沙箱编译器、官方重放器与已配置的第二内核。中心重读未完成的清单、源码与进度并执行存量校验，全部通过才开放端口。上线前还须在隔离实例实测有可接单的模块节点，监听器就绪仅表示中心准备完毕。

## 请求

DAG 通道有自己的监听端口和提交令牌，提供 `/v1/enqueue-dag`、`/v1/status` 和 `/healthz`。令牌在读取 body 之前核对。

```json
{
  "request": { "capability": "lean4:dag-l2", "content_sha256": "<manifest 字节的 SHA-256>", "...": "其余字段同 pm_v1" },
  "manifest": "<下述清单的 JSON 文本>",
  "sources": { "<源码的 SHA-256>": "<源码>" },
  "submitter_member_id": "可省略"
}
```

`manifest` 是字符串而不是对象，这样 `content_sha256` 有唯一确定的字节可算。清单含每份源码的摘要，所以请求与回执里的 `content_sha256` 覆盖全部内容。

清单：

```json
{
  "schema_version": 1,
  "root": "Big.Root",
  "modules": [
    { "module_name": "Big.Defs", "role": "definitions", "source_sha256": "...", "imports": ["Mathlib"] },
    { "module_name": "Big.A", "role": "proof", "source_sha256": "...", "deps": ["Big.Defs"],
      "signatures": ["theorem Big.A.main : Big.two = 2"] },
    { "module_name": "Big.Root", "role": "proof", "source_sha256": "...", "deps": ["Big.A"],
      "signatures": ["theorem Big.main : Big.two + 0 = 2"] }
  ]
}
```

- `definitions`：含定义，没有签名，只能依赖其他定义模块，只由中心编译。
- `proof`：对外只提供 `signatures` 里的定理。其余声明、属性和记号对下游不可见。
- `deps` 是清单内的直接依赖，`imports` 是执行环境里已部署的模块。编译时的头部只由这两项生成。

### 校验规则

| 规则 | 原因 |
| --- | --- |
| 无环、无缺失依赖、无重复依赖，每个模块都被根用到 | 图必须能完整推进 |
| 模块名不区分大小写地唯一，段名不能是 Windows 设备名 | 否则两个模块会落到同一个文件 |
| 首段不得是已部署库的名字，也不得与任何 `imports` 的首段相同 | 防止冒充 Mathlib 等库 |
| 定理用全限定 ASCII 名，整份清单内唯一，不得与三个内核公理重名 | 封口按名字核对，名字不能有歧义 |
| 定义模块不得依赖证明模块 | 题面的环境只由源码决定，与证明结果无关 |
| `deps` 与 `imports` 至少有一项，只用核心库时写 `Init` | 头部为空时，源码开头的 `prelude` 或 `module` 会生效 |
| 源码里不得出现整词 `import`，注释里也不行 | 否则能绕过清单；与守卫同一规则 |
| 源码与摘要一一对应，不多不少 | 回执所指的内容必须确定 |

### 上限

| 项目 | 上限 |
| --- | --- |
| 请求体 | 32 MiB，同时最多缓冲 2 个 |
| 清单 | 2 MiB |
| 模块、依赖边、定理 | 64 个用户模块加 1 个 Host 根模块、8,192、4,096 |
| 单模块源码 | 4 MiB，生成头部后最多 8 MiB |
| 源码合计 | 用户 16 MiB，按模块累计，另留 64 KiB 给根模块 `PmSeal.Anchor` |
| 定义模块源码合计 | 2 MiB，超限返回 422 `definitions_budget_exceeded` |
| 每个模块的签名、单条签名、头部条目 | 128 条、16 KiB（含锚点）、256 条 |

以上为新单准入上限。旧版已入库的清单可按原边界恢复，仍检查摘要、作用域和 Mode-M。定义总量超限的未决单以 `infra_fault/environment` 结案，不启动中心编译。

所有通道超过 2 MiB 的任务源码（含拼装后的 DAG 模块）只派给 T2 及以上、可用槽位至少 16 GiB 且在本次 `ClaimRequest.capabilities` 中声明 `pmev:source-16mib` 的节点。该标记仅表示支持 16 MiB 传输和解压上限，不授予任务权限。

定理数的上限使进度记录不超过存储层的 2 MiB，测试按最长名字验证过。

### 幂等与错误

请求、清单和源码集合都相同，返回 `replayed`，不改动已有进度，重启后也一样。同一 `request_id` 内容不同，返回 409。

| 状态码 | 情形 |
| --- | --- |
| 400 `invalid_request` | JSON 语法错误、字段值非法，`content_sha256` 与清单不符 |
| 422 `invalid_request` | JSON 缺字段、有多余字段或类型不对 |
| 401、405、413 | 令牌、方法、大小 |
| 409 `request_conflict` | 重放内容不一致 |
| 422 `scope_mismatch` | 能力或环境不属于本通道 |
| 422 `manifest_rejected` | 清单或源码违反上述规则，`detail` 说明是哪一条 |
| 503 `queue_busy` | 请求体名额或写入名额已满 |

## 信任论证

### 为什么不能直接导入上游的 `.olean`

Lean 导入 `.olean` 时不重新检查其中的证明。节点只要改动一个文件，就能让下游在错误的环境里通过。所以：

1. 边缘产出的 `.olean` 只作为该模块终审的输入，不交给下游。
2. 中心从冻结源码编译定义模块。Worker 按拓扑顺序在本地沙箱重编批准的源码，逐项核对公共 `.olean` 的 BLAKE3 摘要。用户模块出现未绑定的侧车立即拒绝。
3. 证明模块通过中心终审后，中心另行生成封口模块，其中每个签名只是一条 `axiom`。下游只在编译时导入它，终审时会换回真实证明，见下文。

模块只有在全部上游（含间接）都已封口后才会派发。

### 模块终审复核完整闭包（D39）

冻结的重放工具 `tools/kproof-export/Replay.lean` 拒绝文件里的任何 `axiom` 声明，因此含封口公理的模块文件无法终审。不为此放宽内核工具，改为：

1. 合成器把封口公理换成上游已复核的真实证明，得到“该模块加全部上游”的闭包。
2. 对这个闭包执行题面锁和官方内核重放。配置第二内核时还须通过第二内核。允许的公理仍只有 `propext`、`Classical.choice`、`Quot.sound`，封口集合恒为空。
3. 封口的完整类型仍须与上游终审过的类型一致，不一致就拒绝合成。
4. 根模块的终审就是整棵树的闭包复核，不另做一次。通过之后才可能签 passed。

合成器不在可信范围内，它出错只能导致被拒。为此，题面锁要直接读中心编译定义模块得到的原始文件，不能从合成结果里取题面。

类型必须比对，只看名字不够。用 Lean 4.36.0 实测：把上游封口的类型从真命题换成 `Big.two = 3`，名字不变，下游证出了 `False`，`#print axioms` 的输出仍只有 `[Big.A.main]`，退出码为 0。这里和下面的实测都可用 `crates/pmev-scheduler/tests/dag_seal_lean.rs` 复现。

对实现合成与终审的人：

- 封口模块不能与原模块一起导入，要用原证明替换对应的公理。这样只会增加可判等，下游的类型检查仍然成立。
- 各模块未公开的辅助常量可能重名，合成时要改名。实测两个模块各有一个 `Big.aux` 时，同时导入会报 `environment already contains 'Big.aux'`；改名后合成的文件不依赖任何公理。合成器的输入只能是由各模块原始导出拼成的文件，已合成或已加锁的文件会因保留名被拒，所以要保存原始导出。用法见 [KPROOF.md](KPROOF.md)。
- 闭包超过中心复核上限（D28，256 MiB）时，结论为 `infra_fault/resource_limit` 并写明原因，不得签 passed。
- 上游各层都已通过，本模块的证明却只在闭包里被内核拒绝，可能是中心自相矛盾，应告警。合成失败记为 `infra_fault/environment`，不算提交者的错。
- 代价：上游会被重复检查，长链总耗时可能按平方增长。十个小模块的链实测如下（Windows，Init 基座，只跑一轮，机器上有其他任务）：闭包从 7,212 字节增到 29,540 字节，合计 183,610 字节，是单模块合计 74,241 字节的 2.5 倍；合成与加锁合计 53 ms，官方内核合计 617 ms，sieve 合计 675 ms，两个内核全部接受。复现用 `pmev-arbiter` 的忽略测试 `a_chain_of_ten_modules`，环境变量见 `tools/kproof-export/README.md`。这些证明很小，**不能据此推算 Mathlib 规模的性能**。

按 D39，现行 `crates/pmev-scheduler/src/dag_l2.rs` 已收紧以下两条不变量：

- `Certificate.assumed` 恒须为空，非空一律以 `UnexpectedAxiom` 拒绝。
- `Progress::seal` 在封口根模块时直接由根模块的完整闭包证书关闭整体（`ClosureCertificate::from_root`），不再要求另跑第二轮内核。

### 题面锁

根命题的含义取决于别的模块里的定义、实例和记号。`Plan::seal` 给出逐层承诺：定义模块含源码，证明模块含签名，两者都含 `imports` 和上游的承诺。根的承诺因此覆盖全部传递定义；只改某个证明的写法不会改变它。编译题面时应使用同一批中心编译的定义模块。

这只保证题面在提交后不变。提交者写的定义是否表达了原意，系统无法判断，回执也不作此声明。

## 任务与回执

- `lean4:dag-l2` 是整体任务，由中心持有，边缘领不到。它是唯一对外签发的回执，字段与其他任务相同，`content_sha256` 指向清单。
- `lean4:dag-module` 是单个模块的内部任务，编号由父请求、模块名和上游产物决定，上游产物变了就是另一个任务。它的结论只在上游封口成立时有效，所以 `/v1/status` 对它返回 404，不能当作独立证明使用。
- D30 条件一：原有接口和通道配置都不接受这两个能力。`/v1/enqueue-lean` 返回 400，`/v1/enqueue` 返回 422，配置加载失败。

| 情形 | 整体结论 |
| --- | --- |
| 某个模块的证明被拒 | `failed/proof_rejected` |
| 没有模块被拒，但有模块超时、超限或环境故障 | `infra_fault`，类别取自该模块 |
| 全部封口，闭包复核出故障 | `infra_fault` |
| 全部封口，闭包通过 | 由 `DagDriver` 经 `Store::complete_dag_passed` 签发 `passed` |
| 整体期限已到，没有更早的结论 | `infra_fault`；已有模块故障时取其类别，否则为 `timeout` |

出现失败后不再派发新模块，等在途模块结束才下结论；有模块被拒时优先报告被拒。这样结论不取决于各份报告到达的先后。到期后不再等待在途模块。

期限从第一个模块实际开始执行时算起，排队时间不计（D29）。时长取自 `PM_VERIFY_JOB_LIMIT_SECS`，默认 86,400 秒。

## 重启恢复

任务、源码和进度在同一事务里入库。进度以版本号做比较后写入，两个写者不会互相覆盖。读回时重新核对清单摘要、模块数、定理名，以及“已封口的模块其上游都已封口”；任何一项不符都按损坏处理，不会当作已封口。

启动后用 `open_dags_after` 分页 找回未完成的整体，`Progress::running` 给出要按同一份订单重派的在途模块。整体的结算租约不过期，重复领取时 `epoch` 递增，`attempt` 不变。

### 作业、版本与租约

- 初次推进时，中心把清单摘要、环境、工具链和有序基座包的 ID、Bao 根与大小绑定到整份 DAG。恢复时如果已有进度却缺少绑定，或同名环境实际换包，启动失败。已完成请求不参与恢复。临时 URL 与对端地址不参与版本判定。
- 每个模块另存反向索引。中心按父请求、当前进度和全部上游的产物摘要重建派单，核对源码、编译输出、侧车文件集合与摘要。提交人排除在调度时完成，发往节点的载荷不含提交人身份。返回前再次核对租约，过期结果不能覆盖获胜者。
- Worker 只向具备对应工具链的环境声明模块能力。目标和中心冻结题面都用同一个受信的模块路径编译。Lean 私有声明名含路径分段，题面锁按完整名称匹配，禁止回退至标准输入的私有名。普通单定理路径仍使用原名。
- 动态扩展包的支持范围见[热注册说明](EXTENSION_REGISTRATION.md)。当前 DAG 使用钉住的基座与批准的模块源码，不动态替换在途依赖。

## 2026-12-28 隔离回归

WSL2、Lean 4.36.0、真实 Worker、真实中心和官方 `kproof-replay`。测试使用回环身份服务和临时签名根。共享定义 `Big.Defs`，两支 `Big.A`、`Big.B`，汇合到 `Big.Root`。首轮 69.57 秒，加入 19 字段、尝试次数及清单摘要检查后复测 42.79 秒。每轮包含两份 DAG、两次中心启动与一次拒绝启动。第一份签出后，第二份在双分支待执行时停止中心。重启后第一份签名不变，第二份续跑通过。同一父请求只有根签名，六个内部任务无签名，两种状态接口都返回 404。旧节点领取返回 204。改动独立副本的 `Init/Prelude.olean.private` 一个字节后，中心在监听前拒绝启动。

**覆盖边界。** 私有侧车来自已签工具链，未开放用户模块的私有侧车传输或任意 `import all`。此处检验的是基座完整性，不能代替自建私有定义的跨机语义验证。声明复核遵循 D39，要求 `assumed` 为空，内核公理仅允许 `propext`、`Classical.choice`、`Quot.sound`。19 字段的外部回执不包含逐声明清单。

| R20 回归组 | 命名测试数 | 主要检查 |
| --- | ---: | --- |
| 同名异型 | 1 | 封口类型与上游定理不一致 |
| 定义体变更 | 4 | 题面锁、定义来源、闭包与订单 |
| 漏真实依赖 | 3 | 缺图节点、伪造依赖、缺外部导入 |
| 替换私有侧车 | 3 | 中心摘要、缺侧车清单和节点本地重编 |
| 残留封口或额外公理 | 3 | 无对应证明、额外公理和错误模块组合 |
| 旧租约迟到 | 2 | 过期写回与节点重派 |
| 两版包混装 | 4 | 跨版本、发布中断、旧租约与回滚 |

Windows 和 WSL2 离线运行均为 7 组 20 项全部通过。下列第一条命令会检查命名测试逐一执行，漏跑、忽略和失败均返回非零。该组包含真实导出的证明夹具，外部内核另由第二、三条命令运行。

```bash
python3 -B deploy/scripts/check_dag_regressions.py
cargo test --locked -p pmev-server --test full_chain real_dag_diamond_restart_official_only -- --ignored --nocapture
cargo test --locked -p pmev-server --test full_chain real_dag_mathlib_chain_official_only -- --ignored --nocapture
```

真机测试需要 Linux 非特权用户、可委派的 systemd 用户作用域，以及指向测试程序的 `PMEV_TEST_SERVER`、`PMEV_TEST_WORKER`、`PMEV_TEST_LEAN`（工具链目录）、`PMEV_KPROOF_EXPORT`、`PMEV_REPLAY`。第三条另需 `PMEV_MATHLIB_PATH`。它从 `Mathlib.Data.Nat.Prime.Basic` 追踪导入闭包，用 `Nat.prime_two` 证明第一条定理，后九条逐一引用前一条。输出签名包数量、打包时间、含打包的总准备时间、请求至签出时间及每 200 ms 采样的中心、节点和同时进程树 RSS 峰值。共享映射可能重复计数，瞬时峰值可能漏采。[本机 Linux 隔离实测数据](STATUS.md#2026-12-29-隔离验收)已记录，西邮实例仍待复测。不得用 Init 小样本推算 Mathlib 性能。

## 私有依赖与正反回执退版的专项复现

在上述 Linux 隔离测试环境中运行。两个用例分别创建临时中心、独立工作目录和试验身份。不要指向生产实例或历史原库。第二个用例还需要 `PMEV_PREVIOUS_SERVER` 指向由对照版本独立编译的 PMEV 服务程序。它与 `PMEV_TEST_SERVER` 的摘要应当不同。

同库回退到 `v0.4.0` 或 `79759e6` 前，若状态库已由开发版迁移到第 8 版，先让包含 [#44 修复](DECISIONS.md#d64-资源退避与中心同库退版) 的中心成功打开该库。它会在事务内保留资源指纹并恢复第 7 版兼容格式。停掉该中心后，旧中心可直接打开同一份状态库。若又运行了原始 008 开发版，需再次经过修复版。勿手工调低数据库版本号。

```bash
cargo test --offline --locked --release -p pmev-server --test full_chain -- \
  --ignored --exact --show-output --test-threads=1 real_dag_private_base_and_sidecars
cargo test --offline --locked --release -p pmev-server --test full_chain -- \
  --ignored --exact --show-output --test-threads=1 rollback_preserves_independently_confirmed_pair
```

每条命令应恰好命中一项并通过。若运行了零项，检查目标平台和测试名。只保留脱敏后的计数和耗时，不要转发原始服务日志。

- 私有依赖用例预编译一个包含私有定义的受信基座，左右两支共享一个定义模块，其中左支还需要私有定义。中心签发后按原编号重试，要求签名回执不变。缺失私有侧车和替换整个基座时，服务均应在开放监听器之前拒绝启动。恢复原基座后重启中心，查回首份回执并重新验签。该用例没有扩大 Mode-M 输入语法，也不要求导出器直接处理分拆式模块。
- 退版用例复用双成员独立确认场景。正例通过、反例获得两票拒绝后，建立独立 SQLite 一致性副本。旧程序只打开副本，按原编号查回两个签名对象并由 Host 判定逻辑复核。恢复健康和两份验签完成的计时均从停止候选服务前开始。

这两个用例仅验证同机隔离环境中的新样本。跨物理机接管见[独立试验记录](STATUS.md#2026-12-29-隔离验收)。退版前新建作业的查回结果不能证明原站历史密钥和回执可用。
