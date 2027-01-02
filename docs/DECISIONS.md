# 决策记录

## D1 共享协议类型的来源

`crates/pmev-contract/src/pm_v1.rs` 与 `lane.rs` 移植自 ProofMesh-Verifier 提交 `8326f0fa2203b42ac2ff0449cdf1d2b36f32a991` 的 `src/protocol.rs` 与 `src/lean.rs`。验签裁判取自 ProofMesh 提交 `42f7ba38ac8bab770290655664d4553bd2bb08de` 的 `rust/crates/pm-service/src/verifier/client.rs`。

按 ProofMesh-Verifier `423e815` 的 `valid_signature_sizes` 对齐冻结声明（#128）。仅 `lean4:l1` 和 `lean4:l1-glue` 未指定 `target_module` 且恰有一条声明时，允许该条占用最多 64 KiB（UTF-8 字节），以容纳父命题与全部子命题。其他情况（含草稿）每条最多 16 KiB，最多 128 条。灰测源码上限为 8 MiB，`/v1/enqueue-lean` 请求体上限为 12 MiB，同机计划文件含元数据最多 8 MiB。大单的内存和传输能力要求见[灰测上限](DAG_L2.md#上限)。v1 响应仍须小于 262,144 字节。

## D2 compat_pm_host_e2e 的位置

计划书第 3 章把测试放在根目录 `tests/`，第 9 章又要求 `cargo test -p pmev-contract --test compat_pm_host_e2e` 可运行，而签名器在 `pmev-arbiter`。因此文件放在 `tests/`，由 `pmev-contract` 用 `[[test]] path` 注册，并以 dev-dependency 引用 `pmev-arbiter`。`check-layers` 检查普通依赖和构建依赖，不检查 dev-dependency。

## D3 exhausted 与最后一次 infra_fault

计划书 2.1 节写重试耗尽即 `exhausted`。旧 verifier（`src/queue.rs:992-1034`、`:614`，提交 `8326f0f`）的实际行为是：最后一次尝试回报 `infra_fault` 时，状态为 `completed` 并带签名的 `infra_fault` 回执；最后一次尝试的租约过期时才是 `exhausted`。以源码行为为准。

## D4 not_run 不得结案

旧 main 的 `/v1/complete` 接受 `not_run` 并签名，dev 提交 `0c91f3e` 已修复。本仓的正式任务不因 worker 回报 `not_run` 而完成或签发回执。多行公理报告的严格解析以 dev 提交 `42d4ff0` 为参考。

## D5 入队与仲裁的时序

Host 单次请求超时 15 秒，遇到 5xx 或断连会用 `/v1/status` 确认是否已收下。因此入队先持久化再应答，终审和仲裁全部异步，`/v1/status` 只读状态。同一 `request_id` 的比较范围包括整个 payload，不同即 409。MAC 对 `payload` 原始字符串计算，回读时不重新序列化。

## D6 same-host plans

旧系统中 Host 写计划文件，worker 读取（`pm-worker/src/service/plan.rs:807-823`），server 只收信封；专用档走 `/v1/enqueue` 时返回 422。本仓按计划书由 server 读取计划文件，对 Host 可见的行为保持不变。计划里的 `lean`、`lake`、`directory` 等路径不下发给边缘节点。

## D7 不剥离 .olean.server 与 .olean.private

计划书 5.1 (1) 让边缘只取 `.olean` 与 `.ir`。m4-relocator 用官方 Lean 4.36.0 实测，对 module 化的库不可行：

- 缺任一侧车时，普通 `import` 报 `failed to open file`；`leanexport` 同样失败。只有带 `module` 头的源文件配合 `lean --setup`、且 `importArts` 只列 `.olean` 时能导入。
- 健全性：含伪证明 `1 = 2` 的模块在侧车齐全时被 `leanchecker` 拒绝（返回 1，`declaration type mismatch`），删掉两个侧车后返回 0。公开 `.olean` 中的 theorem 只剩 axiom，而 `leanchecker` 对缺失侧车不报错。
- `checklemma --export-kproof` 同样需要侧车：m4-relocator 用玩具模块实跑，文件齐全时返回 0，只留 `.olean` 时返回 3；真实题目未测。

决定：

1. 基座包、CAS 清单和工作区默认带齐模块实际拥有的 `.olean`、`.olean.server`、`.olean.private`。
2. 清单逐模块记录应有的文件及各自哈希。非 module 化的模块本来就没有侧车，由清单明确标注，不能从“文件不存在”推断。
3. 缺少清单所列文件时停止并归为环境故障，不得继续复核，也不得判为通过。
4. 中心复核不能只看 `leanchecker` 的退出码，还要确认目标在复核环境中是带证明的 theorem，而不是 axiom。

## D8 边缘节点的 worker_id 沿用 draft-<12hex>

计划书写 `edge-<12hex>`。Host 的隔离降权按 `'draft-' || left(token_hash, 12)` 匹配（`pm-data/src/repo/account/members.rs:482-498`），换前缀会返回 `ok: true, demoted: 0`，降权静默失效。PAT 节点沿用 `draft-<12hex>`，推导方式与旧 verifier 一致。隔离回调返回 `demoted: 0` 时要记录告警，不能当作降权成功。

## D9 Host 侧的完整耦合面

除计划书列出的三个入口外，还要兼容：

- `GET /v1/stats`：用提交令牌鉴权。Host 的统计客户端超时 500 ms，按块累计读取至 1,048,576 字节（含）。依据为 ProofMesh `d7605d17c922` 的 `rust/crates/pm-service/src/live/verifiers.rs:95–97,226–247`，其中 `MAX_POOL_RESPONSE_BYTES` 独立于三个业务接口的上限。
- `POST /internal/verifiers/quarantine`：由本服务回调 Host，使用独立的隔离令牌（`pm-router/src/routes/account.rs:811-862`）。

M7 影子期，旧主服务生成的 262,455 字节合成统计快照可由 Host 直读，原代理按业务上限读取时返回 502。因此仅 `pmev-shadow` 透传旧主服务 `GET /v1/stats` 时采用上述 1 MiB 上限，超限仍返回 502。统计不发送给候选服务，也不做裁决比对。三个业务接口、健康检查和候选服务的代理读取上限仍为 262,144 字节（业务客户端见同版 `rust/crates/pm-service/src/verifier/client.rs:527–538`）。Edge 自身生成的 v1 响应（含统计）仍严格小于 262,144 字节，遵守计划书 §2.1。

内部状态 `verifying_central`、`awaiting_quorum` 对外一律映射为 `leased`；对外只出现 `queued`、`leased`、`completed`、`exhausted`。

Host（ProofMesh `d7605d17c922` 的 `pm-service/src/live/verifiers.rs:305–385`）按 `worker_id` 保留第一行，逐来源累加 `max(leased_jobs, busy_slots)`。同一实例的各 lane 共享节点池，Host 应同时采集所有已启用的 lane。每台节点只由正在执行可见任务的 lane 中 ID 最小的一条列出，空闲时优先归入 L1 系列，再按 ID 排序。节点行的 `active_jobs` 是跨 lane 的执行数。节点未上报配置的并发上限，`max_concurrency` 沿用至少 1、随实际并发上调的估计。

每条 lane 独立统计排队和租约。忙槽位及其对应容量跟随本 lane 的任务，空闲容量只由列出节点的一方贡献。因此同一台节点跨两条 lane 各执行一项时，Host 合计一台、两个忙槽、两个租约。未释放的 `submitted` 只计原 lane 的租约，过期未提交的任务计入排队。金丝雀与内部 DAG 模块仍从 Host 统计中排除。

每次 `/v1/stats` 请求在同一 SQLite 读快照中读取队列、节点汇总和明细。汇总覆盖最近 24 小时联系过的全部节点，其中最近 120 秒联系过且处于 `active` 或 `high_trust` 的节点计入在线数和容量。明细只取归属本 lane 的最近 2,000 台，优先展示在线节点，再从末尾裁剪到响应严格小于 262,144 字节。两次裁剪均保留全量汇总。

“Host 零改动”指不改 Host 代码。切流时仍要配置 `PM_VERIFY_URL`、令牌、回执密钥、环境 ID 和 `PM_VERIFY_WORKER_ID=*`，并修改反向代理：上游 Caddy 示例没有放行 `/edge/v2/*`，旧 worker 路径的请求体上限为 32 KiB。

## D10 非 L1 档位相互独立

Host 要求每个专用档使用互不相同的 URL、固定 worker_id 和密钥，且不允许 same-host plans（`pm-host/src/config/verifier.rs:330-411`）。计划书的“单个 :8791 承接全部档位、统一 canonical worker”不成立。server 支持配置多个 lane 监听，各有独立的地址、capability、环境、canonical worker、提交令牌和回执密钥，请求只能进入所属 lane。

## D11 时限

- 胶水验证：Host 同步等待约 20 秒。重规划胶水每次生成新的 request_id，超时后重试不会接上旧结果，因此胶水任务优先派发，且不进入 Quorum 或多级升档。
- 叶子证明：Host 节点租约默认 1800 秒，轮询不续租。升档链要有总时限预算，超出时及早给出 `infra_fault`，不能假定晚到的通过仍会被接受。计划书第 6 章的超长任务在现有 MCP 流程中受此限制，需要在 STATUS 中说明。
- Host 串行轮询，`/v1/status` 必须快速返回，不等待任何验证工作。

## D12 切流、保留期与资源失败

- 新服务对旧 request_id 返回 404 时，Host 会把 MCP 作业判为永久故障。切流前先停止新派发并排空旧队列，或由新服务对未知 ID 只读查询旧服务。回滚同理。旧回执密钥保留在 `PM_VERIFY_RECEIPT_FALLBACK_KEYS`。
- 已完成任务和回执要长期可查，保留期可配置，默认不自动删除。
- 内存增长过快或写盘超限报 `infra_fault/resource_limit`，不判 `proof_rejected`。后者在叶子上不可重试，合并时会把任务置为 `MERGE_FAILED`。
- Host 不检查 `detail` 长度和自验证，由本服务保证。合并、重规划和 v4 交付不带提交者，此时无法判断是否自验证，须记录这一事实。
- 计划文件可能已被 Host 删除，读取时要容忍；`/v1/enqueue-lean` 的请求体上限不得低于 LeanPayload 的 2,621,440 字节。
- 上游 `certificate_ready` 写死为 `FALSE`（`pm-data/src/repo/goldbach.rs:78`），`.kproof` 提交快车道目前在 Host 侧不可用。

## D13 依赖包的签名与核对

- 签名格式只有一套：pmev-cas 的 `.ltoc` 签名清单。它含 toolchain、逐模块布局和逐文件哈希，支持门限与信任根轮转。边缘协议的 `PackRef`、`PrecompiledModule` 只引用包，不另带签名。
- `.ltoc` 不写 Host 的 `environment_id`，因为同一个基座包可被多个环境 ID 共用。环境 ID 到允许的包集合的映射由中心配置维护，任务通过 `pack_id` 与 `bao_root` 指定确切的包。
- worker 的核对顺序：下载清单并限制大小；验证签名；核对清单的 `pack_id`、`bao_root`、大小与任务一致，toolchain 与 `execution_spec.toolchain` 一致，所需模块在清单内；然后才下载并逐组校验包内容。任一项不符归为环境故障。已签名但不是任务指定的包同样拒绝。
- 签名密钥按用途分开。基座包用离线密钥；中心在线产生的项目模块用在线密钥，且该密钥不能签发基座库命名空间（如 `Init`、`Std`、`Lean`、`Mathlib`）的模块。

## D14 start 与尝试次数

首个沙箱运行前必须 `start` 成功，成功后才计入 `attempts`，对同一租约重发结果不变。开始前的拒领和租约丢失不计次。开始后不能再拒领，只能提交结果或 `infra_fault`。

## D15 下游内核的版本与已知问题

依据 read-kernel 的调研（除注明外为其实测）。内核 sieve 即计划书的 fast-lean-kernel，源码 `https://github.com/goldbach-proofs-resources/sieve`，leck 源码 `https://github.com/Goldbach-Proofs/leck`，均为 Apache-2.0。

- sieve HEAD `a5319442` 拒绝完整 Mathlib v4.36.0 基座（`INVALID_DECL_ALL`，由 `be176ad` 引入）。开发阶段固定其父提交 `07954486ef74b383fd9a522983a9822d0af9f8cd`。该版本缺少之后的内核加固，不能据此宣称可用于生产；升级门禁是能预热完整 Mathlib 且通过全部反例。
- 含 `_unsafe_rec` 的 `.kproof` 被判 `UNSAFE_DEF`。这不说明证明有错，不得归为 `proof_rejected`。
- 常驻 `check` 一次只收一个 `.kproof`，没有依赖字段；依赖须预先进入基座，或改用可重复 `--kproof` 的单次模式。
- 发布版 `panic=abort`，调用方必须能重启进程（源码结论）。响应含计划书未列的 `tainted`、`taint_reasons`；使用 `.olean` 基座时必然为 tainted。
- 缺 `.olean.private` 且未传公理白名单时，sieve 会以 0 退出并给出 `tainted_verified`。因此必须先按清单确认文件齐全，并始终传 `--allowed-axioms`。

## D16 题面锁

sieve 的 `accepted` 只说明声明通过内核检查，不说明证明的是哪道题；leck 不读 `.kproof`。签发 passed 前，中心必须独立确认以下全部内容：

1. `.kproof` 中目标常量存在，且是 theorem（tag 0）而不是 axiom（tag 3）。
2. 目标类型与冻结题面一致。期望类型由中心从冻结内容在 helpers 之前的环境求得，不采用边缘上报的类型。
3. 题面传递引用到的非基座常量，在 `.kproof` 中的定义与中心求得的一致。否则恶意节点可以保留类型的外形，只替换其中某个定义。
4. 目标传递依赖的公理只在允许的三个之内。
5. 上述检查与内核检查针对的是同一份字节。

优先评估 `CheckLemma --check-kproof`（目前只读过源码，未实跑），并核实它是否覆盖第 3 条；不足部分由本仓补上。

## D17 边缘回执与自验

计划书写回执约 1 KB。实测 Mathlib 基座下为 6,488,764 字节，因为逐个列出输入文件。边缘只上报回执的 SHA-256 和有界摘要，完整文件按需取；它没有签名，不作为裁决依据。边缘用 `--lazy-proofs` 自验还需要完整 `.olean` 基座（实测 127 秒、约 1.94 GB），对可直接上传的 `.kproof` 不要求自验，由中心复核。

## D18 固定版 sieve 不得单独支撑 formal passed

依据：m2-kernel-pool 把上游 `726f487` 的单测 `issue446_nested_inductive_index_mentioning_outer_rejected` 移到固定提交 `07954486` 上运行，固定版返回 Accepted，而上游要求以 `NESTED_INDEX_OCC` 拒绝。lead 核对了上游历史：`726f487` 的提交说明把它列为 Soundness 修复，且该提交在 `be176ad` 之后，因此目前没有哪个原版提交既含此修复又能预热 Mathlib v4.36.0。之后还有其他涉及误放行的提交，如 `9b1c4a2`（`#342 stdlib exploits`）和 `5f40fe3`，它们修的问题在固定版中是否存在尚未查明。目前没有由此推出 False 的证据。

`.kproof` 由边缘生成，恶意节点可以自带任意声明，所以：

1. 签发 formal passed 需要同时满足：sieve 接受、官方 Lean 4.36.0 内核对同一份字节独立重放接受、D16 题面锁全部通过、守卫通过。任何一项缺失或无法确认都不签。
2. 官方内核重放必须真正逐条检查声明，不能只读取或比对。能否由 CheckLemma 承担，要以实跑和反例为准。
3. read-kernel 实测：官方 Lean 4.36.0 内核（`611c117b`）用 `Kernel.Environment.addDeclCore` 直接检查该反例，结果为拒绝，三个正常的嵌套归纳对照组均接受；尚未经 `.kproof` 重放路径验证。因此：在重放工具能从 `.kproof` 读入该反例并拒绝、同时接受对照组之前，只允许与中心编译冻结内容所得完全一致的归纳声明；此后可以放行自带的归纳声明，由双内核把关。重放时必须把归纳声明整体交给官方内核检查，由它生成构造子与递归子，再与 `.kproof` 中的逐项比对，不得直接信任 `.kproof` 给出的递归子。结果中始终记录 `foreign_inductives`。
   **放行已撤回（2026-12-25 17:53）**：lead 复跑所用的旧版 Replay.lean（SHA256 4226E8F1…）存在跨请求缓存污染，会接受 `1 = 2`，由 review-foundation 发现。lead 当时只测了单个请求，没有测请求之间的影响。修复版经独立复验前，不得签 formal passed。详见 D27。
4. 因第 3 条或内核资质不足而不能签的，归 `infra_fault/environment`，不得归为 `proof_rejected`。
5. 发布构建不提供绕过第 1 条的配置开关。测试需要时只能通过测试代码注入。
6. 重放组件就绪前，正式任务停在待审，或在次数用尽后报 `infra_fault/environment`，绝不签 passed。

换用新内核的门禁：能预热完整 Mathlib v4.36.0，通过上游与本仓全部反例，并重新评估固定版到新版之间的修复。即使换用新版，也保留双内核。

## D19 金丝雀不可区分

依据：m5-canary 的实现与报告，以及对 `edge_v2.rs` 的核对。

- 边缘协议中的 `request_id` 一律是不透明句柄，对真实任务和金丝雀相同。由 server 用独立密钥对档位、真实 `request_id` 和 `epoch` 做 HMAC 得到；收到请求时按 `lease_id` 查出租约，重算后以常量时间比较。真实 `request_id` 不下发，否则节点可向 Host 查询：伪造的得 404，他人的真实作业得 403。
- `HeartbeatResponse` 去掉 `trust_state`。信誉变化会事后暴露哪一单是金丝雀。节点只会看到 `drain`，或领单被拒。
- 金丝雀沿用 `jobs` 表的 `canary_kind` 内部标记，不出现在 `/v1/status`、`/v1/stats` 和回执中，也绝不签名。它与真实任务共用租约号、限额、依赖计划和响应形状。
- 只下发经中心确认必败的变体；处罚只能依据 `CanaryViolation`。样本实测（20 个手写小命题）中，证明有余量的 43 个变体有 39 个仍能通过，说明先确认再下发不可省略。
- 残余风险：串通者若见过原任务，仍可比对出差别；首单必测可以预测。M5 黑盒门禁须比对真实的 `ClaimAssignment` 响应，目前只比对过 `EdgeTask`。

## D20 发布包与信任根

- 顺序固定为先重定位、再打包、再签名。同一清单内各文件的基址区间不得重叠。
- 取包策略所需的压缩后大小由中心从已验签的清单读取并缓存，不在 `module_artifacts` 加列，避免两处数据不一致。
- 字典只再省约 0.9%（实测样本为 `Init` 加 `LeanChecker`），保留为可选，默认不用。
- 信任根建议用 3 把离线密钥、门限 2；在线扩展密钥单独存放。正式密钥由用户在部署时离线生成和保管，仓库、CI 和 agent 不生成也不接触；开发只用测试密钥，且发布构建不得内置测试公钥。

## D21 Quorum 路径与 D18 的关系

超大证明无法由中心双内核复核，计划书为此规定了异构 Quorum、密码学承诺和随机抽查。其保证弱于中心复核：节点串通或共用同一内核缺陷时可能放过错误证明，抽查只能按概率发现问题。所以：

1. 只有客观上超出中心能力的任务才可走 Quorum，节点不能自行选择或诱导进入。
2. 每个投票节点须分别用 sieve 与官方 Lean 内核检查；中心仍独立执行题面锁和守卫。
3. 功能完整实现并测试，但默认不签 passed，直到 lead 审阅威胁分析并由用户确认接受该风险。

## D22 官方内核重放的结果归类

重放工具目前把内核抛出的任何异常都报为 `rejected`，其中可能包括递归过深、资源耗尽、缺依赖。所以：

- 重放结果只有 `accepted` 有签发意义；`rejected` 本身不等于 `proof_rejected`。
- 工具应区分：声明确实不成立、缺常量或依赖、资源或内部限制、格式错误。未知类别按 `infra_fault/environment` 处理。
- sieve 与官方内核结论不一致时一律不签，保存样本并告警，归 `infra_fault/environment`。
- 调用方先把 `.kproof` 存为中心私有、不可改写的文件并记录哈希，再让两个内核与题面锁读取同一文件，避免检查之间被替换。

## D23 沙箱部署条件

依据 m3-sandbox-linux 在 `pmev-dev` 的实测。

- Linux worker 以非 root 用户运行在 `Delegate=yes` 的 systemd 单元或 scope 中；内核不低于 5.14，需要 Landlock 和 PSI。能力缺失时拒绝执行。
- `swap_bytes` 在两个平台都表示上限。Windows 不单独提供交换额度，按 0 处理，JobObject 的提交内存硬顶不变；非零值不报错。
- PSI 默认门槛（20%、60 s）在实测中很难触发，主要防线是内存硬顶和超时。不要把 PSI 当作主要保护来宣传。
- 尚未验证：真实 zram、受 AppArmor 限制的原生 Ubuntu、计划书的 16 GB 机器加 50 GB 炸弹门禁。

## D24 调度器接入 server

依据 m5-scheduler 的交付报告。

- 边缘派单必须经过 `chbl_router`；持有证明与升档的状态机由 server 驱动，worker 只应答。
- 过滤器编码与 `custody_digest` 是 server 与 worker 的共享契约，移到 pmev-contract；pmev-scheduler 改为引用，不留两份实现。
- 过滤器实测约 1.15 字节/键（50 万键 573,468 字节）。M1 的 2,000 worker、250 MB 门禁不放宽：server 为摘要设全局字节预算和单节点键数上限，超出时节点优先上报最近使用的模块。已签名基座包所含模块若能由包哈希推出，就不逐个计入摘要。最终以实测内存为准。
- 升档时被排除的成员与 `trusted_only` 要持久化，重启后仍有效。报告配额只在内存中，重启后重新计数，属于已知限制。
- 持有证明 `Failed` 时取消亲和并扣信誉；`Disclaimed` 只标记缺失，不处罚。
- 派单耗时的正式数字须在正式 crate 内用 release 构建重测，并同时报告中位数、P99 与最大值。

## D25 双内核分歧已实际复现

m2-kernel-pool 用 847 字节的 `.kproof`（含完整递归子的 issue446 反例，`Gap.T`）实测：固定版 sieve 返回 accepted，官方 Lean 4.36.0 重放返回 rejected，对照组两边都接受。目标定理本身是 `1=1`，没有由此推出 False。

- 该样本作为 D18 的回归测试：任何只凭 sieve 接受就签发的改动都必须让测试失败。
- `Forge.lean` 的 `nested_index` 样本缺递归子，sieve 会因 `REC_COUNT` 拒绝，测不到这个缺口，不能代替上述样本。

## D26 Windows 沙箱的 CPU 让位方式

m3-sandbox-win 实测：job 固定为 BELOW_NORMAL 时，本机 8 个 E 核被并行构建占满，沙箱线程长期停在 Ready 得不到时间片，程序挂到超时；同一 exe 用 NORMAL 时 91 至 247 ms 完成。

- 不再使用 BELOW_NORMAL，改为 NORMAL，避免任务被饿死后误报超时。
- NORMAL 会与用户的程序平等竞争，所以必须同时用 JobObject 的 CPU 速率控制让位，作用相当于 Linux 单元中的 `CPUWeight=20`。优先评估按权重的方式，不可用时用硬上限；两者都设不上时返回 `Unsupported`，不得悄悄不限。
- 限额须可配置，默认值由前台延迟实测决定。用户活动时暂停或不领单的策略仍由 worker 负责。
- CPU 受限会拉长运行时间，超时归因仍为 `infra_fault/timeout`，不得归为证明失败。

### D26 修订（以本节为准）

m3-sandbox-win 实测否定了上面的 CPU 速率控制方案。条件：沙箱内 24 个忙线程，沙箱外 NORMAL 探针每 5 ms 唤醒一次，交替 4 轮，背景 CPU 约 40%。每轮探针延迟中位数：无沙箱负载 3.8 至 6.1 ms；不限速 12.1 至 18.0；权重 1 为 13.6 至 18.0；硬上限 50% 为 11.9 至 17.4；限制在 P 核 4.8 至 9.9。

- 权重和 50% 硬上限没有可见的让位效果，不采用。改用 job 的处理器集合：默认只用最快一类核心的一半，其余留给前台；比例可配置，设不上返回 `Unsupported`。
- 配置放在 Windows 侧，不进入共享的 `Limits`；Linux 由 systemd 单元的 `CPUWeight` 负责。
- 需覆盖同构 CPU、核数很少和超过 64 个逻辑处理器的机器。以上只在一台有并行编译负载的 i7-14650HX 上测过。

## D27 重放工具的跨请求缓存污染

review-foundation 发现，lead 用独立构建的旧版（Replay.lean SHA256 4226E8F1…）复现：同一进程先收 `poison1`（归纳类型未列出其递归子），再收 `poison2`（把该递归子声明为 `1 = 2` 的 sorry 证明），后者返回 accepted 且公理为空；单独发送 `poison2` 时正确拒绝。

- 根因：`isBase` 以“不在本文件中”判断，内核自动生成的常量被写入跨请求保留的缓存。
- 常驻检查组件跨请求保留的状态只能由已签名基座推出。凡常驻组件都要做样本两两顺序测试，任一顺序下结果必须与单独运行一致。
- lead 的教训：此前只测了单个请求就放行 D18 第 3 条。安全组件放行前必须先经独立反方审查。
- 纵深防御：formal passed 仍要求 sieve 同时接受；两组件缺陷可能同时存在，所以这不能代替修复。

**复验记录（lead，2026-12-25）**：对象为 `Replay.lean` 43FA4A55…、`KProof.lean` 6B860164…，由 lead 从源码构建，基座为 Init。46 个样本单独运行均符合预期；在一个进程内连续发送 4,232 个请求（全部两两顺序），结论与单独运行一致。其中 4 个样本由 lead 另写：不透明定义或结构体字段中藏 `sorry`、`native_decide`，均拒绝；只用 `Classical.choice` 的正常证明，接受。未覆盖：Mathlib 基座、超深或超大文件、C++ 内核内部的全局缓存。review-foundation 确认之前，仍不放行。

## D28 Quorum 定案（取代 D21 中与此不同的内容）

依据 `docs/QUORUM_THREAT_MODEL.md`，lead 已通读。

- Quorum 路径不签 passed，所有终态归 `infra_fault`；最好的结果只是“多方声明一致”，不得称为已证明。没有开关。
- 抽查只说明节点拿得出已承诺的字节，不说明证明正确。计划书第 28、68、592、671 行的“零假阳性”对这条路径不成立。
- `.kproof > 16 MiB` 只是直传阈值。超过时分块上传，中心能检查的一律由中心完整复核；只有超出中心实测能力的才可进入 Quorum。store 现有的“首个大证明即转 Quorum、先到先领、凑够相同票即达成”流程要删除。
- 投票要求全体一致；系统与内核构建的互异要求凑不齐时报错，不自动放宽。
- 接入优先级低于中心复核的完整链路。是否让它承担任何签发作用，由用户决定。

## D29 第一波交付后的协调决定

- **排队期限**：从未开始执行的任务不因排队超时而进入终态，与旧验证器一致；胶水与叶子的运行预算只在首次 start 之后生效，到期归 `infra_fault/timeout`。Host 会把 `exhausted` 当成永久故障，不得用它表示排队过久。
- **金丝雀可区分性**：下发给边缘的 `attempt` 与 `epoch` 对所有任务固定为 1，server 用唯一的 `lease_id` 查到真实值并做围栏。`delivery_mode=quorum_receipt` 在 Quorum 接入前不下发。黑盒比对范围包括 `SubmitResultResponse` 与 `RenewResponse.cancel`。
- **已知限制**：源码与 `target_constants` 中的 `ProofMesh.Node_<id>` 可能让节点去 Host 反查题目。改名会影响题面锁，暂不处理，记入 STATUS。
- **未获批准的导入**：`frozen_statement()` 返回错误时不签 passed，归 `infra_fault/environment`。这可能影响导入 `Lib.*` 等模块的合法任务，须在影子双跑中统计比例，不能为此放宽检查。
- **`not_run`**：签名器能签，所以 D4 必须由终审编排保证，并有测试。
- **吞吐门禁**：计划书的每秒 15,000 次状态更新未达到，共用机器上实测最高 9,119 次（续租，64 线程）。门禁不改，记为未达到，待独占目标硬件重测。

## D30 server 可使用沙箱；DAG 封口的健全性条件

- pmev-server 可以依赖 pmev-sandbox，因为中心编译冻结题面必须在沙箱内进行。worker 仍不得依赖 store、scheduler、arbiter。
- 边缘产出的 `.olean` 不得被下游导入，下游只导入中心生成的封口模块。
- 封口命题在下游相当于公理。检查某个模块时，除三个标准公理外，只能额外接受其直接或间接依赖的封口名，且名称与完整类型都须与已双内核复核的上游定理一致；不得用通配或按前缀放行。
- 根任务签 passed 之前，把全部模块的证明合成闭包，用双内核再做一次完整复核，最终公理只剩三个标准公理。闭包超出中心能力时不签 passed，归 `infra_fault/resource_limit`。
- `lean4:dag-l2` 只能从 `/v1/enqueue-dag` 进入，`lean4:dag-module` 只能由 server 内部产生；原有三个接口遇到两者都按未知能力拒绝。

## D31 重定位的实测范围与限制

依据 m4-relocator 的实测（lead 未复跑全量）。

- 全量 Mathlib（含工具链，11,710 个模块、58,530 个文件）重定位后往返逐字节一致，在 x86_64 Linux 的 ext4 上由官方 Lean 4.36.0 加载成功，映射 55,625 个文件、0 冲突。
- 39-bit ARM64 未实测，M4 门禁的这一项未通过。x86_64 上没有测到内存收益，因为原版本来就能全部映射；收益只能在 ARM64 上验证。
- 可用地址池为 316 GiB，按 Mathlib 的密度约容纳 13 万个模块，低于计划书的 20 万以上。
- 三件套必须成组分配地址并按同一位移移动。

### 数学包与另行加载的工具链共用地址空间

完整编译能移动部分依赖，Lean 4.36 的快照续读则要求依赖加载到保存时的位置。单独制作数学包时，用 `--reserve-lib` 指定各目标平台的标准库，预留所有相关区间。拒绝空参数，显式指定当前目录仍有效。用 `--previous` 复用仍可用的槽位，用 `--reserve` 保护同时加载的其他包。变更布局后必须重新生成并签署清单。

旧包快照读取失败时沿用原执行预算。只有报错与本次快照路径和特定地址冲突完全匹配时，才标记该键，避免反复创建不可用的快照。记录数有上限，只弱引用最近的快照。新一代快照已经生成或正在创建时，忽略上一代迟到的报告。进程重开、记录被淘汰或换键时允许重试。

## D32 已交付的结果不因中心停机丢失；单个成员不能终结任务

依据 review-control-plane 在 store 层的复现，lead 已对照 job_repo.rs 核实。

1. 节点交出结果后（租约为 submitted），责任在中心。中心慢、停机或重启不得消耗任务次数、不得进入 exhausted，也不得覆盖已得出的结论；证书保留到中心处理完。等待签名的结论不受过期影响，启动后补签。
2. 中心反复处理不了同一份证书时，按中心自己的有界重试次数结束，结果为签名的 `infra_fault/environment`，不算节点的过错。
3. 启动顺序：先恢复待复核与待签名的任务，再开始回收过期租约和派单。
4. 节点报故障或开始后失联，该成员（按 member_id，不按 worker_id）在一段较长的可配置时间内领不到同一任务，默认 10 分钟；中心可信节点仍用 30 秒退避。这样节点很少时任务仍能继续，单个成员也不能很快耗尽次数。
5. 证书被判无效后，该成员永久领不到这个任务；同一成员短时间内多次交无效证书要限流并告警。
6. 数据库或磁盘的瞬时错误不得结案，租约退回队列且不计次。只有内容缺失、摘要不符这类确定性错误才可放弃任务。

## D33 节点自报的故障不决定终态（修订 D32 第 2 至 6 条）

依据 review-control-plane 的反对意见。lead 查证上游 `delivery.rs:353-373`：v4 投递收到签名的 infra_fault 后直接记为 completed/unverified，不会自动重试；MCP 作业则把它当作可重试故障。因此过早结案会让正式任务永久丢失验证。

1. 同一成员（member_id）对同一任务，自报故障和开始后失联合计最多计一次。
2. 边缘次数用尽后，任务转给有能力承接的中心节点运行一次，由它的结果决定终态。没有这样的节点时继续排队并告警。
3. 继续排队有总期限，从首次入队算起，默认 24 小时，可配置；到期以签名的 infra_fault/environment 结束。从未被尝试过的任务仍按 D29，不因排队超时结案。
4. T4 内存不足须由两个不同成员确认；有能力承接的中心节点存在时，仍以中心结果为准。没有时可据此以 infra_fault/resource_limit 结束。残余风险：两名串通成员能让一个 T4 任务得不到验证，但不能使它被误判为通过或证明被拒。
5. 按成员统计跨任务的故障率，超限暂停向其派正式任务并告警。内存不足不计入，避免误伤小内存节点。
6. 永久排除只能由证书被确定判为无效触发。双内核分歧、超时、中心环境故障都不算。可用成员全部被排除后，按第 2、3 条处理。
7. 中心处理证书前，先把处理次数落盘。启动时只恢复登记与补签，复核放到后台，避免能使进程崩溃的证书造成反复崩溃。
8. 瞬时错误不计次，但连续失败次数要按任务持久化，超限后隔离任务并告警。SQLITE_CORRUPT 与 NOTADB 是确定性错误：停止受理并告警，不得逐个结案。
9. 线上 attempt 与 epoch 固定为 1（D29），server 必须把两者都还原为真实值再交给 store。

### 正式作业按实际租约限制重复资源故障（#27）

同一请求内，第二次受信执行报告资源超限，且此前有相同运行环境和 Worker 版本、档位与内存均不低于本次的受信超限记录时，结束同配额重派。兼容低峰值的旧 MemoryMax 和普通 ResourceLimit。先校验升档授权，实际升档和提高最低内存仍按 D35 处理。沿用 D33 与中心签名流程，本次租约得到 infra_fault/resource_limit，OOM 退还的尝试不会重复扣减。

跨请求只影响尚未开始的正式作业，排除草稿、金丝雀及 DAG 模块。迁移 008 在领取时冻结 Worker 版本与部署环境指纹。旧租约没有指纹，不作证据。未上报版本的节点归入同一个未知版本组。任一已配置环境的工具链或基础包、扩展包根变化会保守地使整组历史失效。指纹不包含下载地址。

派单与写事务按完整内容摘要、队列、项目、测试台与清单版本、环境、能力、验证模式、导入闭包及运行策略隔离。窗口内最近两次适用的执行都必须是已结算资源故障中的受信超限租约，且终局租约也受信。后续明确通过或拒绝会中断连续记录。放宽执行时限、总预算、实际内存或档位可立即试跑。排队期间不签名、不消耗尝试、不复制旧回执。已开始的独立复核继续。

PM_VERIFY_RESOURCE_BACKOFF_SECS 默认 900，允许 0 到 86400。等待不会超过新作业入队后一个窗口，过期后仍需真实执行。运维设为 0 并重启可绕过跨请求退避。相同 request_id 的幂等契约不变。M7 入口事件采样和线上节省量另行评估。

### 中心校时回拨时的派单和上传（补充 D36、D64、D66）

中心用进程内的单调时钟计算排队和上传停滞的时长。租约绝对期限、积分窗口和对象存储签名继续使用 UTC。回执格式和签名规则不变。

- D66 仍需两次适用的受信超限。中心在签发终态的同一事务内，用 `meta` 标记同一适用范围内连续的资源故障。明确通过或拒绝会切断连续记录，即使时间倒退、时间戳相同或旧作业更晚完成。标记只比较是否相等。只有已签名且标记匹配的记录可以跨过当前 UTC 上界。派单预览只在同一读快照内复用相同条件的结果，领取时重新核对。
- 维持数据库版本 7。升级前无标记的历史沿用原有时间排序。重新开库时，若租约序号预留记录表明旧中心写过同一库，丢弃全库派生的连续记录标记，保留原判定和回执。旧版写入期间的真实先后顺序无法追补。
- 仍按 UTC 判断退避窗口。即使 UTC 回拨，入队后实际等待满一个窗口也可重新参与派单。同一秒内入队的作业合并计时，因此这条兜底规则有不到一秒的误差。重新开库后，存量作业从开库时刻重新计算已等待的时长。
- D36 以收到新有效块的间隔判断停滞，续租、重传和切换提交方式均须检查。服务重启后重新计时。
- 同一边缘接口实例按租约记住已验签且被判过期的 R2 完成凭证的最晚截止时间。回拨后仍拒绝该期限及更早的凭证。此记录不跨重启，也不改变对象存储自行执行的 URL 时限。已提交的相同结果仍可幂等重试。

## D34 重放工具放行，以及 Mathlib 基座实测

对象：`Replay.lean` 43FA4A55…、`KProof.lean` 6B860164…。lead 与 review-foundation 各自从源码构建并复验（基座 Init），跨请求分别测了 4,232 与 2,232 个请求，均无差异，未发现放过错误证明的情况。D18 第 3 条的放行条件据此恢复；这两个文件有任何改动都须重新双方复验。C++ 内核内部的全局缓存没有审计。

read-kernel 在 Mathlib 基座（11,125 个模块）上的实测，只跑一轮，lead 未复跑：

| 项目 | 结果 |
|---|---|
| 预热 | 53.3 秒，私有内存约 8 GB |
| p11.kproof（116 条声明） | 接受，首次 4.25 秒，再次 2.74 秒 |
| p1.kproof（78 条声明） | 接受，首次 8.26 秒，再次 1.38 秒 |
| 1 = 2、sorry、nested_index | 拒绝，11 至 42 毫秒 |

- 两个真实样本的重放耗时远超计划书的 80 毫秒，该门禁记为未达到。尚未测 sieve 对这两份样本的结论，也没有走过题面锁。
- 预热代价太大，允许常驻进程处理多份证明：处理满可配置的份数，或出现超时、limit、internal 后即重启。跨请求顺序测试必须保留在自动测试中。每份证明都有单次超时。
- 残留：文件若用错误证明重述基座已有定理，重放会跳过它，sieve 会拒绝。结论不受影响，因为实际引用的是基座中的定理；但可借此反复触发内核分歧告警。处理办法：双核分歧时保存样本，对该成员施加该任务的退避并计入 D33 第 5 条的故障率，不作永久排除。

## D35 单个成员不得卡住任务（补充 D33）

来自 review-control-plane 的发现 K、L，lead 已对照源码确认。两者都不会造成误签，但能让单个成员使他人的正式任务得不到验证。

1. **单份内存不足报告**：来自非中心成员时，只排除该成员再领此任务，并把更高档记为优先，不提高硬性的 min_tier。有合适的更高档节点在线时优先派给它，保留计划书要求的快速升档；没有时，原档位的其他成员仍可领取。
2. **硬性升档**须由同档的两个不同成员确认，或由中心节点报告。
3. **领取后未开始就过期**：同一成员对同一任务的首次只让该 worker 退避，第 2 次起按成员退避（member_backoff_ms），并计入 D33 第 5 条的故障率。仍不计入 attempts（D14）。
   节点主动 decline 与领取后未开始就过期合并计数，否则反复“领取后 decline”即可绕过本条（review-control-plane 的发现 N，已复现）。因服务端原因退回的不计。
4. 判断都以 member_id 为准，更换 worker_id 无效。残留：控制多个 member_id 的人仍可拖延任务，由故障率与成员准入限制。

### 关停期间的交卷、退租和领单提示

矿机保留最初停算的原因。中心取消或失去租约后，即使本机先因停机、电量或负载而停算，也停止后续交卷和退租。仅本地停止时，沿用已开工任务的上报规则和时限。普通和快速退租只认 HTTP 204。领单尚未返回、正在归还迟到任务、归还被拒和未获确认分别提示。连接断开时无法断定中心是否已处理。

中心首次因凭证限制暂停成员领取正式任务时，分别记录待审名额和近一小时无效凭证数是否达限。保留原有警告频次和累计指标。连续受限时，首次记录的原因可能与当前不同。不能仅凭矿机领单返回空判断原因。

## D36 大凭证的上传时限

分块上传的截止时间按首次登记的编码后总大小延长：在原有余量上加“总大小 ÷ 128 KiB/s”，256 MiB 约多 34 分钟。只有持续收到新的有效分块才保留租约，停滞超过可配置的时间（PM_VERIFY_EDGE_UPLOAD_STALL_SECS 默认 300 秒）即收回，并按 D33、D35 计入该成员。这样慢速家用上行能传完，又不能靠声明大文件长期占住任务。

同一客户端及其副本共享两个队列。普通附件或通知中心取回对象时按请求排队。大凭证在读首块前登记，补块、重试和最终确认共用同一次登记。连续发送的分块共用附件名额，避免插入普通附件耗尽停滞时限。进入重试等待或本轮连续分块传完时让出附件名额。调用方已取消而后台仍在发送的请求，保留对应名额到网络操作结束。

普通附件可能因此多等一段时间。计算、续租和直接向对象存储发送数据可以继续。不同客户端或进程仍由中心分别限流。每个节点在中心仍只有一个分块上传名额。

如果等到首块才能报大小，第二份可能在排队中先被取消。中心在心跳响应中通过 `X-PMEV-Accept-Queued-Kproof: v1` 表明支持预约。客户端只为紧跟在当前大件后的一份，在 `ExportingKproof` 阶段的正常续租请求头 `X-PMEV-Queued-Kproof` 中附上 `KproofReport` 的 JSON，最多 512 字节。未协商 v1 时仍靠首块登记，续租正文、回执和复核规则不变。

只有本次续租原本要通知停止，中心才考虑登记。任务须已开始且有效，同一受信节点、同一成员须仍有前一份在传。预约计入成员限额和总字节预算，只保存元数据。前一份释放名额后，后一份凭相同元数据开始上传。每份只按首次大小延长一次。停滞时间从登记开始算，重复申请和转入上传都不刷新。容量不足、排队过久或超过总时限时仍可能到期。

编码后超过 16 MiB 才分块。中心先处理普通续租，再检查预约的原文大小（默认上限 64 MiB，协议上限 256 MiB，见 D42），因此预约超限时租约仍可能有效。客户端只对实际带预约头的那次续租判断预约超限。响应须为 HTTP 413，正文须是完整且未超长的 JSON 对象，`error` 为 `payload_too_large`。超限任务退出排队、停止续租，沿用本地原截止时间。原提交线程按分块超限上报一份无附件的 `infra_fault/resource_limit`，重试只重发原内容。取消、失租或到期后不再发起提交。已支持预约的旧客户端仍可能把这类 413 当作失租，须升级客户端。

交接时若本任务带预约头的续租还在途中，排到队首后须等这一次请求结束才读首块。等待可中断，不延长请求、租约或关机时限。若中心已收下前一份并释放名额，客户端还在等最终确认，后一份此时首次预约即使大小合规也可能因没有前件而收到 `cancel=true`，仍须停下。

## D37 P2P 由机主主动开启

计划书策略 C 要求节点互传，而默认又不使用第三方中继，直连就必须让对方知道自己的地址。志愿者的公网 IP 属于个人信息，因此：

1. P2P 默认关闭，由机主在本机配置中主动开启。安装脚本与配置说明必须写明：开启后，其他成员的节点会看到本机公网 IP。中心不能远程开启。
2. 协议：`P2pStatus` 增加 `listen_port: Option<u16>`，`PackRef.p2p_peers` 的元素改为 `{node_id, addrs}`。未开启的节点不上报端口，不进入任何列表，也不会收到列表。
3. IP 取自已认证连接的来源地址，不接受节点自报。经反向代理时，只采信配置中列明的可信代理所传的地址；未配置则不下发地址，不得把代理自身的地址当作节点地址。只下发公网单播地址，拨号时以 node_id 校验身份。
4. 列表只随已派发的任务下发给已认证且同样开启的节点，每包最多 4 个。地址不写日志，不长期保存；节点关闭 P2P 或失联后即从列表移除。
5. 没有可用节点时走 HTTPS，P2P 失败不影响任务。计划书的上行限额与映射前 bao 校验不变。

代价是 P2P 覆盖面变小，基座下载主要依靠零出网费的 HTTPS 源。

## D38 策略 B 的模块数据来源

计划书要求中心记录每个社区模块的编译耗时、压缩大小和峰值内存，但上游接口不提供这些数据。做法：

1. 运营方在离线入库时，用本仓工具生成模块索引：源码及其哈希、依赖、编译画像、逐文件哈希，导入中心的 module_artifacts。编译画像取自实际编译的测量值。
2. 编译产物的期望哈希必须与已签名 `.ltoc` 清单中的逐文件哈希一致（D13），不一致则拒绝导入。源码与画像不需要单独签名：自编结果与签名清单不符时丢弃，改为下载。
3. module 化的库须三件套全部相符（D7），不能只核对 `.olean`。
4. 由 server 按 fetch_policy 决定下载还是自编，worker 执行。没有索引的环境两个列表为空，一律下载基座包。

## D39 DAG 模块终审改为复核完整闭包（修订 D30）

冻结的重放工具拒绝文件中的任何 axiom，因此带封口公理的模块文件无法终审。不为此放宽内核工具，改为：

1. 每个模块终审时，由合成器把封口公理换成上游已复核的真实证明，对“该模块加全部上游”的完整闭包执行题面锁和双内核。封口集合恒为空，允许的公理仍只有三个标准公理。
2. 合成器不属可信部分，出错只能导致被拒。封口类型仍须与上游终审过的类型完全一致。
3. 根模块的终审就是整棵树的闭包复核，不另做一次。
4. 代价是上游会被重复检查，长链总耗时可能按平方增长。闭包超过中心复核上限（D28，256 MiB）时不签 passed，并给出明确原因。耗时须实测后写入 docs/DAG_L2.md。

## D40 中心得不出结论的证书不终结任务（补充 D32、D33）

来自 review-control-plane 的发现 O，lead 已对照 `central_review.rs` 与 `begin_verification` 确认：单个成员交一份让内核报缺常量或超时的证书，中心会反复重试同一文件，次数用尽后以 infra_fault 结束整个任务，而该成员不受任何影响。不会误签，但会让任务永久得不到验证。

1. 中心自身健康（两个内核池都能服务）时，同一份证书连续 2 次得不出结论，即按 `dispute_evidence` 处理：对该成员退避并计入故障率，任务交给其他成员，不终结。
2. 中心自身不健康时不计入该证书的次数，也不计成员故障，待恢复后重试。
3. 证书使中心进程崩溃的情形，次数仍须先落盘（D33 第 7 条）；次数用尽后同样走第 1 条，而不是直接终结任务。
4. 两名不同成员的证书都得不出结论，或到 D33 第 3 条的期限，才以签名的 infra_fault/environment 结束。残余：两名串通成员仍能使一个任务得不到验证。
5. 缺常量暂不当作“证书无效”永久排除，以免误伤基座配置有误时的诚实成员。

## D41 串通成员可使正确的证明被判失败

来自 review-control-plane，已有 store 层用例走通：两名不同成员各报一次 failed，任务即被签为 failed/proof_rejected，中心没有复核。这不影响 passed 的健全性，但会把正确的证明判为被拒；据审查方说明，上游对叶子任务不重试，合并时记 MERGE_FAILED，后果重于 infra_fault。

1. 目标规则：配置了中心可信节点且它能承接该任务时，成员报告的 failed 须由中心节点实跑确认后才签发。中心节点运行提交者代码同样要在沙箱内。
2. 没有配置中心节点时，维持两名不同成员一致才签 failed。这是已知的残余风险，部署时应配置至少一个中心节点。
3. 不采用“把阈值提高到 3”：只增加攻击成本，不能消除问题，还会拖慢真正失败的任务。
4. 同一规则适用于 .kproof 被拒（review-control-plane 后来指出）：两名成员各交一份写坏的 .kproof，两个内核都会拒绝，但这只说明所交文件有错，不说明原题的证明有错。中心节点能承接该任务时，第二份拒绝不签 failed，而是排除这两名成员，把任务只交给中心节点；没有中心节点时按第 2 条处理。
5. “能承接”由 `Scheduler::center_can_run` 判断。server 重启后，中心节点再次领单之前它返回 false，这段空档内仍按第 2 条处理。
6. 第 1、4 条是否已实现，以 docs/HANDOVER.md 的已知缺陷为准。

## D42 独立审查 O1、O2 的处理

来源：docs/REVIEW_FOUNDATION.md。

1. O2：题面锁的内存随表达式数增长，实测 58 MB 的文件峰值 996 MB。题面锁已冻结并审过，不为此改动；改为由上传入口限制 .kproof 大小，默认 64 MiB，可配置，绝对上限仍是 256 MiB。调高前须按“每 58 MB 约 1 GB，乘以同时审查数”预留 server 内存。
2. O1：信任根轮转没有接线，节点无法自动撤销泄露的签名密钥。它需要改协议并重新审查，收尾阶段不做，列为上线前必须解决。在此之前，密钥泄露只能人工替换各节点的信任根文件。
3. 因此 D28 所写的 256 MiB 只是绝对上限，不是默认值。

## D43 内存增速不再单独触发击杀

计划书第 72、628 行要求内存增速超过 2 GB/s 即杀。m2-kernel-pool 在 Windows 沙箱实测：中心编译真实题面 p11 时，Lean 加载 Mathlib 在 509 毫秒、1,199 MiB 处被这条规则杀掉；同一默认值下 p1 正常完成，峰值 3,067 MiB。因此它会误杀正常编译，而且时好时坏。

1. 默认不启用增速规则，改为可选项。边缘节点与中心编译都适用。
2. 防护不因此缺失：内存硬顶由 cgroup 或 JobObject 强制执行，增速规则只是让失控进程早一点被杀；写盘上限、超时和 Linux 的内存压力检查照旧。
3. 触到硬顶按 resource_limit 上报，走正常升档。增速规则则被调度归为“各档都会失败”，误杀的后果更重。
4. 计划书第 584 行的流程图本身要求“增速过快且压缩差”两个条件同时成立，单看增速并不充分。

## D44 O1 信任根自动轮转、O3 进程级内存预算、金丝雀检查器与公平性加固（dev 迭代）

在 `dev` 分支上闭环了 D42 第 2 条与两份审查报告中的多项核心工程缺口，未改动任何已冻结文件：

1. **O1 信任根轮转与防扣留**：
   - `pmev-cas` 新增共享的 `TrustRootLedger`（`crates/pmev-cas/src/packfile/ledger.rs`），提供原子落盘、拒跟符号链接、拒回退与跳号校验；`pmev-server` 的 `PackIndex` 与 `pmev-worker` 的 `LeanEngine` 统一复用该账本，避免双份实现漂移。
   - 边缘心跳协议向后兼容扩展 `HeartbeatRequest.trust_root_version` 与 `HeartbeatResponse.{min_trust_root_version, trust_root_base_url}`，严格校验 URL 禁止携带 `?query` 与 `#fragment`。
   - 中心要求更高版本时，worker 通过 `HttpFetcher::rotate_ledger`（单次有界 64 步，支持关机即时取消，且 I/O 在锁外执行不阻塞正在进行的取包）逐版本验签推进；若文档缺失、被扣留或验签失败，worker fail-closed 暂停领单直到达到中心要求版本。
2. **O3 / O4.4 进程级并发内存预算与父 cgroup**：
   - `pmev-sandbox` 新增进程级 `process_memory_budget()` 与 RAII `MemoryBudget`，统一协调沙箱、中心编译与金丝雀检查器的并发内存上限；Linux 侧补齐 `pmev-jobs` 父 cgroup（`memory.max = 总内存 / 2`）并修复已在 `pmev-supervisor` 时的残留 job 清理。
3. **金丝雀真实检查器接入（`CenterCanaryChecker`）**：
   - `pmev-server` 新增 `CenterCanaryChecker` 并经 `CanaryDesk::attach` 随中心环境动态挂载（指标 `pmev_canary_checker_attached` 置为 1）。
   - 为避免把环境、导入或资源错误误判为“必败金丝雀”进而错误隔离诚实节点，`CenterCanaryChecker` 在含 `required_modules`、守卫报错、非 `Exited(1)`、导入失败或资源/内部限制触发时一律返回 `Inconclusive`；通过路径亦要求存在自检标记且无 `sorry` 告警。
4. **中心复核成员公平性（控制面审查 Finding P）**：
   - `central_review` 对每个环境按 `member_id` 轮询调度，在多线程且多成员等待时施加单成员并发上限，同时为单成员单轮队列设置合理上界，防止单成员慢证书饿死其他成员，也不因前置不可审项（如 `lean4:dag-module`）阻塞同成员后续有效叶子任务。
5. **DAG-L2 D39 存储/调度门禁与 D38 策略 B 模块索引**：
   - `Store::complete` 拒绝 `lean4:dag-module` 并拒绝普通路径对 `lean4:dag-l2` 签 `Passed`；新增幂等 `Store::conclude_dag_module` 与受控 `Store::complete_dag_passed`；`job_status` 与 `lane_stats` 向 Host 隐藏 `lean4:dag-module`（D30）；`dag_l2` 要求 `Certificate.assumed` 为空并支持根闭包直接结案。
   - `pmev-store/src/module_repo.rs` 补齐对照已签名 `.ltoc` 清单逐文件哈希校验的模块索引批量导入与查询接口（D38 存储层完成，server `fetch_policy` 接线留待后续）。
   - 运维工具补齐 `xtask gen-config`（生成/合并 `environments.json` 与 `central.json`）及 Windows PowerShell 5.1 家用节点安装脚本 `deploy/scripts/install_home_worker.ps1`。

## D45 策略 B 离线索引与规划接线、D37 可选 P2P 双端接入与 DAG-L2 中心驱动（dev Wave 3 迭代）

在 `dev` 分支继续推进三大剩余架构模块，并经独立红队安全审查（1 Critical / 5 High / 7 Medium / 5 Low）全项闭环修复，所有已冻结文件继续保持字节不变：

1. **D38 策略 B 离线模块索引器与 `fetch_policy` 规划接线**：
   - 新增离线工具 `xtask index-modules`（`xtask/src/index_modules.rs`，零内部 crate 依赖以维持 `check-layers`，Unix 文件读写加 `O_NOFOLLOW | O_NONBLOCK`）：对照 `--trust-root` 验证已签名 `.ltoc` 清单（Ed25519 多签门限、保留命名空间、D7 侧车布局与页对齐不重叠约束），解析 `.lean` 源码 `import` 边与离线编译画像 TSV，原子产出 `pmev-module-index-v1` JSON 索引。
   - `pmev-server` 新增 `edge_api::strategy_b`（`ModuleIndexCatalog`、`plan_dependencies`、`import_index_into_store`）并接入 `EdgeEnvironment.extension_packs`、`PackIndex::refresh` 与 `edge_api/assign.rs` 派发链路；调度层 `scheduling::worker_has_key` 统一按 `module_key` 与整包 `bao_root` 识别命中。
   - **D20 / D38 安全门控**：生产 `edge_api.rs` 默认置 `PlanRequest.allow_source_compile = false`，在 worker 侧 D20 编译前重定位注入与 D38 §2/§3 三件套完备性及单模块超阈值自动回落打包尚未接线前，社区扩展模块一律只走预编译包下发，不向边缘下发未验证完整性的 `SourceModule` 编译指令；若任一基座包清单尚未加载完成，返回 `StrategyBError::ManifestsPending` 并走临时延后而非永久弃单；工具链内建命名空间（`Init`、`Std`、`Lean`、`Lake`）跳过社区闭包解析。
   - `PackIndex::refresh` 在观测到信任根版本号推进（`poll_trust_root() > 0`）时立即清空已验清单缓存 `known`，强制按新信任根重验（防止被吊销密钥签发的旧清单滞留内存）。
2. **D37 可选 P2P 双端接线与反抓取/反 SSRF 加固**：
   - `pmev-contract` 扩展 `P2pStatus.listen_port: Option<u16>` 与 `PackRef.p2p_peers: Vec<P2pPeer>`，共享 `is_public_unicast_ip(IpAddr)` 校验函数，并要求 `upload_limit_kbps > 0 || listen_port.is_none()`。
   - `pmev-server` 新增 `edge_api::p2p_directory::P2pDirectory`：仅在内存维护已主动开启 P2P 节点的地址，禁止任何日志/`Debug` 输出打印 IP；按 D37 §4 仅在真实 `ClaimAssignment` 中下发 `p2p_peers`（移除心跳路径下发，消除免领单抓取全网节点 IP 的风险）；对端选择改为按 `SHA-256(requester, pack_bao_root, 5 分钟时间桶)` 确定性选 peer，防止短时间重复领单枚举全部节点；严格校验 `PublicV4`/`PublicV6` 与连接 IP 族匹配并拒绝 `Symmetric` NAT 做源；金丝雀 `FalsePass` 或节点进入 `Quarantined` 时立即移出目录，且由独立 60 秒后台任务定时清理过期内存 IP。
   - `pmev-worker` 新增可选 Cargo feature `p2p`（默认关闭，零 `iroh` 依赖；开启 feature 后仍受本机 `p2p.enabled` 默认 `false` 约束，中心不可远程开启）：复用 `pmev-cas::p2p_swarm::Swarm`，下载仅连 `is_public_unicast_ip` 对端（防服务端下发内网/回环 IP 造成 SSRF），失败透明回落 HTTPS；`keep_packs` 仅在 `upload_limit_kbps > 0` 主动做种时保留 `.lcas`；`LeanEngine` 在取包后重新读取最新信任根快照，`p2p::RefreshState` 记录 `max_seen_version` 拒绝旧版本快照回覆盖（防止 O1 吊销竞态）。
3. **D30 / D39 DAG-L2 中心封口编译、全闭包复核器与崩溃安全自动驱动**：
   - `pmev-server` 新增 `dag_driver.rs`：`SandboxDagCompiler`（命名模块按 `-R <src> <src>/<rel_base>.lean` 编译并以真实模块名导出 `.kproof`，避免多定义模块在 `_private._stdin.0.*` 名称碰撞；`CompileError::Shutdown` 与可重试 `Inconclusive` 与决定性拒绝严格分流）、`ArbiterDagClosureReviewer`（接入 `dag_closure::{assemble, merge}`、`Frozen::from_kproofs` 仅读中心原始定义 `.kproof`、强制 256 MiB 闭包上限与双内核空 `assumed` 标准公理核验）、以及崩溃安全的 `DagDriver`（写盘顺序严格遵循 `artifacts -> seal -> save_dag -> conclude_dag_module`，支持 D29 首模块启动计时、基于 `Store::open_dags_after` 的游标分页防 64+ 在途 DAG 饿死，并由 `signer.persist` 落盘收据侧车文件）。
   - **D33 / D40 / D41 防伪造与防单节点 DoS 加固**：`DagDriver` 对 `lean4:dag-module` 提交的 `.kproof` 先执行 `store.begin_verification` 计数；区分中心权威源码守卫拒绝（`SourceGuardRejected`，可直接判拒）与边缘证书双内核拒绝/非法证书/超 256 MiB/无结论（`Rejected`、`InvalidCertificate`、`ResourceLimit`、`Inconclusive`）——单名不可信成员提交伪造或膨胀 `.kproof` 绝不终结整棵 DAG，而是按 `reject_evidence` / `dispute_evidence` 排除或退避并重排给其他成员；须由中心成员或第二名不同成员独立确认（且配置中心可运行机器时经 `reject_evidence_for_center` 交中心节点终裁）。
   - `edge_api/settle.rs` 的 `Settler` 明确跳过 `lean4:dag-module`，确保内部模块作业绝不由通用结算器签发收据。DAG 通道整体仍保持默认关闭（`app.rs` 启用入口与 `assign.rs` 的 `DispatchBundle` 下发接线留待真实多模块联调阶段收口）。

## D46 官方内核单内核模式与可插拔第二内核（修订 D18）

按用户明确决定（路线 A）：由于固定版 `sieve`（`07954486`）存在已知的 `issue446` 缺口而上游新版暂拒加载完整 Mathlib v4.36.0（D15、D18），同时 `leck` v0.5.7 尚不读取 `.kproof` 文件（D16），系统支持**先不上 `sieve`，以官方 Lean 4.36.0 `kproof-replay` 作为唯一必选内核运行**，并将第二独立内核保留为可插拔可选组件（后续无论 `sieve` 修复 Mathlib 4.36.0 加载，还是接入支持 `.kproof` 的 `leck` 适配器，均可无感挂载）：

1. **不可绕过的必选门禁不变**：正式任务签发 `Passed` 仍强制要求**文本守卫（`guard_v2`）+ 中心沙箱题面编译（`CenterCompiler`）+ 题面锁（`statement_lock::Frozen`，冻结）+ 官方 Lean 4.36.0 内核逐声明重放（`ReplayPool` / `kproof-replay`，含启动前 7 项反例自检与 `ALLOWED_AXIOMS` 校验）**，针对完全同一份锁定字节；`central.json` 不允许省略 `lean`、`native`、`exporter`、`library`、`replay` 或 `preload` 中的任意一项。
2. **第二内核按配置可选**：`central.json` 中 `sieve` 字段改为可选（省略或 `null` 即进入官方单内核模式；`xtask gen-config central` 同步将 `--sieve` 设为可选）。
   - 配置了 `sieve` 时，`FinalReviewer`、`CentralReview` 与 `ArbiterDagClosureReviewer` 保持原有双内核规则（D18/D22/D25 全部不变，任一方分歧即保存样本告警、不签 `Passed`）。
   - 未配置 `sieve` 时，中心不启动 `KernelPool`（省去约 8–10 GiB Mathlib 常驻内存），并在启动日志打印显式告警提示运行于 D46 官方单内核模式；官方内核的 `ProofRejected`/`NotAllowed` 拒绝仍维持 D33/D41 双成员/中心节点确认约束，不得因单名不可信成员提交而误签 `proof_rejected`。
3. **D34 风险约束与缓解**：在单内核模式下失去异构第二内核的纵深防御，官方 Lean 4.36.0 C++ 侧跨请求全局缓存尚未审计（D34）仍是已知风险。作为工程缓解，`CentralEnvironment::check` 将 `resources.proofs_per_process` 硬限在 `1..=10_000`（默认 `100`，正式切流前可按吞吐下调并配多进程轮换重启），确保每个 `kproof-replay` 进程定期销毁重建并重跑 7 项反例自检。

## D47 官方 Lean 4.36.0 C++ 内核跨请求全局状态审计闭环（结案 D34）

已完成对官方 Lean `v4.36.0`（commit `611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9`）全部 34 个 `src/kernel/*.{h,cpp}` 文件及可达 `src/runtime/`、`src/util/`、`src/library/`、`src/Lean/{Environment,Declaration}.lean` 与冻结 `tools/kproof-export/Replay.lean` 的源码级审计，完整报告见 [KERNEL_CPP_AUDIT.md](KERNEL_CPP_AUDIT.md)：

1. **健全性结论（SOUNDNESS CLEAR，0 项 `CONCERN_SOUNDNESS`）**：
   - `Replay.lean` 通过 `SMap` 双阶段 CoW（`stage₁ = false`）叠加 `IO.asTask .dedicated`（触发 `lean_mark_mt`）实现双层不可变隔离，单次请求的 `addDeclCore` 永不回写跨请求共享的基座 `Environment`；
   - 每次请求经 `task_manager::spawn_dedicated_worker` 创建并销毁独立 OS 线程，线程局部状态（`g_max_rec_depth`、`g_heartbeat` 等）不跨请求残留；
   - `type_checker::state`（`whnf_core`/`infer`/`is_def_eq` 指针缓存与 `local_ctx`，且已移除 `equiv_manager`）均为栈上 RAII 作用域对象，调用结束即销毁，无跨请求 ABA 或缓存投毒面。
2. **可用性/反误拒修复（Finding A 与验收加固 H1）**：
   - 审计发现官方内核的 `deepRecursion` 与 `Nat.{pow,shiftLeft}`/`LEAN_NAT_MAX_SIZE` 上限异常会被冻结的 `Replay.lean` 归为 `kind: "invalid"`。在不改动冻结文件的前提下，`crates/pmev-arbiter/src/official_replay.rs` 对这 5 类精确限制后缀重分类为 `Reply::Error(NotChecked)` 并触发 `Health::Spent` 进程轮换，避免把资源限额误签为 `ProofRejected`；
   - 同步加入验收审查 H1 反伪造约束：凡被 `Replay.lean` 4000 字符截断或前缀含 `(kernel)` 的错误一律不触发重分类，防止恶意声明名借截断伪造限制后缀消耗常驻进程或绕过 `MAX_INVALID_CERTIFICATES`。
3. **保留周期轮换策略**：`src/util/name.cpp` 全局名称驻留池与进程堆碎片仍随请求数单调增长，因此维持 D46 的 `resources.proofs_per_process` 硬限（`1..=10_000`，默认 `100`）作为内存卫生与纵深防御；D34 正式结案，D46 官方单内核模式不再存在代码层健全性上线阻塞。

## D48　家用机预算与 8 GiB 小型 T1

西邮隔离实测中，容器外的 `/proc/meminfo` 把 8 GiB 和 16 GiB 节点都报成了 251 GiB。Linux 改为逐级检查当前服务与可见祖先的 cgroup v2 限制，并在领单、预留和新建沙箱时复核。各层用量包含下级，按最紧的一层取值。可回收的干净文件缓存与匿名内存分别处理，`memory.high` 按当前余量严格约束。总预留仍受可用内存的 60%、总内存的 50% 以及用户配置共同约束。

- 只有名为 `pmev-worker.service` 且上限等于有效主机内存一半（考虑页对齐）的打包服务才按已折半的服务处理。保留服务自身的硬顶，再为守护进程留至少 256 MiB。其他自定义服务上限作为普通祖先限制处理。无须解除 `MemoryMax=50%`。
- 保留既有档位编号。有效内存 7 GiB 起可加入 T1，容纳 8 GiB 机器的系统保留量。Linux 有效内存不超过 8 GiB 时，未指定上限的 worker 默认最多提供 2,816 MiB。实际预算可更低。4 核单槽默认给 Lean 2 个线程，显式多槽共享同一份预算。
- 独立 L1 或草稿的小叶子在源码小于 256 KiB、显式允许清单及实际导入均通过窄导入检查时按 2,048 MiB 估算。整库、战术总入口、未确认的导入及大叶子按 3,072 MiB 估算。估算仅参与派单。含依赖计划、指定目标模块或 glue 的请求沿用原规则。没有大节点的池可能等不到可接整库的 worker。
- 手动放宽到 4 GiB 的压力对照出现重复换入。两台 8 GiB 节点在同一次预热中分别累计读约 45 和 48 GiB，最终超时。中心指定的 16 GiB 工作进程接手后通过。不能把整库的 180 秒超时当作数学拒绝或 OOM。正式任务仍由独立中心复核签名。
- 只在 Linux 的受限 Lean 进程中调整 `-M`。对 [2,048, 16,384) MiB 的 OS 预算额外容纳至多 8,192 MiB 文件映射，调整后最大 16,384 MiB。主机预算、进程预留、任务 cgroup、交换与压力熔断规则独立生效。依据为 Lean 4.36.0 的 [Linux RSS 统计](https://github.com/leanprover/lean4/blob/611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9/src/runtime/memory.cpp#L71-L144) 和 [模块文件映射](https://github.com/leanprover/lean4/blob/611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9/src/library/module.cpp#L465-L501)。中心题面与导入头缓存键同时包含原始 OS 预算和实际 Lean 参数，避免调整后参数相同的不同硬顶误用缓存。

## D49　小额度租约不足与大叶子时间预算

补充 D33、D35。T1 的 16 GiB 机器允许约 1/8 的系统保留，因而使用 7,168 MiB 作为足额 T1 租约的分界。较小租约上耗尽内存不足以判定整个档位无法执行，机器标称档位也不能证明这次租到了多少内存。

1. 保留单份边缘报告的软偏好和成员排除。中心报告或两名独立成员的可信证据可以提高硬要求。取本次及支持本次决定的租约共同证明的额度，低于分界时只将报价下限提至该额度的下一 MiB，不以自报峰值决定新下限。大于等于分界时沿用档位规则。存储层以实际发出的租约、成员身份和已记录的升档事件再校验。OOM 不增加权威尝试数。
2. 允许每个 lane 用 `PM_VERIFY_LARGE_LEAF_TIMEOUT_SECS` 对普通、独立且源码至少 256 KiB 的正式 L1 叶子显式配置 180–1,200 秒。默认 180 秒。原有总运行预算、任务截止时间、重试与公平性仍有效。此次大文件对照采用 1,200 秒，未修改生产配置。

## D50　底座复用与流式凭证

沿用上游 0.2.0 的只读底座和 KPZ2 线格式。冷启动按底座键合并构建，取消一个候选不会取消其他等待者。缓存命中复查信任版本、已验签清单摘要和显式模块成员关系。Linux 额外比对目录、条目数、CAS 代际及工作区硬链接元数据，变动时重建。复查文件身份不能替代下载时的签名与 bao 校验，也不提供对恶意本机管理员的防护。派单前额外的元数据读取有可测成本。

- 下载范围和解包写入分别由进程级预算限制。常规并发上限各为 4，过大的范围和单件独占各自预算。编译依赖逐件解码，CAS 写入、导出器摘要和终审复查采用分段读取。中心仍有需要保留一份完整凭证的路径。
- worker 边读边计算原文 SHA-256、按协商编码。KPZ2 仍按块写列，保留每段 8 MiB 上限。需要回退编码时重新读取并对照原文摘要。编码后不超过 16 MiB 走直传，超过时改用匿名临时文件和可复用的 8 MiB 分块缓冲。identity 已知超限时从首字节写入文件，压缩模式先在内存中保留前缀，越界后转写。临时文件和页缓存仍会占用磁盘或 cgroup 预算。回环明文链路沿用 identity 优先策略。
- 传输分块、独立叶子并行、DAG 与 Quorum-DAS 分属不同机制。前两者的实测不能用来声称已验收跨网段仲裁或抽样。

## D51　调度环批量变更

每个节点注册时向可用档位追加原来的 64 个虚拟点，并记录待排序的档位。在该档下一次实际遍历前按原比较器排序。批量过期时先更新节点、摘要和槽位记账，再一次性稳定过滤各环，之后才能复用节点下标。这样在突发心跳期间不需要每新增一台机器就重排整环，首次派单承担本批排序。回归测试逐档核对批量注册、过期、复用下标前后的完整环序及派单结果。

调度计划按本轮候选节点生成任务类别和环境的位掩码。任一掩码为零时，所有节点都不可能通过 `Node::allowed`。直接返回 `NoCapacity`，跳过高档位试探、遍历一致性哈希环和全节点兜底扫描。原队列顺序、紧急任务计数、候选选择和最终数据库校验保持不变。

## D52　家用机与中心的内核开销

沿用 D46，不改变验收条件。常规家用 worker 负责边缘编译和导出，独立的官方复核仍在中心。配置 Sieve 后，中心还须获得其对同一份锁定凭证的接受证据。不能根据纯复核的速度比将它改成唯一签发依据，也不能把未裁决改成证明拒绝或静默回退。

2026-12-27 西邮 Linux [配对实测](HOME_BENCHMARKS.md#sieve-与官方的配对对照) 中，Sieve 在常驻后能更快复核多份大凭证，但加载 Mathlib 占用较多匿名内存，而且对 `x62` 返回了未裁决。独立 4 GiB 限额下，它在加载时触发 OOM。同一环境的官方进程可以共享映射，独占库文件后又会出现大量文件页重读。小节点保持窄导入优先，常规配置不增加额外常驻内核。以上证据只适用于本次二进制与样本，不能由此确认历史固定版以外的兼容性。

在签发路径上 [345 对凭证](HOME_BENCHMARKS.md#中心正式验收) 的长度和摘要全部匹配。额外启用 Sieve 后，4 节点和 8 节点常规吞吐的变动均不及 1%，每份中心 CPU 秒增加约 67% 至 73%，中心匿名峰值多用 4.71 至 4.84 GiB。额外复核的价值要按交叉检查需求衡量。

## D53 私有 R2 按租约发放下载链接，小型凭证可经专用对象回传

计划书第 4 至 6 章给出了包 URL 和 ≤16 MiB 的直接回传。试点桶关闭公共读取，无法把长期固定的可读 URL 同时写进所有环境文件。中心保留规范路径，只为本次分配涉及的私有包签发限时 GET。私有包不进入心跳预热和 P2P 广播，具有同一 Bao 根的缓存也不得通过 P2P 发布。授权允许参与节点读取并保留相应依赖，不能撤销已经取得的副本。

小型证明有一条可协商的附加路径。worker 只向本机配置的账户源 PUT。中心将票据绑定到身份、租约、编码、长度和摘要，自行确定对象名，再从同一源回读，逐字节核验后复用原解码、凭证库和提交队列。即使 PUT 已成功，仍须通过中心独立复核。每个租约复用单一暂存键，过期清理由独立的桶生命周期规则负责。完成请求的幂等性由原提交记录保证，临时链接不会存入任务表。凭据与票据密钥相互独立。

两项传输可分别关闭。老节点及未协商直传的节点沿用原协议。编码后大于 16 MiB 的凭证继续使用 D36 的分块路径。没有放开 D28 的投票签发限制，也没有改动 Host 或下游内核。证据见 `edge_api/r2.rs`、`r2_worker_chain.rs` 和 [试点手册](PRIVATE_R2.md)。

计划书第 5.1 节的公开缓存头适用于公开分发。私有快照不设置 `Cache-Control: public`。独立发布工具先离线验签和解包，按新快照名使用 [R2 条件写入](https://developers.cloudflare.com/r2/api/s3/api/) 创建缺失对象，逐项读回核对。任何冲突都停止发布，验收完成前保持原环境配置。详见 [基座发布手册](PUBLISH_R2_PACKS.md)。

## D54 租约获胜后才允许写回执，已核验题面锁仅作计算复用

曾经读到的待结算页面在另一台机器提交成功后仍可能被执行。回归用例 `a_stale_settler_page_cannot_replace_the_winning_receipt` 在修复前复现了旧页面覆盖回执侧车的问题。现在由 SQLite 写事务核对当前获胜租约与状态。对凭证复核还要核对 worker 和凭证摘要，只有通过检查才能写侧车。崩溃后的原有恢复路径继续生效。文件写入与 SQLite 提交仍是两个操作，依赖恢复逻辑处理进程中断。

中心按复核器缓存已通过独立重放的题面锁定输入。缓存键包含题面、目标类型、项目与工作版本、环境、策略、提交证明及中心证明的摘要等，工具链随复核器实例固定。每个实例最多 128 项、16 MiB，单项超过 2 MiB 不缓存。每个新任务仍须由官方重放器与已配置的第二内核重新核验，再绑定本次租约签发回执。没有缓存通过结论或签名。

## D55 金丝雀库存与节点可派单性分别观测

试点的草稿通道能够持续运行而正式金丝雀仍为零。只有同通道、能力和环境下可作为基准的已签名正式通过结果才能供 D44 复核生成变体。草稿不供样本，也不消耗正式库存。并发派发只保留合格节点能实际领取的样本，并保留内存档位和提交者排除条件。

新增 `pmev_canary_stock_status` 给出当前补库原因，详见 [运行快照](EDGE_HEALTH.md)。该指标不能替代现场检查。在缺少真实试点数据时，不把本地复现归因为生产故障，也不通过降低信誉门槛让节点显示在线。

## D56 混合版本试点的私有包分配与 Host 兼容

0.2.1 和 0.3.0 可以读取包 URL，却没有 0.4.0 的私有根标记与 P2P 隔离规则。给旧节点下发私有链接会超出 D53 的分享范围。0.4.0 在 `/edge/v2/claim` 请求中增加可选能力头。只要环境可能用到私有包，就在申请租约前筛掉不支持它的节点。扩展包在 Strategy B 规划时才确定，因此筛选以环境为单位。公开环境仍接纳旧节点。上传能力独立协商，未启用时使用原有 multipart 或分块回传。保持 Host 的三个接口和 Edge v2 JSON 格式不变。

0.3.0 以批次并行解包。批次未满时遇到授权过期，保存完整落在已通过 Bao 校验区间内的文件，丢弃不完整的帧，保留原始传输错误供下次领单处理。部分下载文件被替换仍返回 `HashMismatch`，链接等不合法布局返回 `UnsafeLayout`。

Host 4.3.1 在隔离回调中校验回环连接，并把 `member_id` 传给账户服务。PMEV 已发送该字段，测试夹具需要匹配新签名。已使用实际 Host 路由复测拒绝后重试。跨机试点保持隔离通知暂缓，不能用普通反向代理代替直连回环。没有向线上成员发出测试降权请求。

## D57 小题验收与真实存储的试点边界

首轮采用现有 L1 请求。操作者锁定题面和顺序，把声明的前置引理源码纳入子题摘要。脚本仅在验签通过后提交下游。局部修订时，按旧编号和当前闭包重建请求，若与中心旧记录完全一致且通过验签才可复用。不同内容必须使用新编号。调用方只需要现有入队和状态接口。原生 DAG、成员领取与站内合并仍按 [BSD 路线图](BSD_COMMUNITY_ROADMAP.md) 推进。

真实混跑试点仅为已配置的节点开启 R2 凭证上传，保留原公开包。私有扩展包的下载、冷缓存与故障接管用独立环境和测试签名根，临时身份只在回环测试服务中有效。未修改真实成员权限。服务的凭据文件实际出现 `0440`，故在服务私有运行目录内按 `0400` 安装临时文件。上线检查增加两个 Caddy POST 路由的独立探测，操作见[私有 R2 手册](PRIVATE_R2.md)。

单成员的一次失败按 D41 保持待复核。没有其他成员时，普通正式作业不会因 25 分钟运行预算届满就把单票签成拒绝。触及整个任务的放弃期限时按 D33 处理。负例回归应在双成员隔离环境运行，保留原有的失败确认条件。账号授权和信誉晋级互相独立，不通过重发作业或手工修改信誉来晋级。

## D58 签名包的部署测试逐模块执行 leanchecker

在 WSL2、Lean 4.36.0 上，部署测试曾因 `leanchecker A L Z` 收到 SIGSEGV。该夹具中 A 导入 Z。原始文件和重定位文件的联合导入、解题及输出对比均正常。固定同一组文件复测，每组至多执行 10 次、遇到两次崩溃即停。未重定位组 10 次中 2 次崩溃，重定位组 5 次中 2 次崩溃。不能用这些样本估计生产故障率。

Lean 随附的 `LeanChecker.lean` 在普通多目标模式下为各个模块创建 `IO.asTask`，没有查明进程崩溃的具体根因。把 A、L、Z 分给独立进程后，原始组 12/12、重定位组 12/12 返回成功。部署用例继续检查签名、侧车、解包前后文件一致性和联合导入，再逐一检查全部模块，任一进程异常都会使测试失败。此处只改变测试调用方式，不修改 Lean 或线上官方内核的验证路径。D7 的缺失侧车检查仍然适用。

## D59 限制 Linux 和 WSL2 的崩溃转储

D58 的测试机使用 `|/wsl-capture-crash %t %E %p %s`。一份 `leanchecker` 转储约 6.24 GiB，写在 Windows 用户临时目录中。PMEV 在任务退出时释放工作区，重启时清除遗留的作业目录，这两步都不管理宿主机收集的转储。此次未发现社区提交触发这些大文件的证据。

[Linux core(5)](https://man7.org/linux/man-pages/man5/core.5.html) 说明管道收集会忽略通常的 `RLIMIT_CORE` 大小限制。[WSL 6.6 内核](https://github.com/microsoft/WSL2-Linux-Kernel/blob/linux-msft-wsl-6.6.y/fs/coredump.c#L625-L685) 对恰好 **1 字节** 有跳过管道的特殊处理，该值也小于普通 ELF 转储的最小尺寸。`ulimit -c 1` 使用块单位，不能代替字节值。`PR_SET_DUMPABLE` 在普通程序执行 `exec` 时可能重置。

- 用户服务、命令行 `start` 和 `benchmark`、独立 Linux 沙箱分别设置保护。软硬上限都设为 1 字节，沙箱允许查询上限，拒绝任务通过 `prlimit64` 改写 `RLIMIT_CORE`。其他资源的调用规则保持不变。
- seccomp 比较资源编号的低 32 位。glibc 的资源常量为无符号整数，musl 中为有符号整数。`libc` 0.2.192 在 musl 目标上还缺少 `CLONE_INTO_CGROUP`，按 Linux 的 `<linux/sched.h>` 取 `0x200000000`，继续在创建进程时将它放进任务 cgroup。
- `coredump_filter=0x0` 过滤内存页。如果继承的硬上限已是零，保留零并要求成功设置过滤，否则在执行任务前报错。此时收集器仍可能写入转储头。现有签名版见[用户服务补丁](PILOT_ACCOUNT.md#linux-和-wsl2-的崩溃转储)。
- 沙箱外的打包测试和 `guard_v2` 真实 Lean 测试在 Linux 上用 Python 3 子进程设置保护后原地执行目标程序。退出信号和失败状态仍会传回测试。手工复现可用 `python3 -I -S deploy/scripts/without_core.py /path/to/leanchecker A`，一次一个模块。
- 不改全局 `core_pattern`、Windows 错误报告或其他程序的转储策略。保留 D58 逐模块回放和原有验收规则。此措施限制崩溃的磁盘影响，Lean 自身的崩溃原因仍待上游排查。

## D60 多槽报价与租约内存一致（#29）

此前只有 T1 拆分额度，32、64、128 GiB 四槽节点首份轻任务分别预留 16、32、64 GiB。中心在生成执行规格之前就已把报价写入租约，事后缩小执行规格会让调度、资源报告和实际沙箱的上限不一致。

- 在蓝图 §4.2 的领单请求上增加可选 HTTP 头 `X-PMEV-Memory-Class`。分槽时用 `split`，排空后的整额探测用 `whole`。中心在选单前过滤，继续按原有 `free_ram_mb` 规则回填 cap。无此头时两类都可接。严格 JSON、租约记账、单长轮询与资源失败退避均保持原样。
- 分槽只接未升档且估计不超过 3,072 MiB 的普通 L1 与草稿。按守卫识别的实际整包 `import Mathlib` 将初始估计从 3,072 调到重任务默认的 4,096 MiB，单个子模块和仅在许可清单中出现的 Mathlib 不触发此规则。同机计划的显式内存请求作为估计下限。整额探测只等一秒，避免只有轻任务时长期空转。
- CPU 按启动时可见并行度和 Linux cgroup v2 配额共同限制。保留显式单任务线程设置，先限制单任务至可用线程数，再限制执行槽数。容量原因和迁移示例见 [worker 配置](worker/README.md#从旧-verifier-迁移槽位和线程)。

### 家用机离线体检（补充蓝图第 3 章的命令行清单）

`loop_runner.rs` 在中心回应后才尝试写入状态，后续失败可能留着上次记录。`main.rs` 的升级回退也依赖该记录。为区分联系、能力和接单限制，增加独立的 `diagnose` 命令。保留旧状态格式、心跳、授权、升级、自检及派单逻辑。只对完整、近期且相互一致的本机记录报告当时的余量，不据此推断个人贡献。显式指定配置时不沿用默认状态。

启动探测和跑分可能创建目录、更改权限或运行工具。体检不调用这些流程。Windows 的本地文件和磁盘查询需要按父目录句柄逐级打开，因此沿用沙箱 crate 作为系统调用封装层，仅为已用的 `windows-sys` 启用 WDK 绑定。Linux 使用现有 `rustix` 固定文件句柄，拒绝链接和跨挂载路径。无法核实时保留未知，不回退到普通路径重开。详见 [体检边界](worker/diagnose.md)。

## D61 DAG 独立监听、源码重编与具名题面锁（补充 D30、D39、D46）

计划书第 6 章设想发送公共签名 `.olean`。当前没有跨机器字节兼容性结论，选择下发中心批准的定义源码、封口源码和公共产物摘要。Worker 在沙箱按拓扑顺序重编比对，额外侧车一律拒绝。中心保留原始定义和证明做完整闭包核验。未结作业同时绑定基座包版本，旧租约不能跨版本重解释。

真实联调发现文件和标准输入生成的私有声明前缀不同。中心和 Worker 统一使用清单里的完整模块名，冻结题面按精确私有名称匹配。拒绝通过后缀、证书自报模块名或重试另一种名称完成匹配。常规单定理守卫与题面锁入口不变。见 [DAG 接线和实测](DAG_L2.md)。

## D62　容量统计以同一快照去重并显式标记未知数据

Issue #30 的容量字段继续通过可选的心跳头协商，避免向 `deny_unknown_fields` 的旧 Edge v2 JSON 增加字段。没有扩展头或容量租约过期时，中心保留独立的 CPU 与待审证书安全上限，但 `/v1/stats` 不把未知容量伪装成零或一个空闲槽。

中心根据 Worker 报告的 `effective_slots`、`available_slots`、活动租约和本地安全上限计算可接槽位。Worker 详情按 `worker_id` 去重，`effective_kinds` 是能力集合，当前 `capability` 和 `environment_id` 仍表示所属 lane。存储层的 `total_slots` 只表示已经被真实租约占用的槽位，空闲容量由协商报告补足。这样同一节点跨 lane 切换时不会因为两个 lane 各自添加一个空闲槽而放大池容量。

`/v1/stats` 增加完整 lane 队列摘要、行数与字节裁剪的返回数量和原因，以及 `historical_counters: "uncollected"`。这些字段是向后兼容的附加字段，既有 Host 字段和 `jobs_reported` 保留。

## D63　中心 drain 门禁、全 lane 队列和跨 lane 槽位快照

中心在金丝雀误报通过或数据库确认隔离时设置排空标记。仅凭节点自报的 `ok` 无法解除排空。此前 `Store::release_quarantine` 将节点恢复到观察期后，内存标记仍留存。现在下一次心跳查到节点已解除隔离时，中心在同一把锁内先解除排空，再写入新报告或清除旧版节点的历史报告。数据库查询期间不持锁。若查询期间中心发出了新的排空指令，旧查询结果不能解除它。节点恢复后仍须遵守观察期规则。

`/v1/stats` 的顶层队列字段与同一份全 lane `lanes[]` 快照求和。`capacity_partial` 检查全池所有就绪节点的报告是否缺失或过期。Worker 明细仍保留 lane 归属，pool-wide `busy_slots` 使用每个 worker 跨所有 lane 的活动租约去重汇总。空闲槽位由同一 worker 容量报告扣除全量活动租约后计算，避免跨 lane 运行时低估或重复计算槽位。

## D64 资源退避与中心同库退版

`v0.4.0` 和 `79759e6` 检查 SQLite 的 `application_id` 和 `user_version`，拒绝高于 7 的版本。两版写租约都显式列出列名。#28 的 008 只新增可空的资源指纹和部分索引，却把版本升到了 8。即使关闭跨请求退避，开库仍会触发迁移。

- 将退避所需的列和索引作为第 7 版的兼容扩展。领取、指纹落库和结算继续使用同一 WAL 库，读端在同一快照内核对作业和租约。另设侧库会引入跨库提交及备份一致性问题。旧中心写入的租约缺少指纹，不能充当超限证据。
- 扩展采用独立名称，避免退回带原始 008 的开发版时重复建列、建索引。新版打开第 8 版库时检查原列和部分索引，在一个事务内迁移指纹、切换索引并恢复版本 7。若中途回退到原始 008 开发版，该版只能识别自己的指纹。重新升级时修复版合并两批租约指纹。此路径需要重写租约表，运维应为 WAL 和迁移预留磁盘空间。
- 保留版本号 8 给原始 008。无法识别的第 8 版库及更高版本均拒绝打开。不得手工调低版本或用旧快照覆盖升级后已提交的作业、复核票和回执。

## D65 边缘领单的等待时间、公平份额与高档内存预留（PR-S4）

蓝图 §4.2 的 CHBL 决定任务交给哪台机器。现有中心按 lane 分页，可能在第一页用完全部报价。现在把首屏和轮转窗口合并后按报价档位排序，再由 CHBL 在同档内选择节点。保留紧急任务连续七单后让普通任务先试一次的规则、升档等待和金丝雀替换。每个请求每轮最多派一次，具名领取仍由 SQLite 写事务复查。

- 每秒等待加 10 分。首次排队用 `created_at_ms`，被 003 明确移到队尾的超时重试从 `queue_at_ms` 重新等待。未满 600 秒时，原优先级每级加 10 分，同档加 800 分，低一档加 400 分。满 600 秒后同一紧急类别内按等待起点和队列次序优先，避免封顶后持续被新到达的同档任务超越。
- 公平份额加分为 `2000 / (1 + 活动租约数 + 衰减派单数)`。按跨 lane 的 `submitter_member_id` 忽略 ASCII 大小写分组，缺失时共用匿名组。成功领取后记一次，半衰期 300 秒。金丝雀只占用节点资源。重启丢弃近期计数和预留，活动数从库中未释放、未过期且未交中心的租约恢复。
- 合约没有 T0，8 GiB 家用机沿用 T1。按 D60，分槽节点需完全排空才能用整额报价领取高档任务。估算已能放进分槽的普通 T1 整包任务仍由 Worker 定期整额探测。无内存类头的旧节点按当前报价和租约归还的额度，找出首次足够的时刻。预留只缩小可选集，永不提高实际报价。
- 按下述二轮修正估算每份租约归还时间和整额内存。同一预留只可提前。低分作业的完整超时必须放进剩余窗口，领取前复查实际候选（包括替换的金丝雀）。窗口是调度估算，下载、启动或上传延迟不会触发强制撤租。每轮重新验证预留作业，包括已离开分页窗口的作业。
- 管理端 `/metrics` 按新建预留、成功领取的回填租约和同档非金丝雀租约分别计数。重复轮询同一预留不重复计数。使用任务要求的 `pmev_scheduler_backfill_reservations_total` 名称。保持 `/v1/stats`、Edge v2 和 D64 的数据库版本 7 不变。

### PR #50 二轮修正

- `c9e5b19` 取租约到期与预计完工的较早值。Edge 每次续租最多 120 秒，Host 普通叶子的执行预算至少 180 秒，导致真实叶子无法回填。现在只统计未过期的活动租约，按开工时间（尚未开工时用领取时间）加执行预算估计结束时间，预算以协议上限为界，最早归还时间取当前租约到期时间。已有预留仍取首次预留和新估计的较早值。节点持续心跳时，即使长时间没有空槽领单，续租也不能推迟原预留。
- D60 的 Worker 用可用内存的 85% 再算沙箱额度，注册时的上限可能高于实际整额报价。中心记录每个节点最近一次 `Whole` 报价，包括空队列和未命中。此后 300 秒内，`Split` 预留上限取注册上限与实报整额的较小值。新的整额报价立即替换旧值，更高的分槽报价、进程重启或内存画像变化会清除旧估计。节点随 CHBL 淘汰时一并清理。实际领取、执行和资源退避始终使用本次报价。

## D66 资源故障的一次中心复核与混合版本退避（#27）

补充 D33 和 #28。旧版 `236c91a` 将 Lean 内存异常和分配失败也上报为 `MemoryMax`。当峰值低于租约上限的 90% 时，调度器不认可触顶证据。缺少线上 stderr，无法断定当时的异常类型。当前 Worker 已把这些诊断归为普通 `infra_fault/resource_limit`，保留真实沙箱触顶上报。#28 在相同配额下仍可能执行一次边缘任务和两次中心任务，且中心版本与边缘版本不同时，中心的退避记录无法阻止原边缘节点再次领取新 ID。

- 低峰值 `MemoryMax` 不提高硬性档位或内存下限。中心可承接时直接交给中心复核。普通正式任务的边缘 `ResourceLimit` 也走中心确认。没有可用中心时保留原有独立派单路径。边缘单方不能签发终态或触发退避。
- 中心在 T4 或不允许升档时报告资源故障，同配额重派到此结束。较低档位上，若已有另一成员在同一运行环境、档位和内存均不低于本次的边缘租约报告超限，本次中心超限即完成复核。中心首报仍允许一次同配置重试。真实升档和提高报价下限优先，按 D35、D49 校验并退还尝试。
- 跨请求仍需窗口内两次受信执行。混合版本时，若受信终局租约确认了同一作业中较早的边缘超限，该次受信执行也能让原边缘节点在原版本退避。两端的运行环境指纹必须一致，两份租约的实际额度和档位均须覆盖新报价。边缘租约只限定适用范围，不增加受信次数，也不影响同版本的其他边缘节点。新版本、更大报价或更高档位可重新执行。
- 使用 D64 既有领取快照与索引，维持 SQLite 版本 7。默认退避 900 秒，最晚在入队满一个窗口后恢复领取。等待期间不计尝试，不签名。M7 入口和生产配置保持原样。

### D66 补充 · 中心优先只适用于下一份租约（PR #56）

独立审计在 `0c99f12d` 复现了三种阻塞。若单次边缘超限写入长期 `trusted_only`，唯一的中心同时是提交者时无法领取。中心已投反对票时，第二名成员无法复核。中心将任务从 T1 升到 T2 后，也可能只剩非中心节点能接手。

普通 `ResourceLimit` 和旧版低峰值 `MemoryMax` 只在提交成功且未重放后产生调度偏好。偏好绑定 lane、请求和报告租约的 epoch。每轮按中心最近报价复查能力、环境、档位、内存、提交者、成员投票和退避等限制。没有合格中心时，其他合格节点可立即领取。下一份租约令旧偏好失效。复用升档等待上限 30 秒防止中心离线后阻塞，调度器重启也会清除偏好。

保留独立的受信限制、成员排除、尝试预算和真实 OOM 升档规则。跨请求退避仍需受信执行证据。直接读取已有的 `jobs.last_epoch`，不迁移数据库，也不清除历史受信标记。

## D67 验证机半小时积分结算

依据《ProofMesh 新积分微服务与奖励池设计方案》§3.2、§4.4、§5.3、S5 和 S10，以及 Points `088ab5b` 的 `claims.py` 和 README。蓝图 §4.1 只记录最后在线时间，§4.2 约定每 15 秒一次心跳。现有中心还会合并 30 秒内的在线时间更新，无法据此重建历史在线率。

- 仅启用时在同一 WAL 库增加 `uptime_workers` 和 `uptime_cursor`，沿用 D64 的版本 7。按中心时间划分 UTC 左闭右开半小时，每节点两组 60 位记录 120 个心跳时隙。提前刷新容量或重发只占原时隙。首次启用不追溯历史，重启保留未结窗口。停机时段不估算在线。
- Edge v2 没有独立的沙箱和预热自检字段。用空闲沙箱槽或中心可见的活动租约表示可工作，用已同步且非空的缓存摘要表示预热。隔离和沙箱异常仍在当期保留。摘要属于节点报告，不能证明文件真实存在。此判据不参与证明复核或签发回执。
- `lcas_warm` 沿用旧版的 0（冷缓存或持有挑战失败）和 1（已同步且非空）。升级前写入的 0 在当期仍锁定。未封窗时用 2 表示尚无有效观测，等待基线和无关事件不改变已有状态。旧版 SQLite 的 `AND` 和 rusqlite 的布尔读取均把非零值视为真，因此首次封窗与写入结算游标在同一事务内将当窗所有非 1 值归零。回退后可按布尔值续读已封名单。若封窗前回退，旧版仍会把未决的 2 读作真。
- 在原写事务中记录真实任务的节点环境故障、超时报告和未交付租约到期。按到期时间归窗，等回收器处理完逾期租约后再封窗。主动归还、资源升档、中心故障和金丝雀不计。只有中心签名通过且执行租约报告通过才计工作量，归属实际持租者。方案未给档位系数，采用作业最终最低内存档 T1 至 T4 对应 1 至 4，避免按自报硬件加分。
- 方案拓扑提及 HMAC，Points README 另有 Host 转发接口。本中心按 §5.3 直连 Bearer 认证的 `POST /v1/claims`。每个节点的 `pmev:win:YYYYMMDDTHHMM:<worker_id>` 对应一份声明，携带按节点 ID 排序的完整名单，包括不合格节点。Points 的 `WorkerReceipt` 不含 `worker_cores`，由 Points 等分待机份额并裁决健康门槛和实干份额。Host 的 `/api/health` 只提供 `member_id`，两个身份字段均取该值，禁止采用节点填写的展示名。需要独立 OAuth ID 的部署应保持关闭。
- 首次发送前同步提交封窗和首个待发节点。后续写入不能改变已封名单。单次连接限 3 秒，全请求限 10 秒，禁止重定向。传输错误和 5xx 从 5 秒起指数退避，封顶 600 秒。仅匹配键和用户的有效 200 裁决推进节点游标，含幂等重放和健康拒绝。协议冲突保留原窗口并告警。最后一项确认和删除已结明细同事务完成。超过接收端 2000 台上限时停止推进，分批会改变分母。

## D68　PR-CAS-2 的双版本清单与可选冷缓存（#17）

- Linux 批量安装时，每个解包写入线程最多暂存 16 个已改名对象的分片编号，随后尝试同步对应目录。改名前仍同步每个文件的内容。单件写入在返回前处理目录，批量写入结束或提前退出时处理剩余项。目录同步沿用原来的尽力处理方式。断电后可能需要重新下载少量对象，重开时仍逐件复验。其他平台维持原行为。
- 蓝图 5.1 要求签名清单、4 KiB 帧对齐与 16 KiB Bao。归档原型中 CAS 与独立索引器的单文件上限分别为 1024 和 768 MiB，且包大小上限不一致。本次沿用 dev 的 8 MiB 清单、512 MiB LCAS、256 MiB 单文件、2 GiB 整包原文上限，组原文沿用 PR-CAS-1 的 256 MiB。超限的族回退逐文件编码，单文件超限拒绝。D7 的两份侧车仍须成套，保留 `.olean.private`，等双持有证明配置上线后再评估剥离。
- 默认发布 v1。显式 `pmev-pack build --codec s4|s11` 才尝试 PMOZ，全部回退时仍为 v1。v2 用独立魔数和签名域，编码 3/4 表示 S11/S4 领队，5 表示同偏移、零存储长度的跟随成员。按物理帧取数，按整个组准入，按签名顺序核对每个成员的基址、长度和 BLAKE3。PMPL 本地容器的标志位不进入清单。暂不启用线上 v2 发布。
- `cook_base_pack.py` 接受非负快照号，已有 v1 基座包可从 0 开始。CAS 和独立索引器均须先达到基座签名门限才能接受 v1 的 0 号快照。v2、扩展注册与租约仍要求正数。
- 单件和组合帧共用原文额度检查。普通 Zstd、字典 Zstd 和 PMOZ 的内部流均先核对帧头的实际窗口，再用单帧流式解码器限制窗口对数至多为 24。这样即使小帧触发 Zstd 的单次解码优化，也不能跳过窗口检查。发布端对 20 级及以上的回退压缩也限制窗口，避免生成读端会拒绝的大窗口帧。保留默认 19 级的原有输出。
- 原型只落 PMOZ 字节，无法单凭组文件复验 Bao。因此 `.cold/` 保存覆盖该帧的完整 Bao 对齐区间，复用同根 `.obao` 和重验签的 `.ltoc`。相邻组可能重复保存边界字节，均计入冷层容量。元数据缺失时须重新取得并认证，损坏的冷文件单独淘汰。冷文件不参与热命中声明或 P2P 做种。保留 dev 的热层文件身份、代际和固定机制。
- `cold_cache_mib` 默认 0，从扣除磁盘预留后的原有缓存额度划分，至少为热层保留一个最大原文包的空间，额度不足时全留给热层。`constrained_unpack` 默认关闭，开启后并发原文目标由 256 降至 128 MiB。超目标组仅可独占，仍受协议上限、当前主机内存和节点配置上限约束。所有解包任务共用一个累计工作空间的准入门，再按配置槽数均分会使空闲多槽节点也无法接纳 256 MiB 的 PMOZ 组。预热遇到工作空间不足时退避重试。工作空间估算包括压缩输入、解码流、窗口、变换表及写入暂存。该估算不代表实测 RSS。
- 回退时先恢复 v1 索引，保留旧对象。关闭冷缓存即可继续用热层，需要释放磁盘时停机执行 `cache-clean`。换回旧二进制前移除两个新增配置键。增量分发和调卷池留给 PR-CAS-3。

## D69　PR-CAS-3 的单跳增量与内存持有挑战（#17）

蓝图 §1 模式 3、4 和 §5.1 要求保留签名的 16 KiB Bao 验证与 4 KiB 随机挑战。路线图 §2.4、§2.5 指定 PMD1 和一次性切片。归档补丁只有编码器和调卷原型，没有增量发现协议。沿用 D7、D68，保留所有侧车、完整独立包、原有 `PackRef` 和双版本清单。默认仍发布 v1，worker 默认不查询增量。

### 公开包的可选分发

- 两个独立 S11 包各自保留签名的 `.ltoc`、`.obao`、`.lcas`。实验发布命令为 `pmev-pack delta OUT TRUST_ROOT BASE.ltoc TARGET.ltoc LEVEL KEY_FILE...`，只用于公开包和隔离测试密钥。输入须为同工具链的两代包，先验签并核对完整 Bao。LEVEL 是目标 PMOZ 的 Zstd 级别，限 1 至 9，重编码须逐字节一致。跳过非 S11、没有对应组、超过 16 MiB 或不小于完整领队帧的补丁。该命令需要同时提供达到门限的测试密钥。正式的离线分步签名仍用于原有清单，未为增量开通生产签发。
- 显式设置 worker 的 `delta_origin` 为公开 HTTPS 目录。禁用重定向、查询参数、凭据及增量 P2P。私有包不查询。只在热层和目标冷层未命中时访问 `<target_root>-<target_group_id>.pmds`，验签后才访问 `<delta_root>.obao` 和 `<delta_root>.pmd1`。名称中的哈希采用小写十六进制。所有路径都来自配置目录和已认证的标识。撤回时删除配置项，旧版二进制回退前先恢复 v1 索引。
- 旁车最多 36 KiB，复用 D13 信封，魔数 `PMDLTA\0\x01`，签名域 `pmev.public.s11.delta.v1\0`，公钥升序且唯一，沿用根门限及保留命名空间。正文按顺序包含旧包根、旧组 ID、目标组 ID、增量 Bao 根（各 32 字节）、增量字节数 u64、IEEE CRC32 u32、目标级别 u8，以及目标帧所在 Bao 区间的前缀与后缀。两个边界长度由目标清单唯一决定。整数为小端。组 ID 是同域下对包名、工具链、模块名（各带 u64 字节数）、包根、epoch、包长度、领队偏移和存储长度（四个 u64）、有序成员摘要的 BLAKE3。域固定版本和 S11。成员按依赖顺序，IR 为 `[IrSig, Ir]`，最终还原到清单顺序。
- 只允许 `PMD1\x01`、跳数 1、26 位流掩码。旧版指本地已有的独立 S11 代次。重新验签旧清单，核对整组热文件或重验本地冷层的 Bao。原型只比较调用方传入的摘要，未验证 PMOZ 实际原文，本次额外解码旧组核对每个成员。不得通过另一个补丁寻找旧组。每流只允许不超过 16 MiB 的原始字典，碰到训练字典魔数即不用。两种流均复用 D68 的单帧窗口与长度校验。
- 增量路径在共享准入门内合计两组原文、变换表、字典、压缩与临时缓冲。两组合计超过 256 MiB 时直接走完整包。先按签名校验增量 Bao、CRC、两组身份和成员，再重编码、拼接签名边界并校验目标 Bao，由原解包器核对成员和基址后才能发布。只缓存独立数据。缺基座、来源不可用或校验失败时把该组放回原完整下载计划一次。分别统计成功、不可用和损坏。授权失败、取消、硬资源错误和目标清单失败直接上报。

### 持有挑战

- 保留原调用点，停止在参考目录写入原文，启动不删除旧文件。每包最多 8 个模块，每文件预采 8 个切片，全局最多 512 个模块、8192 个 4 KiB 缓冲和 16 MiB 的校验树及字典缓存。每个缓冲归还前全长清零。候选用拒绝采样，文件及偏移沿用 `SlicePlan`。实际偏移随机字与样本成对取出，签发失败也不放回，每次重新生成 nonce 种子。
- 每次后台读取都经 `PackIndex::for_read` 重新授权。按完整物理组取领队范围，核对 Bao 并解码后按清单位置抽样。原型保存下载 URL，同步补充可能持有过期授权。本次不保留 URL，心跳不联网。仅对公开、无字典、对齐后至多 128 KiB、组原文至多 1 MiB 的压缩组保留已校验区间供本地重采。其余只在后台补充。解码不持调度或账本锁。
- 剩余至多 2 个样本时唤醒后台，每包唤醒冷却 60 秒，每 600 秒最多 16 次重采。不可补充时跳过挑战，不改选小侧车、不惩罚节点。停机取消并等待阻塞任务结束。该池不改变队列、亲和打分、份额、预留和回填策略。

### D69 补充 · PR #59 二轮审计

- 原来在取回整个模块后才逐个借用缓冲。每模块四文件时，256 个模块已占用全部 8192 个缓冲，达不到 512 个模块的淘汰条件。现在先按文件数一次预留全部样本，再发起读取。空间不足时，优先替换同模块或从持有模块最多的包中选择最早入池且没有读者的模块。确认可以收回足额缓冲后才释放引用。心跳只固定选中的模块，周期刷新轮换起始包。`ReferenceLoad` 区分安装、延期和跳过，读者占用导致无法回收时不下载、不误报安装。刷新或取样失败时未用完的预留也会清零归还。
- 32 次各延迟 20 秒的旁车查询就会超过 600 秒的未启动租约。现在 worker 以 `for_preparation` 创建一次单调时钟截止时间，基座、覆盖层、来源克隆和重试共享。保守地从依赖获取开始计时，普通取包或等候所耗时间也会缩短剩余的增量窗口。`FetchConfig::delta_budget` 默认 30 秒，最多 60 秒，设为零直接跳过。只有增量请求、读取与准入等待受此截止时间限制。用尽后当前及尚未尝试的组回到原完整下载计划，保留已安装组。任务取消、HTTP 401/403 和硬资源错误仍直接上报。

## Host #1486 · 单文件验证的可选观测数据

- 保留 `/v1/status` 既有状态与 19 字段正式回执。顶层 `metrics` 只辅助诊断，不参与验签、裁决、派单、记分或扣分。应在验过请求绑定和回执之后读取。指标使响应达到大小上限时，仅省略指标。
- `queue_wait_ms` 是中心从接单到第一次开工的间隔，包含领取后的准备时间。未开工、时钟倒退时省略。每次只读取最新租约的观测，重试不累加，不把先前失败租约的峰值转给接手者。
- 新 Worker 随结果提交或 R2 完成通知附带可选 `x-pmev-compile` 请求头。值为主目标最后一次沙箱报告的 JSON，含 `wall_ms`、`peak_bytes`、`limit_bytes`、`stop`。依赖编译、独立证书导出、上传和中心复核均不计入 `compile_ms`。头缺失、解析失败、超过 192 字节、时间超过该次执行总时长或协议硬上限时舍弃这项观测。旧中心忽略此头，旧 Worker 也可正常提交。
- 服务端只保存首次成功受理的观测，和原提交应答在同一事务落库。按原摘要决定是否重放，重放不覆盖观测。旧版读取内部应答时会忽略附加字段。没有新增数据库迁移。
- 对外 `peak_rss_mb` 是沙箱报告的峰值（Linux 可为 cgroup 峰值），`memory_limit_mb` 是实设限额。按字节换算为 MiB，测不到则省略。内存硬限触发记为 `MEMORY_LIMIT`，超时或异常中止且峰值至少为限额的 95% 时报告 `OOM_NEAR_LIMIT`。该信号不代表已证实内存耗尽。没有目标沙箱报告的故障与聚合 DAG 作业不估算编译时间。
- Host #1487 同时要求错误优先。保留原错误优先顺序，导入异常也在截断前按 Lean 消息严重程度排序。存在错误时省略无位置的普通信息输出，防止其被读作错误续行。无错误时仍保留公理证据与版本检查逻辑。

## D70　从空库开始的 L1 草稿考核

D44 正式抽检要有同环境下别人完成并签发的真实原单，派发还要求有可替换的正式业务。新站点可能两者都没有。L1 草稿改用独立的基础能力检查。它不授予正式权限，不累计正式信誉，不生成业务签名或积分。

### 首题、复测与停用

同一中心按登记的 `member_id` 忽略 ASCII 大小写核对已确认的草稿封锁，覆盖离线设备、已换令牌的成员和仍在等待的轮询。只要保留了原封锁记录，清空正向成绩、停发和重启都不解除限制。每台设备仍按自己的成绩、冷却和环境接受考核。独立受信设备的正式派单规则不受草稿封锁影响。

封锁和收回该成员尚未交付的业务草稿在同一事务内完成，保留原排队顺序并退还尝试次数。未交考题撤销，已交考题仍须判卷。相同环境换了检查器指纹时，保留有效的旧答卷并继续处理其他设备的答卷。恢复原检查器后再判，原设备在此期间不能恢复草稿业务。不得用新检查器代判旧答卷。

- `PM_VERIFY_EDGE_DRAFT_PROBATION` 默认关闭。开启后，已授权、在线、有匹配环境和有效资源报告的观察期节点可在没有业务时接受考核。`PM_VERIFY_EDGE_DRAFT_PROBATION_PERCENT` 默认为 100，允许在 0 到 100 间按稳定的成员分组逐步开启。同一成员换机不换组。未入组的矿机保留旧接单规则。这个百分比不控制主站分流。
- 只在匹配 L1 检查器时后台出题。缺失时该环境暂停，中心仍服务其他任务。按等待人数为正反例各准备最多四题。按成员轮转，每批最多尝试四次。派发前复核版本、环境、槽位、内存、待判记录与当前限制。每机一次只持有一份考题。长轮询更新或判断条件变化时丢弃旧报价。已完成的制样可跨两次短轮询保留。
- 初考至少正确接受四个正例、识别四个反例，按 D44 评分公式达到 0.8，保管和审核扣分仍生效。通过后仅解锁当前环境的 L1 草稿。每次复测需正反题各一道。复测期限在上次交卷后 22 至 24 小时内抽取，完成业务草稿时也可能提前触发，最多十单。到期需先复测。成员的正式权限与晋级仍按原规则。
- 确认误放反例后封锁草稿。误拒正确证明会重考。基础设施故障不加分，失败后退避 30 秒，连续失败最长 15 分钟。中心主动收回不罚。正式隔离会清空正向证据，独立保存封锁、冷却与未完成的复测。草稿扩展首次写入时建立。无版本原型只保留旧成绩档案并要求重考。
- 停止出题或退出分组仍执行封锁、冷却和在途保护。换环境前先排清待判题，或保留对应检查器直到判完。题龄以签出租约时判定。原版不能执行这些限制，不应将有在途、封锁、冷却记录的活库直接交给原版接单。回退时先归零新增分流，保留原端查单，在兼容版本上关闭出题。

- 草稿和受限正式考题在签发时用同一时刻复核题龄并写入租约。中心校时后，尚未到确认时刻或已过期的题不发给设备，按需补题。已交答卷仍按原租约的签发时刻判定。中心零延迟收回未交付的考题时，不额外设置重领期限。
- 草稿轮转只在新票入队时按系统时间估算剩余间隔，最多一秒。入队后按单调时钟等待，轮询替换保留同一进度的排队位置。封锁、主动拒领、明确要求的延迟、复测和许可到期规则不变。

### 正式抽检和观测边界

正式制样仍限真实的签名成功记录。库存满时按成员是否做过该任务、来源环境和内存需求补齐，优先轮换不影响其他等待设备的样本。如果每份样本都是某台设备唯一可用的一份，本版仍可能将它换出。严格保留最后一份可用样本由 #121 单独处理。没有独立来源时保留欠检，不用草稿题代替。该处改动独立于草稿开关。

`pmev_draft_probes_{assigned,promoted,blocked,deferred}_total` 分别统计发题、初次晋级、封锁与制样延迟。`pmev_edge_claims_queued_total` 统计进入调度的轮询。统计中的空槽和内存为当前估计，派单仍需逐笔核对。同一中心的各监听地址会返回共享池数据。不能把不同监听、草稿与正式的空槽相加。主站对同一中心重复采集时仍需单独去重。

## D71　普通设备的受限计算与独立签收

### 设备能做什么

D70 已确认的成员封锁同样适用于普通设备的受限计算。即使同成员其他设备已通过两关且原许可尚有效，也不再计入可用容量、预留、领取或交付。独立受信的正式权限不受该限制。中心在封锁事务中清理未兑现的预约，保留原订单和结果重放。尚未冻结的受限业务交还中心并退还尝试次数，已冻结的按原裁决键继续处理。正式考题和抽检一经提交，即使撤权先到也保留待判，以免遗漏错误放行的证据。

普通成员只申请 `draft_verifier`。在启用 D70 的试点内，启动就绪的设备先做草稿考核。通过后，主站按当前成员、动态令牌、设备和环境等核发有期限的计算许可。正式正例要求实际交证书，反例要求正确拒绝。两题均可在没有业务时生成。未通过、过期、隔离、撤权、缺少检查能力或没有新鲜资源报告时不能靠历史结果继续报空槽。新授权代次重新计算对应进度。

两道正式试题通过后可计算明确标记可外发的小型公开 L1 单，不能自行签收，不能接私有任务。正式业务需要实际需求。稳定等级还需要本设备至少一次通过签收、四次以上独立抽检和至少 0.8 的分数。抽检题来自同环境其他成员已完成的签名单，排除本人跨设备接触过的题。缺样本则保留欠检。等级只改变抽检频率。试题不计业务结果或积分。

### 配套与故障处理

1. 主站、分流器和中心配套启用。配置固定 `PMEV_ADMIT_POOL_ID`、`PM_VERIFY_FORMAL_REVIEWER_WORKER`、D70 和 `PM_VERIFY_EDGE_FORMAL_COMPUTE`。中心需要原主站回调、检查器、独立内核复核和签名配置。专用复算设备须具备有效受信身份，且与主站指定成员和设备一致。共享 SQLite 的通道共用池号。兼容入口不会接收试点前缀。
2. 汇总空槽只作预筛。受控入口在同一事务中按原编号、提交人、资源和许可核对并预留。正式轮询最多有效 30 秒，只有心跳不能续期。试点原单优先给符合条件的普通设备。转复算、停发或超时恢复必须通过存储层的指定设备、预留与抽检检查。
3. 中心用原文重新导出并比对证书，再按原单和租约请求主站决定。复核设施故障不判数学错误。普通机无权或交付失败时由指定设备独立复算。裁决回包丢失时原样重查，待核期间不能凭超时改派或签字。
4. 回退时先停入口新增，保留原中心、签名密钥、许可与裁决回调、复算设备和原端查单，排清预留、在途、待审和冻结记录。换中心、下线主站接口或回退数据库前须核实已排清。冻结裁决如果尚未送达原主站，需要保留或恢复原配对才能继续处理。
