# ProofMesh-Edge-Verifier (代号 `pm-aegis`) 独立新仓架构设计、设计模式与全周期开发总蓝图

> **文档受众**：接手新建独立验证器仓库开发的 AI 架构师 / Claude 工程师（“克劳德小姐”）及核心人类维护者
> **核心使命**：在**对现有 `ProofMesh` (`pm-host`)、`fast-lean-kernel` (`sieve`)、`leck` 与 `goldbach-ci` 保持 0 行破坏性重构**的前提下，从零新建一个纯 Rust 分布式边缘验证器仓库，通过 **100% 兼容上游 `:8791` 接口契约** 实现无感平滑替换（Strangler Fig），彻底攻克 **“半信任社区家用机（16~32G RAM / 30M 窄上行）+ TB 级多库 `.olean` 零主站带宽分发 + 100 GB 级雷霆大证明防爆与零信任终审”** 三大核心难题。
> **对齐基线**：`ProofMesh v4.2.0/v4.2.1` + `Lean v4.36.0 (611c117b)` + `fast-lean-kernel (KPRF\x01 & --serve-kproof & --lazy-proofs)` + `leck v0.5.3+`

---

## 第 0 章：写给接手开发的“克劳德小姐” —— 全局背景与四大铁律

### 0.1 为什么不修旧 `ProofMesh-Verifier`，而要全新起一个独立仓库？
我们对现有 `ProofMesh-Verifier (v4.2.0)` 与 `proofmesh-client` 完成了逐行源码审计，发现旧验证器在面向大规模社区家用机与多数学库（Mathlib + GRH + BSD + Linnik + 万级社区引理）时存在 **6 处结构性基因缺陷**：
1. **`.olean` 静态烤死在多 GB Docker 镜像里**：运行时零 `.olean` 按需拉取或 CAS 去重；自动升级靠挂载宿主机 `/var/run/docker.sock` 的 Watchtower 轮询浮动 Tag（既有数 GB 全网重拉风暴，又有宿主机 Root 级供应链暴露风险）；HTTP Header `X-PM-Lean-Modules` 硬限 128 个模块，无法承载万级定理库。
2. **控制面 128 连接硬天花板与文件锁瓶颈**：`pm-verifier-server/src/main.rs:66` 硬编码 `MAX_CONCURRENT_CONNECTIONS = 128`，第 129 台空闲长轮询家用机无法建连；正式队列每次变更都在全局文件锁下全量序列化重写 `queue.json` 并双重 `fsync`。
3. **半信任节点 100% 可伪造权威 HMAC 通过回执（P0 安全漏洞）**：对 `trusted_verifier` PAT 采用单节点终审即签发权威 HMAC；唯一防作弊的金丝雀 `canary.rs:235-245` 硬编码 `project_id = "task-verify"`、`work_id = "node-<8hex>"`，作弊客户端只需 3 行 `if` 判断即可 100% 绕过金丝雀并伪造任意难题 `Passed`。
4. **未接入团队已有的独立 Rust 内核核武器**：主 L1 通道未接入团队自研的 `fast-lean-kernel`（97k LOC 零 `unsafe` Rust 内核，支持二进制 `KPRF\x01` 与 `--serve-kproof` 毫秒级常驻核验）与 `leck`，仍依赖单进程 `lean --stdin` + 手写 ASCII 字符串黑名单 `lean_guard.rs`；且容器内 `lean` 子进程与 PAT 密钥文件同 UID 同网络命名空间零隔离。
5. **家用机宿主机 OOM 冻死风险**：移除了 `RLIMIT_AS` 且无 cgroup `memory.max` 与实时 PSI 抖动看门狗，`lean -M` 管不住 `.olean` `mmap` RSS 与 GMP 大整数，16G/32G 家用机接重单极易冻死玩家桌面。
6. **100 GB 级雷霆大证明必死**：容量上报仅有 `mathlib: bool` 二元分档，无多档内存阶梯自动升档（连烧 3 次即变 `Exhausted` 死单），且面对多模块百 GB 证明体既传不回 30M 家用窄上行，又无分片流式核验能力。

### 0.2 你的最高开发铁律（开发全周期严禁违背）
1. **铁律一（上游 `ProofMesh` 零破坏性重构）**：
   `ProofMesh` 主仓的 `pm-host` 只通过 **3 个 HTTP 接口**（`POST /v1/enqueue-lean`、`POST /v1/enqueue`、`POST /v1/status`）与外部验证器交互，并通过 `HMAC-SHA256(key, "pm-verifier-v1\n" || canonical_json)` 校验回执。你的新服务必须 **逐字节、逐错误码、逐状态不变量** 100% 兼容该协议（详见第 2 章），使得 `pm-host` **一行代码不改**，仅切 `PM_VERIFY_URL` 环境变量即可无缝接入！
2. **铁律二（下游 `fast-lean-kernel` / `leck` 零破坏性复用）**：
   直接通过标准 CLI 与 `stdin/stdout` JSONL 协议（`--serve-kproof --kproof-root <dir>`、`--lazy-proofs`、`leck match --goal-id`）将团队现成二进制纳为后端可信终审引擎，不侵入修改下游内核仓库。
3. **铁律三（家用机体验生命线 —— 宁可秒退任务，绝不卡死玩家鼠标一秒）**：
   边缘客户端提供原生单二进制 + OS 级轻量沙箱，硬锁内存上限 `<= min(宿主机空闲内存 * 60%, 宿主机总内存 * 50%)`，禁用大磁盘 Swap 死抖，P2P 上传硬限 `<= 20% 物理上行带宽（默认封顶 1~2 MB/s）` 且遇延迟抬升立即退避。
4. **铁律四（数学健全性零妥协 —— 遵循 de Bruijn 准则）**：
   永远假设 100% 的社区边缘家用机都可能被黑客篡改了 OS 和二进制。任何进入 `Formal Passed` 并签发 HMAC 回执的结论，**必须经过中心可信 `fast-lean-kernel` 对 `.kproof` 证明凭证的独立复核**（或针对超大不可回传分片的 **异构独立多机 Quorum + 密码学承诺 + 随机抽签调卷复核**）。同时，任何从 P2P/CDN 下载到家用机的 `.olean` 数据块，**必须在映射进内存前通过主站 Ed25519 签名的 BLAKE3 `bao` 16KiB 流式哈希校验**，杜绝恶意 `.olean` 触发志愿者电脑 RCE。

---

## 第 1 章：核心设计意图（Design Intent）与八大软件设计模式

为了让新仓代码结构清晰、可测试、可演进，全仓严格围绕以下 **8 个经典与领域专有设计模式** 构建：

### 模式 1：绞杀者门面与防腐层模式（Strangler Fig + Anti-Corruption Layer, ACL）
- **设计意图**：彻底隔离 `ProofMesh` 历史协议包袱与新分布式边缘内核模型。
- **工程落地**：在 `pmev-server` 入口层构建独立的 `pm_v1_compat` 模块。对外严格呈现旧 `pm-verifier-server` 的 `/v1/enqueue-lean`、`/v1/enqueue`（含 `same_host_plans` 本地计划文件读取与完结清理）、`/v1/status` 视图；对内将其翻译为统一的领域作业模型 `VerificationJob`（支持单文件 L1、草稿 L1-Draft、多模块 DAG 分片、超大证明证书等）。上线时支持 **Shadow Mode（影子双跑）**：由反向代理或 `pmev-server` 旁路镜像流量，对比新旧验证器裁决一致性达 100% 后再一键切流。

### 模式 2：de Bruijn 非对称“边缘重编译 - 中心轻终审”模式（Asymmetric Elaboration-Kernel Split）
- **设计意图**：利用 Lean 4 形式化验证极端的算力非对称性——前端语法解析、Typeclass 搜索、`simp`/`aesop`/`omega`/`grind` 策略执行与失败分支试错消耗 **98%~99.8% 的 CPU 与内存**，而后端纯内核类型检查仅占 **0.2%~2%**。
- **工程落地**：
  - **不可信边缘家用机**：执行官方原版 `lean v4.36.0` 完成重度 Elaboration；90%+ 失败稿在边缘直接终结；编译通过后**绝不上传臃肿且带 RCE 风险的 `.olean`**，而是运行内嵌的受控导出器（对齐 `CheckLemma.lean` `KProof.encodeModule`）提取纯内核二进制 DAG 凭证 **`KPRF\x01` (`.kproof`，常规引理压缩后仅 150 KB ~ 1.5 MB)** 回传。
  - **中心可信终审池（`pmev-arbiter`）**：管理一组预热加载了 `Mathlib + GRH + BSD` 基座的 **`fast-lean-kernel --serve-kproof`** 守护进程池 + 前置类型封存等价检查。单核每秒可终审数十至数百条证明，1 台 32 核中心机即可零信任兜底数万台社区家用机，验证通过后由中心 `ReceiptSigner` 签发 `pm-verifier-v1` HMAC 回执。

### 模式 3：零出网费分层 CAS 与“算力换带宽”策略模式（Tiered Zero-Egress CAS + Compute-for-Bandwidth Strategy）
- **设计意图**：把主站阿里云/中心云昂贵的 OSS 公网出向流量费（¥0.5~0.8/GB）直接打到 **¥0**，同时让 30~50 GB 磁盘的家用机无感承载 TB 级多库宇宙。
- **工程落地**：
  - **策略 A（官方与零出网费底座分流）**：锁死基线的 `Mathlib` 直接走官方 `lakecache.lean-lang.org`；自有大库（`GRH`、`BSD`、`Linnik`、主干快照）在 CI 入库期执行 **65% 无损侧车剥离**（砍掉 100% 无用的 `.olean.server`、`.ilean`、`.c` 及已验上游无需展开的 `.olean.private` 证明体，仅保留公共签名 `.olean` + `.ir` Tactic 字节码），按模块支配树打包为 **32~64 MB 签名超块（`Sub-DAG Packfile`）** 发布至 **Cloudflare R2（$0/GB 出网费）或 GitHub Releases**。
  - **策略 B（算力换带宽动态决策器 `ArtifactFetchPolicy`）**：针对不断增长的数千个增量社区引理（`Conjectures.*` / L1 已验节点），中心记录每个模块的历史 `(compile_ms, olean_zst_bytes, peak_rss_mb)`。当边缘节点缺失依赖模块 $M$ 时：
    - 若 `compile_ms <= 15_000 && peak_rss_mb <= 4096 && olean_zst_bytes / compile_sec > 512 KB/s`：**不下发几十 MB 的 `.olean`**，直接下发 **5~20 KB 的 `M.lean` 压缩源码**，让家用机空闲多核花几秒本地编译并写入本地只读 CAS！
    - 仅当 $M$ 是“编译极慢但产物紧凑”的高算力密度模块时，才下发预编译 `.olean` CAS 地址。
  - **策略 C（游戏启动器式安全限速 P2P 网格）**：集成 `iroh-blobs`（基于 QUIC + BLAKE3 `bao` 16KiB Chunk Group 流式校验）。同运营商/同城家用机优先互传缺失块；**每收 16KiB 必须在内存核对主站签名 Root Hash 后才落盘（16KiB 瞬时阻断投毒防 RCE）**；严格限制上传槽位 `<= 20% 上行带宽`，`Symmetric NAT <-> Symmetric NAT` 严禁走中继互传，上行 `< 20 Mbps` 自动设为 `WAN-Leecher-Only`。

### 模式 4：算存亲和有界负载一致性哈希调度模式（Compute-to-Data Affinity with CHBL & Custody Proof）
- **设计意图**：“搬动 10 KB 待验源码去追随 2 GB 本地热缓存，永远比搬动 2 GB 缓存快 5 个数量级”。
- **工程落地**：
  - 家用机每 15 秒心跳上报 **动静双层缓存摘要**（每 5 分钟构建一次仅几百 KB 的 `BinaryFuse8` 静态过滤器 + 每 15 秒上报几十字节的 `Delta+/Delta-` 增量键）。
  - 调度器解析待验任务的 `import` 闭包，提取 **字节加权 MinHash 语义锚点**，通过 **有界负载一致性哈希（CHBL, $c=1.25$）** 在 `< 0.5 ms` 内选出候选集，并按 **最小缺失字节代价函数** 派单，使 90%+ 任务实现本地 `0ms` 硬链接命中。
  - **防摘要欺诈（Proof-of-Cache-Custody）**：心跳随机抽查节点宣称持有的某 CAS 块内随机偏移 `[off, off+4096)`，要求毫秒级返回 `BLAKE3(nonce || slice)`；答错或超时立即清空其亲和权重并扣信誉分，彻底封死伪造全命中摘要抢单的黑洞攻击。

### 模式 5：100 GB 雷霆大证明四层舱壁隔离与 BOINC 抽签调卷模式（4-Layer Bulkhead + Quorum-DAS）
- **设计意图**：既不让 100 GB 极端任务搞死 16G/32G 家用机或堵死 30M 家用上行，也不放过任何伪造大证明的作弊团伙。
- **四层闭环机制**：
  1. **协议层 `Prop` 封口（形式化版 Bazel *Build without the Bytes*）**：多模块大证明严禁跨分片导出大体积透明 `def`，强制每个分片仅导出闭合命题 `theorem shard_k : P_k`。百 GB 证明树被 100% 物理关死在各分片节点的本地 `.olean.private` 中，跨机汇总仅流转 **~20 KB/片 的公共签名 `.olean`**！
  2. **超大证明体（`.kproof > 16 MiB`）切换「原地流式自验 + 异构盲算 Quorum + 5% 随机调卷（DAS）」**：
     - 当单任务/分片产出的 `.kproof` 超过窄上行直传阈值（如 `> 16 MiB`）时，边缘节点当场调用本地 **`fast-lean-kernel --lazy-proofs --wave-budget-mib 24 --receipt-out`** 流式核验（后续可进一步开启单定理即验即焚），仅向中心上传 **20 KB 公共签名 + 1 KB 确定性 `Receipt v1` + 本地 `.kproof` 的 `bao` Root Hash**（并在本地暂存 `.kproof` 24 小时）。
     - 调度器自动将该重分片秘密复制派发给 **2~3 台无关联（不同 `/16` IP 段、不同账号簇）的家用机** 盲算比对收据一致性；并以 **5% 随机概率（或终审合入主仓前）** 发起 **Spot-Audit Challenge** 随机点名抽调部分分片或 16MB `bao` 切片回中心内核实检，任何一处交不出真凭实据即整单作废并连坐封号。
  3. **单进程内存怪兽的「保命熔断 + 四级阶梯无损弹射（Tiered Escalation Ladder）」**：
     - 节点按实测可用内存划分为 `T1_16G`（沙箱顶 8G）、`T2_32G`（沙箱顶 16G+12G zram）、`T3_64G`（发烧友工作站，顶 40G+32G zram）、`T4_HEAVY_128G+`（主站 251G+768G zram 母舰或弹性云大内存节点）。
     - 若任务在 `T1/T2` 触发沙箱内存硬顶 OOM 或 PSI 死抖，**绝不扣减任务 `attempts` 计数**，调度器将其 `min_memory_tier` 自动 `+1` 无损弹射至高一档节点，直至 `T4` 重装母舰兜底。
  4. **逻辑炸弹硬物理熔断**：`dRSS/dt > 2 GB/s` 垂直爆炸斜率看门狗 + `RLIMIT_FSIZE = 2 GiB` 磁盘产物膨胀硬顶 + 中心内核归约步数/大整数位宽燃料硬顶。

### 模式 6：隐形 AST 语义突变金丝雀与贝叶斯信誉状态机（Stealth AST Canary & Trust FSM）
- **设计意图**：彻底修复旧版 `canary.rs` 硬编码 `"task-verify"` 导致金丝雀形同虚设的致命缺陷。
- **工程落地**：金丝雀生成器直接从最近真实在途/刚完成的任务池中克隆 **完全真实的 `project_id`、`bench_id`、`work_id`、`work_version`、`allowed_imports` 与数千行真实代码上下文**，在语法树深处实施 **隐蔽语义微扰**（如替换某局部不等式方向 `≤ -> <`、微调算术常数、在深层分支植入未声明局部公理或类型不兼容项，绝不出现裸 `sorry` 或 `pm_ax_` 前缀！）。边缘节点在物理上 **100% 无法区分** 真任务与金丝雀。一旦对必败金丝雀返回 `Passed`（或伪造虚假收据），0ms 吊销凭证、拉黑关联指纹并作废其历史未复核在途单。

### 模式 7：双层特权分离零逃逸沙箱模式（Privilege-Separated Two-Tier Sandbox）
- **设计意图**：既复刻 `goldbach-ci v4` 抗脉冲尖峰的 `cgroup v2 + ZRAM + PSI` 能力，又彻底切断恶意元程序读取客户端凭证或攻击玩家宿主机的路径。
- **工程落地**：
  - `pmev-worker` 守护进程运行在用户主账户，持有 PAT 凭证（仅驻留内存或 `0600` 专有密钥环）与外网通信权限；
  - 每次执行 `lean` 编译时，派生 **完全隔离的无特权子沙箱**（Linux：`systemd-run --user` / `cgroup v2` 限 `MemoryMax` + `unshare(CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWIPC)` **100% 物理断网** + 只读挂载 CAS `.olean` 目录 + 独立空临时写目录 + `Landlock` / `seccomp-bpf`；Windows：WSL2 轻量隔离发行版或 Windows `JobObject` 内存硬顶 + Restricted Token 禁网防火墙规则）。`lean` 子进程在物理上看不见任何 PAT 文件、看不见宿主机用户目录、发不出任何一个网络包！

### 模式 8：39-bit 黄金虚存池零重定位模式（Deterministic 39-bit Buddy-Slot Prelinking）
- **设计意图**：解决 x86_64 编译的 `.olean`（基址散落在 0~127 TB）在 39-bit ARM64 Linux/Mac M 系列虚拟化节点（用户态上限 512 GB）上 99.6% 退化为全文件 `fread` + 全图指针重定位写脏页的隐藏灾难，同时保持跨分支 CAS 块稳定性。
- **工程落地**：在 CI 入库打包 `.olean` 时，用离线重定位器将所有模块的 `saved_base_addr`（Offset 80）统一编排进 x86_64 与 ARM64 39-bit 共有的黄金安全窗 **`[64 GB, 448 GB)` (`0x10_0000_0000 ~ 0x70_0000_0000`)**，按 **2 的幂次预留膨胀槽位（Buddy-Padded Slot）** 互不紧邻挤压；边缘端通过 150 行极简 `LD_PRELOAD`（`libaegis_mmap_lock.so`）在 `lean` 启动瞬间用 `PROT_NONE | MAP_NORESERVE` 锁死该 384 GB 虚存窗防 ASLR 侵占，确保全平台 **100% 零重定位、100% 跨进程物理页共享**！

---

## 第 2 章：上下游逐字节兼容契约（零破坏性接入的法律红线）

> **致克劳德小姐**：本章所有结构体字段名、类型、序列化规则与状态组合均直接提取自 `ProofMesh` 生产源码 `rust/crates/pm-service/src/verifier/client.rs` 与 `ProofMesh-Verifier/src/protocol.rs`。**哪怕改错一个字段名或大小写，`pm-host` 都会报 `external verifier receipt binding mismatch` 拒收！**

### 2.1 上游 `pm-host` -> 新验证器（内部受信管理端口，默认 `127.0.0.1:8791`）

所有内部接口强制校验 HTTP Header：`Authorization: Bearer <PM_VERIFY_SUBMIT_TOKEN>`（常量时间比较，且必须在解析 JSON Body 之前完成鉴权！）。单次响应体积严格 `< 262,144 Bytes`（`client.rs:21 MAX_RESPONSE_BYTES`）。

#### 接口 1：`POST /v1/enqueue-lean`（跨机纯数据模式 + 所有 `lean4:l1-draft` 草稿任务的主入口）
- **请求 JSON（`VerifierLeanPayload` + 可选 `required_modules`）**：
```json
{
  "request": {
    "schema_version": 1,
    "request_id": "vj_0123456789abcdef0123456789abcdef",
    "project_id": "goldbach",
    "bench_id": "lean4-proof",
    "manifest_version": "0.1.0",
    "work_id": "n42",
    "work_version": 3,
    "delivery_id": "sub_abc123",
    "capability": "lean4:l1",
    "environment_id": "lean436-mathlib",
    "content_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
  },
  "source": "import Mathlib.Data.Nat.Prime.Basic\n...",
  "signatures": ["theorem goal (n : Nat) : n = n"],
  "allowed_imports": ["Mathlib.Data.Nat.Prime.Basic"],
  "target_module": null,
  "allow_sorry": false,
  "submitter_member_id": "mem_9981",
  "required_modules": ["Mathlib.Data.Nat.Prime.Basic"]
}
```
- **幂等与冲突语义（必须严格对齐 `client.rs:584-619`）**：
  - 首次成功入队：返回 HTTP `200` 或 `202`，Body 为 `{"status": "enqueued", "request_id": "<原样返回 request_id>"}`。
  - 相同 `request_id` 且 11 字段 `request` + 载荷哈希完全一致的重复请求：返回 HTTP `200`，Body 为 `{"status": "replayed", "request_id": "<request_id>"}`。
  - 相同 `request_id` 但 `request` 任一字段不一致：返回 HTTP `409 Conflict`。
  - 字段校验不合法（如 `schema_version != 1`、`work_version == 0`、标识符不匹配 `^[A-Za-z0-9-_:.]{1,128}$`、`content_sha256` 非 64 位小写 hex）：返回 HTTP `400` 或 `422`。

#### 接口 2：`POST /v1/enqueue`（兼容 `PM_VERIFY_PLANS` 同机计划目录模式）
- 当 `pm-host` 配置了 `same_host_plans` 时，它会先将完整 `LeanPlan` JSON 原子写入 `<plans_dir>/<sha256_hex(request_id)>.json`（权限 `0640`），再向 `POST /v1/enqueue` 发送仅含 11 字段的 `VerifierRequestEnvelope` JSON。
- 新验证器收到 `POST /v1/enqueue` 时，按 `O_NOFOLLOW` 读取 `<plans_dir>/<sha256_hex(request_id)>.json` 提取 `source`、`signatures`、`allowed_imports`、`timeout_secs`、`memory_mb` 等字段转入内部统一作业表，并返回 `{"status": "enqueued" | "replayed", "request_id": "..."}`。

#### 接口 3：`POST /v1/status`（`pm-host` 轮询对账与 HMAC 回执拉取入口）
- **请求 JSON**：`{"request_id": "vj_0123456789abcdef0123456789abcdef"}`
- **未找到**：返回 HTTP `404`。
- **找到了（HTTP `200`）**：严格按以下 4 种状态返回 JSON：

1. **排队中或执行中（`"queued"` | `"leased"`）**：
```json
{
  "request": { "...11字段原样返回..." },
  "state": "leased",
  "attempts": 1,
  "signed": null
}
```
2. **重试耗尽（`"exhausted"`，注意：仅非 OOM 升档类的真实环境故障耗尽才进此态）**：
```json
{
  "request": { "...11字段原样返回..." },
  "state": "exhausted",
  "attempts": 3,
  "signed": null
}
```
3. **草稿任务完成（当且仅当 `request.capability == "lean4:l1-draft"` 且 `state == "completed"`）**：
   - **生死红线**：`signed` **必须严格为 `null`**！（若非 `null`，`client.rs:297` 会直接抛 `draft verification status must never carry a signed receipt` 内部错误！）
```json
{
  "request": { "...11字段原样返回..." },
  "state": "completed",
  "attempts": 1,
  "signed": null,
  "draft_result": {
    "outcome": "passed",
    "failure_class": null,
    "detail": "optional compiler diagnostics <= 4096 bytes",
    "worker_id": "edge-a1b2c3d4e5f6"
  }
}
```
4. **正式受信任务完成（`capability != "lean4:l1-draft"` 且 `state == "completed"`）**：
```json
{
  "request": { "...11字段原样返回..." },
  "state": "completed",
  "attempts": 1,
  "signed": {
    "payload": "{\"attempt\":1,\"bench_id\":\"lean4-proof\",...}",
    "mac": "64位小写hex编码的HMAC-SHA256",
    "kid": "k1"
  }
}
```

#### 正式回执 `Receipt`（19 字段）与 HMAC-SHA256 签名铁律（对齐 `client.rs:347-415` & `signing.rs:58-70`）
- **签名算法**：
  1. 构造如下 19 字段的 `Receipt` 结构体，先经 `serde_json::to_value(&receipt)` 转为规范 `serde_json::Value`（默认 `BTreeMap` 字典序键排列），再 `serde_json::to_string(&canonical_val)` 得到紧凑无换行 JSON 字符串 `payload`；
  2. 计算 `mac = hex::encode(HMAC_SHA256(PM_VERIFY_RECEIPT_KEY, b"pm-verifier-v1\n" || payload.as_bytes()))`。
- **`pm-host` 端严苛校验的 7 条绑定不变量（违反任意一条即验签失败）**：
  1. `Receipt` 内嵌的 11 个请求字段必须与 `view["request"]` 逐字段 100% 相等；
  2. `lease_id` 必须严格匹配 `^lease-[0-9a-f]{16}$`（总长 22 字节，小写十六进制，且不可为 `lease-0000000000000000`）；
  3. `epoch >= 1`，`attempt` 在 `1..=0xffff_ffff` 之间，且 **`receipt["attempt"] == view["attempts"]`**（注意：若内部发生了跨家用机透明无损重派/OOM 升档，对外呈现给 `view["attempts"]` 和 `receipt["attempt"]` 的权威尝试序号必须保持严格同步！）；
  4. `worker_id`：当 `pm-host` 配置 `PM_VERIFY_WORKER_ID="*"` 且 `capability` 为 `lean4:l1` / `lean4:l1-glue` 时，接受任意合法标识符（`1..=128` 字节 `[A-Za-z0-9-_:.]`）；对于 `lean4:l2`、`lean4:axioms`、`lean4:certificate` 等非 L1 档位，`pm-host` 要求 `receipt["worker_id"] == PM_VERIFY_WORKER_ID`（因此 `pmev-arbiter` 在签发非 L1 档位回执时应填充配置的 `canonical_trusted_worker_id`！）；
  5. **`(outcome, trusted, failure_class)` 仅允许以下 4 种合法组合**（其余任何组合在 `client.rs:402` 直接报错）：
     - 通过：`("passed", true, null)`
     - 证明被拒（语法/类型/公理违规）：`("failed", true, "proof_rejected")`
     - 未运行：`("not_run", false, null)`
     - 基础设施/超限故障：`("infra_fault", true 或 false, "resource_limit" | "timeout" | "environment")`
  6. `detail` 为 `null` 或长度 `<= 4096` 字节的 UTF-8 字符串（截断时注意字符边界！）。
  7. **防自验证（Anti-Self-Verification）**：若 `submitter_member_id` 非空，执行该任务的社区边缘节点所属 `member_id` 严禁等于 `submitter_member_id`。

---

### 2.2 下游可信内核接口契约：`fast-lean-kernel --serve-kproof` & `leck`

新验证器的中心终审模块 `pmev-arbiter` 直接通过子进程管道调用本机已有的 `fast-lean-kernel` 二进制：

1. **启动常驻预热守护进程**：
```bash
fast-lean-kernel \
  --olean Mathlib \
  --olean ResearchSupport.Defs \
  --lean-path "${BASE_LEAN_PATH}:${LEAN_SYS_LIB}" \
  --serve-kproof \
  --kproof-root "/var/lib/pmev/kproof_staging" \
  --allowed-axioms "propext,Classical.choice,Quot.sound" \
  -j 8
```
2. **探活握手（stdin -> stdout 单行 JSONL，单行上限 1 MiB）**：
   - 发送：`{"cmd":"ping","id":"boot-1"}\n`
   - 期望响应含 `"ok":true` 与协议标识。
3. **增量证明凭证毫秒级终审**：
   - 将边缘节点回传（并经前置静态/题面契约核对）的 `.kproof` 原子写入 `/var/lib/pmev/kproof_staging/<job_hash>.kproof`（常规文件，严禁软链，大小 `<= 256 MiB`）；
   - 发送单行 JSONL：
     ```json
     {"cmd":"check","id":"vj_0123...","kproof":"vj_0123.kproof","allowed_axioms":["propext","Classical.choice","Quot.sound"],"roots":["ProofMesh.Node_n42.goal"],"threads":4}
     ```
   - 解析单行 JSONL 响应（对齐 `fast-lean-kernel/src/daemon.rs:76-92`）：
     ```json
     {"ok":true,"outcome":"accepted","exit_code":0,"decls":14,"elapsed_ms":19,"parse_ms":3,"used_axioms":["propext","Classical.choice"],"disallowed_axioms":[],"error":null,"id":"vj_0123..."}
     ```
   - `fast-lean-kernel` 在每次 `check` 返回前已自动调用 `rollback_after_check()` 无条件回滚 `GlobalArena` 至干净基座检查点，零状态污染！
4. **题面定义等价双重锁（防止边缘客户端篡改源码后再导出合法但跑偏题面的 `.kproof`！）**：
   - **关键安全闭环**：如果边缘家用机把待证目标从 `1 + 1 = 3` 偷偷改成 `1 + 1 = 2` 编译并导出 `.kproof`，单看 `.kproof` 本身是类型合法的！中心 `pmev-arbiter` 如何 100% 识破？
   - **双保险机制**：
     - **锁 A（`leck goal` / 冻结目标类型 AST 比对）**：中心用预热的 `goal-env`（或轻量受控前端）将 `pm-host` 下发的权威 `signatures` / `proofMeshFrozenType` 编译成权威目标类型 `Expr_expected`（仅几百字节，毫秒级完成且按 `work_id + work_version` 缓存！），在中心直接比对边缘上传的 `.kproof` Constant 表中目标定理的 `ty` 与 `Expr_expected` 逐节点 `alpha-equiv` / 内核 `is_def_eq`！
     - **锁 B（`KProof` 传递依赖白名单）**：核查 `.kproof` 引用的一切外部常量均落在该任务 `allowed_imports` 导出的合法常量符号集合内，严禁跨权偷引未授权模块定理。

---

## 第 3 章：新建独立仓库的工程目录结构与单向 Crate 分层

建议新建仓库名：**`ProofMesh-Edge-Verifier`**（Cargo workspace，Rust Edition 2021/2024，MSRV 1.85+，仿照 `ProofMesh` 设 `xtask check-layers` 编译期强校验单向依赖，杜绝循环引用）。

```text
ProofMesh-Edge-Verifier/
├── Cargo.toml                         # Workspace 根配置 (opt-level=3, lto="thin"/"fat")
├── DESIGN_BLUEPRINT.md                # 本文档（架构单一事实源 SSOT）
├── deploy/
│   ├── systemd/
│   │   ├── pmev-server.service        # 中心协调与终审网关服务
│   │   ├── pmev-supernode.service     # 可选区域种子/缓存汇聚节点
│   │   └── pmev-worker.service        # Linux 社区/云支援节点守护服务
│   ├── caddy/Caddyfile.example        # 外部 Worker TLS/HTTP2 反代模板
│   └── scripts/
│       ├── cook_base_pack.py          # 剥离 .server/.ilean/.private + 39-bit 预重定位 + 生成 .obao
│       └── install_home_worker.sh     # 社区家用机零 Docker 一键安装脚本 (Linux & WSL2)
├── preload/
│   └── aegis_mmap_lock.c              # ~150 行 C LD_PRELOAD 钩子：锁死 [64GB,448GB) 零重定位池
├── crates/
│   ├── pmev-contract/                 # [Layer 0] 零 I/O 纯协议与领域模型
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── pm_v1.rs               # 100% 镜像 pm-host 的 Request/Receipt/LeanPayload/SignedReceipt
│   │       ├── edge_v2.rs             # 新一代边缘协议 (分档容量、缓存摘要、混合依赖包、KProof/Quorum)
│   │       ├── tier.rs                # T1_16G / T2_32G / T3_64G / T4_128G+ 内存与算力分级模型
│   │       └── kproof_meta.rs         # KPRF\x01 魔数、头部常量表与 SHA256/BLAKE3 零拷贝快检
│   │
│   ├── pmev-store/                    # [Layer 1] SQLite WAL 高并发持久化引擎 (彻底取代 queue.json)
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── schema.sql             # jobs, attempts, workers, cas_manifests, quorum_votes, spot_audits
│   │       ├── job_repo.rs            # 无全局文件锁的微秒级入队/派单/续租/升档/幂等回执落库
│   │       └── worker_repo.rs         # 节点贝叶斯信誉分、隔离黑名单、在线心跳与容量账本
│   │
│   ├── pmev-cas/                      # [Layer 1] 多级零出网费 .olean CAS 与 P2P 分发层
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── relocator.rs           # Lean 4 compact.cpp .olean 离线 39-bit Buddy-Slot 指针重定位器
│   │       ├── packfile.rs            # Sub-DAG Packfile (.ltoc + .lcas) 打包与 Zstd 共享字典压缩
│   │       ├── bao_verify.rs          # BLAKE3 16KiB Chunk Group 流式内存校验器 (防 P2P 投毒 RCE)
│   │       ├── p2p_swarm.rs           # 基于 iroh-blobs 的同 ISP 限速 P2P + NAT 类型分级裁剪
│   │       ├── r2_fetcher.rs          # Cloudflare R2 / GitHub Release / HTTP2 Coalesced Range 回源器
│   │       └── fetch_policy.rs        # “算力换带宽”动态阈值决策器 (发 .olean 还是发几 KB .lean 自编)
│   │
│   ├── pmev-scheduler/                # [Layer 2] 算存亲和调度、100G 分级弹射与反作弊治理引擎
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── digest.rs              # BinaryFuse8 静态基线 + Delta+/Delta- 动态缓存摘要
│   │       ├── chbl_router.rs         # WeightedMinHash + 有界负载一致性哈希 + 最小缺失字节路由
│   │       ├── custody.rs             # Proof-of-Cache-Custody 随机 4KB 切片哈希挑战器
│   │       ├── escalation.rs          # OOM 零惩罚自动升档状态机 (T1 -> T2 -> T3 -> T4)
│   │       ├── quorum_das.rs          # 100G 超大证明分片的 2-of-3 异构盲算投票 + 5% 随机调卷器
│   │       └── stealth_canary.rs      # 克隆真实任务上下文的 AST 隐蔽语义突变金丝雀引擎
│   │
│   ├── pmev-arbiter/                  # [Layer 2] 中心可信内核终审池与 HMAC 签发器
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── kernel_pool.rs         # 常驻 fast-lean-kernel --serve-kproof 多进程池与崩溃自愈
│   │       ├── statement_lock.rs      # 基于预热 goal-env / 冻结签名 AST 的题面防篡改核验器
│   │       ├── guard_v2.rs            # 兼容并加固原 guard.rs / probe.rs 的前置冻结绑定转换器
│   │       └── receipt_signer.rs      # pm-verifier-v1\n 域前缀 HMAC-SHA256 持久化签名器 (支持密钥轮转)
│   │
│   ├── pmev-sandbox/                  # [Layer 1 - 边缘侧] 家用机保命沙箱与防逃逸执行器
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── linux_cgroup.rs        # cgroup v2 MemoryMax + ZRAM 探测 + 500ms PSI & dRSS/dt 斜率熔断
│   │       ├── linux_ns.rs            # unshare(USER|NET|MNT|PID) 物理断网 + Landlock/seccomp + RLIMIT_FSIZE
│   │       ├── windows_job.rs         # Windows JobObject 内存硬顶 / WSL2 沙箱桥接
│   │       ├── workspace_asm.rs       # 0ms Hardlink 从本地只读 CAS 拼装虚拟 .lake/build 目录树
│   │       └── kproof_exporter.rs     # 受控编译 .lean -> 内存/临时 .olean -> 提取 KPRF\x01 / 流式自验
│   │
│   ├── pmev-server/                   # [Layer 3 - 中心主程序] 双监听协调与终审网关
│   │   └── src/
│   │       ├── main.rs
│   │       ├── internal_api.rs        # :8791 面向 pm-host 的 100% 兼容门面 + Shadow 比对器
│   │       ├── edge_api.rs            # :8792 面向万级边缘家用机的 HTTP2/QUIC 高并发接口 (10k+ 连接)
│   │       └── admin_metrics.rs       # Prometheus 指标、节点分层大盘、毒题/金丝雀审计接口
│   │
│   └── pmev-worker/                   # [Layer 3 - 边缘客户端] 社区家用机轻量单二进制守护程序
│       └── src/
│           ├── main.rs                # CLI: enroll / start / status / benchmark / cache-clean / upgrade
│           ├── loop_runner.rs         # 容量自检 -> 心跳/质询应答 -> 长轮询领单 -> 沙箱执行 -> 凭证回传
│           └── self_updater.rs        # 基于 Ed25519 签名清单 + SHA256 锁定的安全自升级
└── tests/
    ├── compat_pm_host_e2e.rs          # 直接复制 pm-host 的 verify_signed_status 逻辑做 100% 契约回归测试
    ├── canary_stealth_test.rs         # 验证金丝雀与真实任务在全部协议字段分布上的不可区分性
    └── monster_100g_escalation.rs     # 模拟 T1 OOM 自动无损升档 T4 及超大证明 Quorum+DAS 抽调闭环
```

**单向依赖编译门禁**：
- `pmev-contract` 不依赖任何内部 crate；
- `pmev-store`、`pmev-cas`、`pmev-sandbox` 仅依赖 `pmev-contract`；
- `pmev-scheduler`、`pmev-arbiter` 仅依赖 `pmev-contract` + `pmev-store` + `pmev-cas`；
- `pmev-server` 组装中心侧 crates；`pmev-worker` 组装 `pmev-contract` + `pmev-cas` + `pmev-sandbox`。**中心服务端代码与边缘客户端严格物理分离，绝不把服务端签名逻辑编进客户端二进制！**

---

## 第 4 章：核心状态存储（SQLite WAL）与新一代边缘协议（`pmev-edge-v2`）

### 4.1 彻底废除 `queue.json`：高并发 SQLite WAL 核心表设计（`pmev-store`）

旧版 `ProofMesh-Verifier` 每次续租或领单都锁死重写整份 `queue.json`，超过百台机器即卡死。新仓 `pmev-store` 采用 **`SQLite 3.45+ WAL` 模式**（`journal_mode = WAL`、`synchronous = NORMAL`（回执签发事务单独 `EXTRA/FULL` 或落独立 `0600` 侧车防掉电丢失）、`busy_timeout = 5000`、`mmap_size = 268435456`），1 写连接（微批队列合并提交，单秒可吞吐 >15,000 次状态更新）+ N 读连接池：

```sql
-- 1. 统一验证作业主表（承载 Formal L1 / Draft / L2 / 模块构建 / 100G 分片）
CREATE TABLE IF NOT EXISTS jobs (
    request_id          TEXT PRIMARY KEY,
    schema_version      INTEGER NOT NULL DEFAULT 1,
    project_id          TEXT NOT NULL,
    bench_id            TEXT NOT NULL,
    manifest_version    TEXT NOT NULL,
    work_id             TEXT NOT NULL,
    work_version        INTEGER NOT NULL,
    delivery_id         TEXT NOT NULL,
    capability          TEXT NOT NULL,        -- 'lean4:l1', 'lean4:l1-draft', 'lean4:l2', ...
    environment_id      TEXT NOT NULL,
    content_sha256      TEXT NOT NULL,
    request_envelope    TEXT NOT NULL,        -- 原始 11 字段 JSON，确保 /v1/status 逐字节原样返回
    payload_path        TEXT NOT NULL,        -- 大源码落盘 blobs/payloads/<sha256>.zst，不撑爆 DB 页
    submitter_member_id TEXT,                 -- 防自验证硬约束
    allow_sorry         INTEGER NOT NULL DEFAULT 0,

    -- 调度与分级弹射字段
    required_closure_id TEXT NOT NULL,        -- Import DAG 闭包哈希
    minhash_a1          INTEGER NOT NULL,     -- 字节加权语义锚点 1..3 (用于 CHBL 亲和路由)
    minhash_a2          INTEGER NOT NULL,
    minhash_a3          INTEGER NOT NULL,
    min_memory_tier     INTEGER NOT NULL DEFAULT 1, -- 1=T1_16G, 2=T2_32G, 3=T3_64G, 4=T4_128G+
    est_peak_ram_mb     INTEGER NOT NULL DEFAULT 4096,
    verification_mode   TEXT NOT NULL DEFAULT 'kproof_central'
                        CHECK (verification_mode IN ('draft_raw', 'kproof_central', 'quorum_das')),
    quorum_required     INTEGER NOT NULL DEFAULT 1, -- 普通 KProof 中心终审只需 1 节点；超大免传分片需 2 或 3

    -- 对外兼容 pm-host 的生命周期状态
    state               TEXT NOT NULL DEFAULT 'queued'
                        CHECK (state IN ('queued', 'leased', 'verifying_central', 'awaiting_quorum', 'completed', 'exhausted')),
    authoritative_attempts INTEGER NOT NULL DEFAULT 0, -- 严格对齐 Receipt.attempt (OOM 升档不递增此值！)
    infra_oom_escalations  INTEGER NOT NULL DEFAULT 0, -- 记录 OOM 升档次数
    max_attempts        INTEGER NOT NULL DEFAULT 3,

    -- 终态结果与持久化签名回执
    outcome             TEXT,                 -- 'passed', 'failed', 'infra_fault', 'not_run'
    failure_class       TEXT,                 -- 'proof_rejected', 'resource_limit', 'timeout', 'environment'
    trusted             INTEGER NOT NULL DEFAULT 0,
    detail              TEXT,
    winner_worker_id    TEXT,
    winner_lease_id     TEXT,
    winner_epoch        INTEGER,
    signed_payload      TEXT,                 -- Canonical Receipt JSON
    signed_mac          TEXT,                 -- 64-char hex HMAC-SHA256
    signed_kid          TEXT,

    created_at_ms       INTEGER NOT NULL,
    updated_at_ms       INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_jobs_dispatch
    ON jobs (state, capability, min_memory_tier, created_at_ms)
    WHERE state IN ('queued', 'awaiting_quorum');

-- 2. 执行租约与多机 Quorum 选票表
CREATE TABLE IF NOT EXISTS job_leases (
    lease_id            TEXT PRIMARY KEY,     -- 严格格式 'lease-' || 16位小写hex
    request_id          TEXT NOT NULL REFERENCES jobs(request_id) ON DELETE CASCADE,
    worker_id           TEXT NOT NULL,
    member_id           TEXT,
    ip_prefix_16        TEXT NOT NULL,        -- 用于 Quorum 强制跨 /16 网段异构防女巫
    epoch               INTEGER NOT NULL,
    attempt_no          INTEGER NOT NULL,
    is_canary           INTEGER NOT NULL DEFAULT 0,
    canary_mutation_kind TEXT,                -- 若为隐形金丝雀，记录注入的必败突变类型
    lease_state         TEXT NOT NULL DEFAULT 'claimed'
                        CHECK (lease_state IN ('claimed', 'started', 'submitted', 'expired', 'declined', 'oom_escalated')),
    kproof_sha256       TEXT,
    kproof_size_bytes   INTEGER,
    public_olean_sha256 TEXT,
    local_receipt_hash  TEXT,                 -- quorum_das 模式下的确定性 Receipt v1 摘要
    bao_root_hash       TEXT,                 -- 边缘本地暂存 24h 大证明体的 BLAKE3 Bao 根
    acquired_at_ms      INTEGER NOT NULL,
    expires_at_ms       INTEGER NOT NULL
);

-- 3. 边缘家用机注册、资源分档与贝叶斯信誉表
CREATE TABLE IF NOT EXISTS workers (
    worker_id           TEXT PRIMARY KEY,     -- 'edge-' || 12位hex
    member_id           TEXT NOT NULL,
    display_name        TEXT,
    memory_tier         INTEGER NOT NULL,     -- 1..4
    total_ram_mb        INTEGER NOT NULL,
    sandbox_cap_ram_mb  INTEGER NOT NULL,
    zram_cap_mb         INTEGER NOT NULL,
    cpu_logical_cores   INTEGER NOT NULL,
    nat_type            TEXT NOT NULL,        -- 'public_v6', 'public_v4', 'cone', 'symmetric'
    uplink_kbps         INTEGER NOT NULL,
    isp_region_tag      TEXT NOT NULL,        -- 如 'CN-East-CT', 'US-West' (同城同 ISP P2P 优先)
    iroh_node_id        TEXT,                 -- Ed25519 QUIC P2P EndpointId

    -- 贝叶斯信誉与反作弊状态
    trust_state         TEXT NOT NULL DEFAULT 'probation'
                        CHECK (trust_state IN ('probation', 'active', 'high_trust', 'quarantined')),
    canary_passed       INTEGER NOT NULL DEFAULT 0,
    canary_failed       INTEGER NOT NULL DEFAULT 0,
    custody_passed      INTEGER NOT NULL DEFAULT 0,
    custody_failed      INTEGER NOT NULL DEFAULT 0,
    spot_audit_passed   INTEGER NOT NULL DEFAULT 0,
    spot_audit_failed   INTEGER NOT NULL DEFAULT 0,
    last_seen_at_ms     INTEGER NOT NULL
);

-- 4. 模块编译画像与全局 CAS 索引表（驱动“算力换带宽”与亲和调度）
CREATE TABLE IF NOT EXISTS module_artifacts (
    module_key          TEXT PRIMARY KEY,     -- BLAKE3(toolchain || base_id || mod_name || src_sha256 || deps_keys)
    module_name         TEXT NOT NULL,
    environment_id      TEXT NOT NULL,
    source_zst_bytes    INTEGER NOT NULL,
    public_olean_bytes  INTEGER NOT NULL,     -- 剥离 .private/.server/.ilean 后的核心体积
    bao_root_hash       TEXT NOT NULL,
    packfile_id         TEXT,                 -- 归属的 64MB Sub-DAG Packfile (若有)
    packfile_offset     INTEGER,
    r2_object_url       TEXT NOT NULL,        -- Zero-Egress R2 / Release 下载地址
    median_compile_ms   INTEGER NOT NULL,     -- 历史编译中位耗时
    median_peak_rss_mb  INTEGER NOT NULL      -- 历史编译峰值内存
);
```

---

### 4.2 新一代边缘节点通信协议（`pmev-edge-v2`，监听外部 `:8792`）

完全抛弃旧版只能塞 128 个模块名的 HTTP Header 和 128 并发连接锁。外部端口开启 HTTP/2 Multiplexing（单机轻松承载 **20,000+ 并发空闲家用机连接**）：

1. **`POST /edge/v2/heartbeat`（每 15 秒一次）**：
   - **上行**：携带硬件实时可用余量（`free_ram_mb`、`sandbox_slots_free`）、P2P 端点状态、增量缓存变更集 `delta_added: Vec<u64>` / `delta_evicted: Vec<u64>`（每 5 分钟附带一次约 200~450 KB Zstd 压缩的 `BinaryFuse8` 基线摘要），以及上一轮服务器下发的 **缓存持有挑战应答 `custody_response: Hex(BLAKE3(nonce || 4KB_slice))`**。
   - **下行**：返回当前节点信誉状态、主动排空指令 `drain: bool`、下一轮新的随机 **缓存持有挑战 `{module_key, byte_offset, nonce}`**，以及波谷期推荐预热的微种子 Packfile 列表。

2. **`POST /edge/v2/claim`（HTTP/2 异步长轮询，最长等待 25s，零线程阻塞）**：
   - 节点仅在本地沙箱预算充足时发起请求。
   - 服务端使用基于 `tokio::sync::Notify` 的分档就绪队列 + `chbl_router` 算存亲和匹配：
     - 先判定是否到了该节点的 **隐形金丝雀抽检周期**（新节点首单必测；`probation` 每 5 单一测；`active` 每 15 单随机泊松抽测；`high_trust` 每 40 单抽测）。若是，由 `stealth_canary` 实时从真实任务克隆生成隐蔽必败单下发（协议格式与普通单 **100% 逐字段同构**！）。
     - 否则匹配满足 `worker.memory_tier >= job.min_memory_tier`、`worker.member_id != job.submitter_member_id` 且缺失字节代价 $J(i)$ 最小的作业，返回：
     ```json
     {
       "lease": {
         "lease_id": "lease-000000000001a4f2",
         "request_id": "vj_0123...",
         "epoch": 1,
         "attempt": 1,
         "expires_at_ms": 1766660000000
       },
       "execution_spec": {
         "capability": "lean4:l1",
         "toolchain": "leanprover/lean4:v4.36.0",
         "allow_sorry": false,
         "memory_cap_mb": 14336,
         "zram_cap_mb": 12288,
         "fsize_cap_mb": 2048,
         "timeout_secs": 300,
         "max_heartbeats": 400000,
         "delivery_mode": "kproof_upload_under_16mb"
       },
       "dependency_plan": {
         "base_packs": [
           {"pack_id": "mathlib-v436-fc4f59", "bao_root": "...", "r2_url": "...", "p2p_peers": ["..."]},
           {"pack_id": "grh-public-v436-e12", "bao_root": "...", "r2_url": "...", "p2p_peers": ["..."]}
         ],
         "precompiled_modules": [
           {"module": "Conjectures.Heavy.FFTBase", "bao_root": "...", "size": 14200000, "r2_url": "...", "p2p_peers": ["..."]}
         ],
         "compile_from_source_modules": [
           {"module": "Conjectures.Goldbach.LightLemma1", "source_zst_b64": "...", "expected_public_olean_blake3": "..."}
         ]
       },
       "target_payload": {
         "assembled_lean_source_zst_b64": "...",
         "target_constants": ["ProofMesh.Node_n42.goal"],
         "frozen_type_check_snippet": "..."
       }
     }
     ```
   - 看清楚 `dependency_plan` 的精妙之处：**服务端直接在派单包里把“静态零出网大基座（`base_packs`）”、“重算力预编译依赖（`precompiled_modules`）”和“算力换带宽的几 KB 源码自编依赖（`compile_from_source_modules`）”一次性规划完毕！**

3. **`POST /edge/v2/renew`（租约续期 + 实时内存遥测上报）**：
   - 每 30s 上报当前编译阶段（`fetching_deps` / `compiling_local_deps` / `elaborating_target` / `exporting_kproof`）、实时峰值 `rss_mb`、`zram_used_mb`、`psi_some_avg10`。

4. **`POST /edge/v2/submit-result`（分流提交结果）**：
   - **分支 A（编译报错 / 证明不通过）**：上传脱敏编译器错误诊断（`<= 4096 B`）。（注：若为 Formal 队列且由半信任节点上报 `Failed`，为防恶意节点故意把别人的真证明谎报为 `Failed` 捣乱，服务端对首次 `Failed` 自动触发一次异构高信誉节点复核，两次均 `Failed` 才签发权威 `proof_rejected` 回执！）
   - **分支 B（沙箱触发内存墙 OOM / PSI 死抖熔断）**：上传 `status = "oom_exceeded_tier"` + 实测触顶曲线。服务端校验合理后**不罚没节点信誉、不增加作业 `authoritative_attempts`**，立即将作业 `min_memory_tier` 升一档重新入队弹射给大内存机器！
   - **分支 C（编译通过，且 `.kproof <= 16 MiB` —— 覆盖 98% 日常任务）**：随 Multipart / 流式直接上传压缩后的 `.kproof`（通常 200 KB ~ 2 MB）。请求挂起或转入 `verifying_central`，由中心 `pmev-arbiter` 送入内存常驻的 `fast-lean-kernel --serve-kproof` + `statement_lock` 在 **20~300 ms** 内完成 100% 数学零信任终审并落盘 HMAC 回执！
   - **分支 D（编译通过，但属于 100 GB 级巨兽分片，`.kproof > 16 MiB`）**：边缘节点自动切换本地 `fast-lean-kernel --lazy-proofs --receipt-out` 流式自验，仅上传 **20 KB 公共签名 `.olean` + 1 KB `Receipt v1` + 本地暂存 `.kproof` 的 `bao_root_hash`**，进入服务端 `quorum_das` 多机对碰与 5% 随机调卷状态机。

---

## 第 5 章：`.olean` 零主站带宽架构与 39-bit 零重定位工程规范

### 5.1 构建入库塑形流水线（`deploy/scripts/cook_base_pack.py` + `pmev-cas::relocator`）

每当基线库（Mathlib / GRH / BSD / 成批沉淀的社区定理）发布新 Epoch 快照时，执行以下 4 步离线 Cooking：

1. **无损侧车剥离（立砍 65%~70% 体积）**：
   - 彻底丢弃 `.ilean`、`.olean.server`、`.c`；
   - 对于已通过中心权威核验的上游定理模块，将其庞大的私有证明体 `.olean.private` 剥离至中心冷归档桶（仅在未来需要全库从零重放审计时才拉取），**边缘分发包仅打包公共接口 `.olean` + 元编程字节码 `.ir`**！
2. **39-bit 黄金虚存窗离线预重定位（`pmev-cas/src/relocator.rs`）**：
   - 读取 `.olean` v2 头部（前 88 字节：Magic `"olean"`、Version、Flags、40B `githash`、Offset 80 处的 `uint64_t saved_base_addr`）。
   - 在黄金虚拟地址区间 **`[0x10_0000_0000, 0x70_0000_0000)`（64 GB ~ 448 GB，总宽 384 GB，100% 兼容 x86_64 47-bit 与 ARM64 39-bit Linux 内核！）** 内，按模块名的确定性无碰撞分配表赋予 `new_base_addr`（每个模块分配 `next_power_of_two(file_size * 2)` 的 Buddy-Padded Slot，例如 350 KB 模块占 1 MB 虚拟槽位，384 GB 足以无碰撞容纳 **200,000+ 个模块**，且单模块跨小版本体积微增绝不挤歪其他模块基址！）。
   - 复用 Lean `compact.cpp` 对象遍历规则（8 字节对齐，按 `m_tag` 和 `m_other` 精确定位每一个非标量 `lean_object*` 指针槽位），将内部指针统一加上位移差 $\Delta = \text{new\_base\_addr} - \text{old\_base\_addr}$，覆写 Offset 80 的 `base_addr`，确保边缘加载 **`slide == 0` 恒成立**！
3. **支配树超块聚合与共享字典压缩（`pmev-cas/src/packfile.rs`）**：
   - 将强共现模块按拓扑序按 4KB 页对齐聚合成 32~64 MB 的 `.lcas` 数据包（附带 ~500 KB 的 `.ltoc` 索引表，记录每个模块在包内的 `(offset, len, blake3_hash, target_base_addr)`），使用针对 `.olean` 预训练的 112 KB Zstd 共享字典高比压缩。
4. **生成 `bao` 16KiB Outboard 哈希树并推入 Cloudflare R2**：
   - 使用 `bao-tree` crate（Chunk Group = `16 KiB`，元数据体积仅原文件的 **0.39%**）生成 `.obao` 校验树，由主站 Ed25519 私钥对 `.ltoc` 清单签名后上传至 Cloudflare R2（开启 `Cache-Control: public, max-age=31536000, immutable`）。

### 5.2 边缘端 150 行 `LD_PRELOAD` 锁池与 `0ms` 硬链接沙箱组装

1. **`preload/aegis_mmap_lock.c`（零改 Lean 编译器源码实现 100% 零重定位）**：
   - 使用 `__attribute__((constructor))` 在 `lean` 进程进入 `main()` 之前，一次性执行：
     `mmap((void*)0x1000000000ULL, 0x6000000000ULL, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);`
     （仅在内核页表预占虚拟区间阻止 glibc/jemalloc/ASLR 乱塞堆块，**物理内存消耗严格为 0 字节**！）。
   - 拦截针对 `.olean` 文件描述符且带非零 hint `addr`（落在 `[64GB, 448GB)` 内）的 `mmap()` 调用，自动补上 `MAP_FIXED` 精确落位——在 x86_64 与 ARM64 上同时达成 **0.00% 指针重定位率、100% 多进程只读干净页共享**！
2. **本地只读 CAS 落盘与 `0ms` 沙箱目录树拼装（`workspace_asm.rs`）**：
   - 所有校验通过的 `.olean` 与 `.ir` 统一存储在宿主机 `/var/lib/pmev-worker/cas/<blake3_prefix>/<blake3>`，权限设为 `0444` 只读（Linux 6.1+ 可选开启 `fs-verity` 防本地意外覆写）。
   - 每次领到新任务时，在临时沙箱目录 `/tmp/pmev-job-<lease_id>/lib/` 下通过 **`linkat()` 硬链接** 在 `< 3 ms` 内拼出完整 `LEAN_PATH` 视图，任务结束直接 `rm -rf` 临时目录，CAS 原件毫发无损且全程驻留 OS Page Cache！

---

## 第 6 章：100 GB 雷霆大证明与恶意逻辑炸弹的端到端防御状态机

为了防止任何单点 100 GB 巨型证明摧毁社区家用机或打爆带宽，按如下状态机精确运转：

```text
                       [新任务入队 POST /v1/enqueue-lean]
                                      │
                   ┌──────────────────┴──────────────────┐
        [静态复杂度预检 (源码特征 / import 规模)]        │
        ├─ 命中高危重内存特征 ──► 直设 min_memory_tier = T3_64G / T4_128G
        └─ 常规任务 ───────────► 设 min_memory_tier = T1_16G (社区家用机主力池)
                                      │
                                      ▼
               [家用机 T1/T2 禁网沙箱执行 (内存硬顶 <= 50% 宿主 RAM)]
         ┌────────────────────────────┼────────────────────────────┐
         ▼                            ▼                            ▼
 [情况1: 恶意死循环爆炸]      [情况2: 正常重证明内存超档]    [情况3: 编译成功产出证明]
 dRSS/dt > 2GB/s 且压缩差     触碰 cgroup MemoryMax 或       ├─ .kproof <= 16 MiB (98%):
 或写盘超 RLIMIT_FSIZE 2GB    PSI > 20% 持续 60s 主动停机        直传中心 --serve-kproof
         │                            │                         50ms 终审 -> 签发 HMAC!
         ▼                            ▼                      └─ .kproof > 16 MiB (超大证明):
 直接判 Failed(proof_rejected)  零惩罚上报 oom_exceeded_tier     1. 本地跑 --lazy-proofs 自验
 保护宿主机零卡顿！             不扣 authoritative_attempts!     2. 仅回传 20KB 签名 + 1KB 收据
                                自动 min_memory_tier += 1        3. 自动补派 2 台异网段机器盲算
                                无损弹射至 T3(64G) -> T4(母舰)!   4. 3票收据一致 + 5% 随机抽调原件
                                                                    通过后签发权威 HMAC!
```

### 面向未来超大型课题的增值扩展接口（不破坏现有 `pm-host`，为摆脱 `merge.rs` 2 MiB 单文件上限铺路）
虽然 `ProofMesh` 现阶段在 L2（`merge.rs:153`）仍会把子引理拼成 `<= 2 MiB` 单文件送检，但我们的新验证器在 `pmev-contract` 中**原生内置一项增强能力 `capability = "lean4:dag-l2"`**：
- 当未来 `ProofMesh` 需要突破 `2 MiB` 单文件上限攻克百 MB/百 GB 级大型工程时，`pm-host` 无需再调用 `merge.rs` 拼单文件，只需把任务下各 `VERIFIED` 节点的模块化列表 `(module_name, source, deps)` 作为 DAG Manifest 发给新验证器的 `/v1/enqueue-dag`；
- 新验证器自动利用 **`Prop` 定理封口** 将几百个子模块并行分发给上百台家用机编译：每台家用机本地消化分片的重型证明体，跨节点仅交换 **20 KB 的公共签名 `.olean`**，最终合拢产出一套完整的模块化 `.kproof` 树直接喂给 `ProofMesh-Adapter-Goldbach` 的 `submit_format="kproof"` 快车道！**届时 `pm-host` 只需加一个 50 行的特性开关分支，零旧逻辑破坏即可解锁无限规模大证明！**

---

## 第 7 章：八阶段里程碑开发路线图（M0 ~ M7 落地执行计划）

> **致克劳德小姐的迭代原则**：**严禁闷头写完 8 个 crate 再联调！** 每一个 Milestone 结束时都必须产出可独立编译、全绿通过 `cargo test --workspace` 并能与真实二进制对打的可运行切片。

### Milestone 0（第 1 周前半）：工程骨架、单向分层门禁与 `pm-verifier-v1` 100% 契约克隆
- **核心任务**：
  1. 初始化 Cargo Workspace 与 8 个 crate 空壳，编写 `xtask check-layers` 锁死单向依赖。
  2. 在 `pmev-contract::pm_v1` 中实现 `Request`、`ExecutionLease`、`Receipt`、`SignedReceipt`、`VerifierLeanPayload`，以及 `pmev-arbiter::receipt_signer`（严格使用 `b"pm-verifier-v1\n"` 域前缀）。
  3. 编写 `tests/compat_pm_host_e2e.rs`：**直接把 `ProofMesh` 主仓 `client.rs:280-415` 的 `verify_signed_status` 验签函数逐行复制进集成测试作为裁判**，对所有状态（`queued`、`leased`、`exhausted`、`lean4:l1-draft` 无签名回包、Formal 4 种合法结果元组、密钥轮转 fallback key）跑 100% 模糊与边界测试。
- **验收门禁**：`compat_pm_host_e2e` 全部测试 100% 绿灯，确保上游零返工。

### Milestone 1（第 1 周后半 ~ 第 2 周）：`pmev-store` SQLite WAL 状态机 + `pmev-server` 双端口高并发底座
- **核心任务**：
  1. 落地 SQLite WAL 持久化层（`jobs`、`job_leases`、`workers`、`module_artifacts`），实现无全局文件锁的高并发入队、幂等重放（`enqueued`/`replayed`/`409`）、`same_host_plans` 本地文件兼容读取与清理。
  2. 实现 `pmev-server` 内部监听端口（`:8791`）与外部 HTTP/2 边缘监听端口（`:8792`，连接上限默认 `16,384`，彻底打破旧版 128 台机器枷锁）。
  3. 内置 **Shadow Proxy 模式**：可配置将 `:8791` 收到的请求同步异步镜像一份给旧 `pm-verifier-server`，自动记录两边结果对比日志。
- **验收门禁**：压测模拟 2,000 台虚拟 Worker 同时保持 25s 长轮询 + 500 QPS 状态查询，`pmev-server` 内存 `< 250 MB`、P99 响应 `< 5 ms`、零锁死。

### Milestone 2（第 3 周）：`pmev-arbiter` 接入 `fast-lean-kernel --serve-kproof` 中心零信任终审闭环
- **核心任务**：
  1. 实现 `kernel_pool.rs`：托管 $N$ 个常驻预热了基座 `.olean` 的 `fast-lean-kernel --serve-kproof --kproof-root ...` 守护子进程（自动 `ping` 探活、超时重启、8 MiB 脏流防护）。
  2. 实现 `guard_v2.rs` 与 `statement_lock.rs`：复刻并加固前置类型封存绑定（`proofMeshExecutorExpectedType`），确保在中心侧独立核对 `.kproof` 中导出目标常量的类型签名与 `pm-host` 下发的权威 `signatures` 完全定义等价，且传递公理严格属于 `{propext, Classical.choice, Quot.sound}`。
- **验收门禁**：构造 20 种红队攻击样本（篡改目标命题后导出的合法 `.kproof`、偷塞 `sorryAx`、偷塞自定义 `axiom`、`trustCompiler`/`native_decide` 绕过、重导出同名伪证），`pmev-arbiter` 拦截率 **100%（0 误放行）**，正常单题终审延迟 `< 80 ms`。

### Milestone 3（第 4 ~ 5 周）：`pmev-sandbox` & `pmev-worker` 家用机零死机客户端与安全自升级
- **核心任务**：
  1. 实现 Linux 双层保命沙箱（`cgroup v2` 50% RAM 硬顶 + ZRAM 探测 + 500ms 周期 `PSI` 与 `dRSS/dt > 2GB/s` 斜率熔断看门狗 + `RLIMIT_FSIZE = 2GiB` + `unshare` 物理禁网与挂载隔离 + `Landlock/seccomp`）及 WSL2/Windows `JobObject` 适配层。
  2. 实现 `kproof_exporter.rs`：在禁网沙箱内调用官方 `lean v4.36.0` 编译拼装源码并导出 `KPRF\x01` 凭证；若遇 `lean4:l1-draft`（`allow_sorry=true`）则走轻量草稿诊断流。
  3. 编写 `preload/aegis_mmap_lock.c` 锁死 `[64GB, 448GB)` 虚存池。
  4. 实现基于 Ed25519 签名 Release 清单的单二进制安全自升级器与一键安装脚本。
- **验收门禁**：在一台 16 GB 内存的桌面 Linux / WSL2 测试机上故意投喂 50 GB 内存爆炸死循环毒单，沙箱在 `< 3 秒` 内精准击毙子进程，宿主机桌面帧率与鼠标响应 **零卡顿**，且在沙箱内执行任意恶意元程序无法读取宿主机 PAT 或访问外网。

### Milestone 4（第 6 ~ 7 周）：`pmev-cas` 零主站带宽体系（65% 剥离 + 39-bit 重定位 + R2 + 算力换带宽 + `iroh` P2P）
- **核心任务**：
  1. 完成 `relocator.rs` 与 `cook_base_pack.py`：将 `Mathlib`、`GRH`、`BSD` 等大库剥离侧车、重定位至 `[64GB, 448GB)` Buddy-Slot、打包 `.ltoc/.lcas` + `.obao` 推入 Cloudflare R2 / GitHub Release。
  2. 实现 `fetch_policy.rs`（算力换带宽动态阈值：轻量社区模块直接下发几 KB `.lean` 源码由边缘自编入本地 CAS）。
  3. 集成 `iroh-blobs` 边缘 P2P Swarm：实现 `16 KiB` BLAKE3 `bao` 内存验签后落盘、同运营商优先匹配、`Symmetric <-> Symmetric` 中继禁令，以及 **20% 上行带宽硬限速 + RTT 抬升自动退避**。
- **验收门禁**：在 x86_64 与 39-bit ARM64 节点上同时加载重定位后的 `Mathlib + GRH` 基座，实测 `compact.cpp` 指针重定位次数为 **0**；100 台模拟边缘节点并发拉取 1 GB 新 `BSD` 扩展包，中心阿里云 OSS 公网出向流量为 **0 B**，P2P 投毒单字节篡改在 16 KiB 内 100% 检出丢弃。

### Milestone 5（第 8 周）：`pmev-scheduler` 算存亲和调度、隐形 AST 金丝雀与缓存持有挑战
- **核心任务**：
  1. 实现 `BinaryFuse8 + Delta` 缓存摘要、`WeightedMinHash + CHBL` 毫秒级亲和路由与 `Proof-of-Cache-Custody` 4KB 随机切片质询。
  2. 实现 `stealth_canary.rs`：克隆真实在途任务上下文生成无任何元数据破绽的 AST 语义突变必败金丝雀，联动贝叶斯信誉状态机（`probation -> active -> high_trust -> quarantined`）。
- **验收门禁**：1,000 节点 × 50 万模块规模下，单次派单决策耗时 `< 0.5 ms`；针对伪造全命中摘要节点的检出率 100%；黑盒审查金丝雀 JSON 与真实任务 JSON，无法通过任何元数据字段或正则区分。

### Milestone 6（第 9 ~ 10 周）：100 GB 雷霆大证明闭环（四档无损弹射 + 原地 `--lazy-proofs` + Quorum-DAS 抽调）
- **核心任务**：
  1. 实现 `escalation.rs`：当任务在 `T1_16G` / `T2_32G` 报 `oom_exceeded_tier` 时，保持 `authoritative_attempts` 不变，自动将 `min_memory_tier` 逐级抬升至 `T3_64G` 与 `T4_128G+`（接入主站 251G+768G zram 重装 Worker）。
  2. 实现 `quorum_das.rs`：针对 `.kproof > 16 MiB` 的巨型分片，开启边缘本地 `fast-lean-kernel --lazy-proofs` 流式自验 + 跨 `/16` 网段 2-of-3 盲算收据比对 + 24 小时内 5% 随机 `bao` 切片/整包抽调挑战。
  3. 同步交付 `POST /v1/enqueue-dag`（`lean4:dag-l2` 多模块 `Prop` 封口并行构建接口），为 `ProofMesh` 彻底解除 `merge.rs` 2 MiB 单文件紧箍咒做好准备。
- **验收门禁**：用现网曾冲上 `79.2 GiB` 的 64 分片顶分大证明实测：先落 16G 家用机不死机秒级无损弹射至重装节点稳过；多模块百 GB 级 `Prop` 封口测试任务在 20 台 16G 节点上并行通关，回传中心总流量 `< 50 MB`。

### Milestone 7（第 11 周）：线上影子双跑、灰度切流与旧 `ProofMesh-Verifier` 退役
- **阶段 1（3 天 Shadow 双跑）**：`pm-host` 主流量仍走旧 `:8791`，同时旁路镜像 100% 请求至新 `pmev-server`，自动比对数千笔裁决与回执验签，要求 **0 协议报错、0 健全性分歧**。
- **阶段 2（Draft 池先行切流）**：将社区家用机客户端平滑升级至 `pmev-worker`，接管全部 `lean4:l1-draft` 流量。
- **阶段 3（Formal L1 全量切流）**：将 `pm-host` 的 `PM_VERIFY_URL` 指向 `pmev-server`（设 `PM_VERIFY_WORKER_ID="*"`），正式释放万台社区家用机算力承接 L1 Formal 编译，中心 `pmev-arbiter` 零信任把关签发 HMAC！

---

## 第 8 章：定量落地预期（旧 `ProofMesh-Verifier` vs 新仓 `pm-aegis`）

- **主站阿里云 OSS 公网出向带宽账单**：
  - 旧架构：若开放千台家用机拉多库缓存或频繁重拉数 GB Docker 镜像，月出向流量达数百 TB（月烧数十万元）。
  - **新仓落地预期**：Mathlib 走官方 CDN + 自有大库（剥离 65% 后）走 Cloudflare R2 Zero-Egress + 同 ISP 限速 `iroh` P2P + 轻量模块算力换带宽 + 90% 亲和派单命中 $\implies$ **主站 OSS 公网出向带宽削减 > 99.8%（月均源站带宽账单压至 < ¥500）**。
- **社区家用机最大并发在线接入规模**：
  - 旧架构：硬编码 `128` 并发连接锁死 + `queue.json` 全量 `fsync` IOPS 瓶颈。
  - **新仓落地预期**：单台 16 核协调机 HTTP/2 + SQLite WAL 轻松稳定承载 **10,000 ~ 30,000 台同时在线社区家用机**。
- **半信任节点防作弊与数学健全性（Soundness）**：
  - 旧架构：`project_id="task-verify"` 明文泄漏，3 行代码 100% 伪造权威 HMAC 通过回执；P2P 传 `.olean` 有 RCE 风险。
  - **新仓落地预期**：**100% 数学完备零假阳性**（所有常规通过证明经中心 `fast-lean-kernel --serve-kproof` + 题面等价锁独立复核；百 GB 巨兽经异构盲算 Quorum + 5% DAS 调卷威慑；下行 `.olean` 经 `bao` 16KiB 验签 **0 RCE 暴露**）。
- **单节点磁盘占用与多库承载上限**：
  - 旧架构：每加一个大库镜像膨胀数 GB，HTTP 头最多表达 128 个模块。
  - **新仓落地预期**：家用机仅需贡献 **25 ~ 50 GB 本地盘**，即可靠 65% 侧车剥离 + 按需 CAS 块缓存流畅参与 **20 TB+ 全量多库（Mathlib + GRH + BSD + 数万社区定理）** 的任意验证任务。
- **任务端到端验证延迟与家用机存活率**：
  - 热缓存亲和命中任务：省去拉包，本地 `0ms` 硬链接组装 + 39-bit 零重定位 `mmap` + 中心毫秒级 `.kproof` 终审，端到端热验证延迟提速 **3x ~ 8x**；
  - 遭遇 80~100 GB 雷霆大证明或死循环炸弹：**家用机宿主机冻死/崩溃率严格降至 0.00%**，合法重型证明 100% 自动无损升档通关，不再误判 `Exhausted`。
- **对现有生产仓（`ProofMesh` / `fast-lean-kernel` / `goldbach-ci`）的代码破坏度**：
  - **0 行破坏性修改**，随时可一键秒级切回旧服务，上线风险完全可控。

---

## 第 9 章：给“克劳德小姐”的 Day-1 开工自检清单（Bootstrapping Prompt Checklist）

当你（Claude）在新仓库目录启动开发时，请严格按以下顺序开展第一步工作：
1. **核对本地参考真源（只读，勿修改外部仓）**：
   - 上游验签裁判真源：`/tmp/pm-release-4.2.0/ProofMesh/rust/crates/pm-service/src/verifier/client.rs`（重点读 `verify_signed_status` 与 `VerifierLeanPayload`）；
   - 旧版协议参考：`/tmp/pm-release-4.2.0/ProofMesh-Verifier/src/protocol.rs` 与 `rust/crates/pm-verifier-server/src/signing.rs`；
   - 下游独立内核守护真源：`/root/fast-lean-kernel/src/daemon.rs` 与 `docs/GOLDBACH_INTEGRATION_GUIDE.md`。
2. **首笔提交（PR-1 / Commit-1）范围**：
   - 建立 `Cargo.toml` Workspace 8 个 crate 结构与 `xtask check-layers`；
   - 完成 `pmev-contract` 与 `pmev-arbiter::receipt_signer`；
   - 跑通 `cargo test -p pmev-contract --test compat_pm_host_e2e`，用 `pm-host` 原生验签逻辑证明你签出的每一张回执 100% 严丝合缝！
3. **编码红线提醒**：
   - 核心协议解析、回执构造与状态机 crate 统一加上 `#![forbid(unsafe_code)]`（仅 `pmev-sandbox` 的 Linux namespace/rlimit 系统调用封装与独立 C `LD_PRELOAD` 库允许最小化受控系统调用）；
   - 所有文件打开（计划文件、`.kproof` 暂存文件、回执侧车）在 Unix 下强制带 `O_NOFOLLOW | O_NONBLOCK` 防软链穿越与 FIFO 挂起 DoS；
   - 绝不在任何日志、错误信息或回执 `detail` 中打印 `PM_VERIFY_SUBMIT_TOKEN`、`PM_VERIFY_RECEIPT_KEY` 或边缘用户的 `pmt_*` PAT 明文！
