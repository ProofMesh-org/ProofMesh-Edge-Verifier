# ProofMesh-Edge-Verifier（pm-aegis）开发守则

`DESIGN_BLUEPRINT.md` 记录设计背景与目标。以现行协议、实现、`docs/DECISIONS.md` 和实测结果为准；设计需要随项目演进，重要变更记录依据。

## 设计原则

1. 保持与 `ProofMesh` / `pm-host` 的接口和回执兼容。必要的跨仓变更统一协调、联测并说明迁移方式。
2. 优先复用 `fast-lean-kernel` / `leck` 的公开接口；需要改进时与下游协同。
3. 家用机体验优先。内存上限 <= min(空闲内存 60%, 总内存 50%)；P2P 上传 <= 物理上行 20%，默认封顶 1~2 MB/s，延迟抬升即退避；禁用大磁盘 Swap。
4. 正式结论须有可信的独立核验。假设所有边缘机都可能被篡改；Formal Passed 必须经中心内核独立复核，超大证明走异构 Quorum + 密码学承诺 + 随机调卷。下载的 `.olean` 映射前必须过签名的 bao 16 KiB 校验。

## 协议红线

- 鉴权在解析 JSON body 之前完成，令牌用常量时间比较；单次响应 < 262144 字节。
- 同 `request_id` 且内容一致返回 `replayed`；`request` 任一字段不同返回 409；未找到返回 404；字段非法返回 400/422。
- 签名为 HMAC-SHA256(key, "pm-verifier-v1\n" || canonical_json)，回执 19 字段，键按字典序，紧凑无换行。
- `lean4:l1-draft` 完成时 `signed` 必须为 `null`。
- `receipt.attempt == view.attempts`；OOM 升档不增加 `authoritative_attempts`。
- `lease_id` 匹配 `^lease-[0-9a-f]{16}$` 且不全为零；`epoch >= 1`。
- 合法结果组合只有四种：passed/true/null；failed/true/proof_rejected；not_run/false/null；infra_fault/任意/resource_limit、timeout 或 environment。
- `detail` <= 4096 字节，在 UTF-8 字符边界截断。
- 非 L1 档位的 `worker_id` 填配置的 canonical trusted worker；提交者不得验证自己的任务。
- 允许的公理只有 `propext`、`Classical.choice`、`Quot.sound`。

## 分层

- `pmev-contract` 不依赖任何内部 crate。
- `pmev-store`、`pmev-cas`、`pmev-sandbox` 只依赖 contract。
- `pmev-scheduler`、`pmev-arbiter` 只依赖 contract、store、cas。
- `pmev-server` 组装中心侧；`pmev-worker` 只组装 contract、cas、sandbox。签名逻辑不得进入 worker。
- 由 `xtask check-layers` 强制检查。

## 编码红线

- 协议、回执、状态机 crate 使用 `#![forbid(unsafe_code)]`；例外只限 sandbox 的系统调用封装和 C preload。
- Unix 下打开计划文件、`.kproof`、回执侧车必须带 `O_NOFOLLOW | O_NONBLOCK`。
- 日志、错误和 `detail` 中不得出现提交令牌、回执密钥或 `pmt_*` PAT。

## 里程碑

M0 骨架与契约；M1 SQLite WAL 与双端口；M2 中心终审；M3 沙箱与 worker；M4 CAS、重定位与 P2P；M5 调度、金丝雀与持有证明；M6 升档、Quorum-DAS 与 enqueue-dag；M7 影子双跑与切流。
里程碑以可运行切片、现行契约和实际验收结果为准。运行相关行为测试及 `cargo test --workspace`。

## 如实记录

- 只把实际跑过的检查记为通过。模拟、mock、缺少硬件或外部账号的项目要在 `docs/STATUS.md` 中单独标明。
- 并行改动注意共享契约的一致性，避免重复施工。
