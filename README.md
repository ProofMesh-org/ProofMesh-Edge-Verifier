# ProofMesh-Edge-Verifier（pm-aegis）

- [Docker Compose 自愿试点](deploy/docker/README.md) · 准备专用令牌和内存上限，自动安装 Lean。原生部署仍为默认选项。

ProofMesh 的下一代证明验证服务。边缘节点编译证明，中心锁定题面、使用官方 Lean 内核复核，再签发回执。可选接入第二内核，见 [D46](docs/DECISIONS.md)。对上游保持旧 verifier 的接口。

**目前不能用于生产，也不能切流。** 0.4.0 小试点接手请先读 [12 月 28 日交接总览](docs/handoff-040/README.md)，再看 [项目状态](docs/STATUS.md) 和 [早期交接记录](docs/HANDOVER.md)。

- 需求来源：[DESIGN_BLUEPRINT.md](DESIGN_BLUEPRINT.md)（设计背景与目标）
- 开发守则：[AGENTS.md](AGENTS.md)
- 与计划书的偏差及依据：[docs/DECISIONS.md](docs/DECISIONS.md)
- [家用机安装排障卡](docs/worker/install-check.md) 说明安装中断、重装、体检命令和卸载后保留的数据。
- 家用机预算、真实证明与集群内测：[docs/HOME_BENCHMARKS.md](docs/HOME_BENCHMARKS.md)
- 试点手册见 [私有 R2 分发、证明直传与回滚](docs/PRIVATE_R2.md) 和 [边缘节点运行快照](docs/EDGE_HEALTH.md)。两项传输功能默认关闭。
- [新成员加入试点](docs/PILOT_ACCOUNT.md) 介绍角色授权与节点登记。[连续三数小题](deploy/pilot/consecutive/README.md) 演示拆题、验签、重试与局部修订。
- [BSD 社区路线图](docs/BSD_COMMUNITY_ROADMAP.md) · [12 月 29 日进度与下一轮验收](docs/handoff-040/ROADMAP_20261229.md)，含 32 项任务和首批 9 个模块的验证计划。

```
cargo check --workspace --all-targets
cargo test --workspace
cargo run -p xtask -- check-layers
```

需要 Rust 1.88 以上；启用 P2P feature 需要 1.91。涉及真实 Lean 与内核的测试默认忽略，所需环境变量见各专题文档。

移植自旧 verifier 的代码沿用其 MIT 许可，见 `LICENSE-ProofMesh-Verifier`。

## 可选的验证机积分结算

仅在负责整份节点名单的一个中心配置以下两个环境变量，重启 `pmev-server` 后生效。缺少任一项时默认关闭，不创建积分表，也不启动推送任务。

- `PM_VERIFY_POINTS_URL` 指向 Points 服务源站，例如 `http://127.0.0.1:8765`。非回环地址必须用 HTTPS。中心自动追加 `/v1/claims`。
- `PM_VERIFY_POINTS_TOKEN` 由服务管理器注入，使用 Points 的 `POINTS_SERVICE_TOKEN`，至少 32 个可见 ASCII 字符。请与 Host 回调、提交和签名密钥分开保管。此路径直接调用 Points，不使用 Host 的窗口转发令牌。

启用前确认 Points 以 Host 认证的 `member_id` 同时作为 `user_id` 和 `member_login`。从启用时开始采样，每个 UTC 整点和半点结算上一窗口。缺失的心跳按离线计。节点健康、工作量权重和重试规则见 [D67](docs/DECISIONS.md#d67-验证机半小时积分结算)。

若日志持续出现 `Points settlement pending`，检查服务可用性、服务密钥、算力池余额和名单一致性。服务恢复后按原顺序补交。HTTP 409 或名单超过 2000 台需人工核对。请保留原 SQLite 库及 WAL，不要重置游标、拆分名单或更换幂等键。

与 Host 代发交接时，同一账本的同一 UTC 半小时只能由一方申报。若已发生重叠，先按[积分交接与冲突恢复](docs/POINTS_HANDOFF.md)核对原流水和完整名单。`REJECTED_TARGET_ALREADY_SETTLED` 不能单独作为已付款证明。
