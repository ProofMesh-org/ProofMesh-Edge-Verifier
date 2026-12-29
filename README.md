# ProofMesh-Edge-Verifier（pm-aegis）

ProofMesh 的下一代证明验证服务。边缘节点编译证明，中心锁定题面、使用官方 Lean 内核复核，再签发回执。可选接入第二内核，见 [D46](docs/DECISIONS.md)。对上游保持旧 verifier 的接口。

**目前不能用于生产，也不能切流。** 0.4.0 小试点接手请先读 [12 月 28 日交接总览](docs/handoff-040/README.md)，再看 [项目状态](docs/STATUS.md) 和 [早期交接记录](docs/HANDOVER.md)。

- 需求来源：[DESIGN_BLUEPRINT.md](DESIGN_BLUEPRINT.md)（计划书原文，不改写）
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
