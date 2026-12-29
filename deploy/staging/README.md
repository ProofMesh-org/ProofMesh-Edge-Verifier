# Staging L1 影子双跑

面向 dev 的 PR 只测试、打包和离线校验。首次部署由管理员在隔离的 staging 机器上操作，CI 不安装接收端、不改 Host、旧 PMV、反代或 Worker。合并后也要完成下列验收才允许自动更新。

## 首次准备

1. 核对该机确为 staging。按 Host 和 Verifier 的接收端默认值，Host 在回环 8788，旧 PMV 在 8791，原 Worker 入口 8792 不动。实际端口和同机关系须现场确认。跨机时先提供经认证的私网隧道，把这两个服务映射到相应回环端口，并让 Host 能通过回环隧道访问本机 18781。禁止公开内部端口或借用生产转发。
2. 创建无登录的系统用户 `pmev-staging-server`、`pmev-staging-shadow`。root 创建 `/opt/pmev-staging` 与 `/etc/pmev-staging`（0755），将审查过的 `templates/*.service` 安装到 `/etc/systemd/system/` 并执行 `systemctl daemon-reload`。两个服务使用独立的 0700 StateDirectory。将两份 `*.env.example` 放入上述配置目录，分别另存为 root 0600 的 `server.env` 和 `shadow.env`，只填模板列出的非空值，不加引号和空格。将组织的 staging HTTPS origin 单独写入 `/etc/pmev-staging/origin`，不得有路径或末尾斜线。
3. 使用 staging 旧 L1 的环境 ID、提交令牌和验签密钥列表。新建候选提交令牌和回执密钥，两份配置中的候选值应一致。为仅监听 `127.0.0.1:19793` 的管理接口单独生成 `PM_VERIFY_ADMIN_TOKEN`，只写入本机 `server.env`，不要代理到公网。为必填的回调令牌另生成独立随机值，**不赋予 Host 权限**。服务固定 `PM_VERIFY_HOLD_QUARANTINE_NOTICES=1`，不要将候选状态目录用于正式结算或补发。指定独立 staging 受信成员 ID，使用自己的 Worker 身份和版本，不能与旧池共用。
4. 预装与环境匹配的 Lean、导出器、回放内核、签名包与清单。按 [服务端示例](../pmev-server.env.example) 和 [终审配置](../central.json.example) 准备候选服务可读的 `environments.json`、`pack-trust.json`、`central.json`，路径均在上述配置目录。使用 staging 独立路径、可信摘要及实际资源限额。检查非 root 沙箱、cgroup v2 委托和终审启动。AppArmor 规则须覆盖 bootstrap 和每次发布的真实可执行路径 `/opt/pmev-staging/<sha>-<digest>/bin/pmev-server`，只匹配 current 链接可能导致[健康检查成功但复核器未加载](../../docs/STATUS.md)。候选内部接口为 19791，独立 Worker 通过本机或受保护隧道访问 19792。包只更新两个服务端程序，不含 Worker、私钥或 Lean 库，不启用 DAG 或私有 R2。

## 人工验收与自动更新

将本目录 `receive.py` 安装为 root 所有、0755 的 `/usr/local/sbin/pmev-staging-receive`（Python 3.11+）。旧 PMV 的 forced command 不接受本包。首次用已审查的 **dev** 制品在 staging 主机本地操作，核实 SHA 与构建来源，先保持 Host 直连旧 PMV。

新 Worker 首次心跳是 `PROBING`，空队列不会派金丝雀。全新安装时先用同一份已校验制品只启动候选服务。以下命令在管理员控制的目录执行，`DEV_SHA` 是该制品的完整 dev 提交号。

```bash
set -euo pipefail
sha256sum -c pmev-staging.tar.gz.sha256
/usr/local/sbin/pmev-staging-receive --check "$DEV_SHA" pmev-staging.tar.gz
sudo mkdir -m 0755 /opt/pmev-staging/bootstrap
sudo mkdir -m 0755 /opt/pmev-staging/bootstrap/bin
tar -xOzf pmev-staging.tar.gz bin/pmev-server | sudo install -m 0755 /dev/stdin /opt/pmev-staging/bootstrap/bin/pmev-server
sudo ln -sT bootstrap /opt/pmev-staging/current
sudo systemctl start pmev-staging-server
```

启动独立 Worker，用管理端 Bearer 令牌访问 `GET /metrics`，确认下述三个指标达标。空库先通过候选端 19791 的 `/v1/enqueue-lean` 提交[可变异的受控 L1 正式任务](../../crates/pmev-server/tests/redteam_e2e.rs)，等终审签出 passed 才有金丝雀来源。观察 `pmev_canaries_ready{lane="L1"}` 补货后，继续提交受控正式任务，直到金丝雀考核通过且候选 `/v1/stats` 对应成员显示 `ready=true`。不要修改信誉库。仅首次预热完成后停止候选并移除临时链接，保留 StateDirectory。

```bash
sudo systemctl stop pmev-staging-server
test "$(readlink /opt/pmev-staging/current)" = bootstrap && \
  sudo unlink /opt/pmev-staging/current
```

随后使用接收端安装完整制品：

```bash
digest=$(sha256sum pmev-staging.tar.gz | cut -d' ' -f1)
sudo env SSH_ORIGINAL_COMMAND="$DEV_SHA $digest $PROOFMESH_STAGING_ORIGIN" \
  /usr/local/sbin/pmev-staging-receive < pmev-staging.tar.gz
```

接收端只切换独立的 current 链接，以运行 PID 的可执行文件核对版本。检查旧主池和代理的受信 L1 能力、候选鉴权、环境及新心跳。每次自动更新和回滚都要求 `/metrics` 中当前 `PM_VERIFY_ENVIRONMENT` 的 `pmev_central_review_attached{environment="…"} 1`、`pmev_canary_checker_attached{lane="L1"} 1` 和 `pmev_database_damaged 0`。库存为零允许通过，检查器未挂载则失败。

首次灰度验收还要用 staging 测试客户端对 18781 做受控 L1 配对提交，核对旧主池回执、候选终审和影子记录。验收后再由管理员单独决定是否把 staging Host 的 L1 PM_VERIFY_URL 指向 http://127.0.0.1:18781，保留旧令牌与回执密钥。其他档、Worker、解隔离请求仍直连旧 PMV。

按 [#32](https://github.com/ProofMesh-org/ProofMesh-Edge-Verifier/issues/32) 检查影子账本时，使用严格门禁和 JSON 输出：

~~~bash
pmev-shadow report /var/lib/pmev-staging-shadow --strict --json
~~~

严格模式默认要求至少 1,000 对双方均给出 passed 或 rejected 且相同的裁决，并要求有效覆盖率为 100%；可用 --min-agreements N 和 --min-coverage PCT 明确覆盖阈值。有效覆盖率的分子是两边都给出明确通过/拒绝的 job 数，分母是账本内全部 job 行，包含 pending 和 inconclusive。双方同为 timeout 或 not_run 可保留为旧诊断 match，但不计严格同判或有效覆盖。对 job，Expected 表示旧侧未裁决新侧已裁决，或双方均未裁决但原因不同；candidate_undecided 表示旧侧有明确裁决而新侧没有，属于 divergence。对 submission，Expected 表示 Host 可见行为等价的已知差异。提交和 job 的任一 divergence 都拦截严格门禁；缺 verdict 的历史 match 单独列为 unknown 并拦截。lost 是观测丢失次数，不是唯一 job 数，单独显示并使严格门禁失败。

旧命令 pmev-shadow report <state directory> [minimum compared jobs] 继续提供诊断。旧诊断门禁返回 0 不表示严格灰度验收通过。

SSH 使用独立部署账户与专用密钥，authorized_keys 加 `restrict,command="/usr/bin/sudo -n /usr/local/sbin/pmev-staging-receive"`。只允许无参数接收端，用 visudo 校验以下规则，部署账户不能写接收端、配置、单元或发布目录。

```sudoers
Defaults!/usr/local/sbin/pmev-staging-receive env_keep += "SSH_ORIGINAL_COMMAND"
pmev-deploy ALL=(root) NOPASSWD: /usr/local/sbin/pmev-staging-receive ""
```

GitHub Environment `staging` 限定 dev。配置环境专用 Secrets `PMEV_STAGING_HOST`、`PMEV_STAGING_PORT`、`PMEV_STAGING_USER`、`PMEV_STAGING_SSH_KEY`、`PMEV_STAGING_SSH_KNOWN_HOSTS`（带外核验主机指纹）。环境变量 `PMEV_STAGING_ORIGIN` 必须与组织变量 `PROOFMESH_STAGING_ORIGIN` 和接收端固定值一致。首次验收通过后才设置环境变量 `PMEV_STAGING_ACCEPTED=true`，最后设置仓库变量 `PMEV_STAGING_ENABLED=true`。随后 dev push 或选 dev 手动运行才部署当前 dev 最新提交。GitHub 手动运行入口需要默认分支已有该工作流。

## 回滚

先关闭仓库开关，Host L1 恢复原 PMV 地址并检查受信池。接收端冒烟失败会尝试恢复上一个版本并重新检查；首次失败停掉两个新服务。手动回滚可按上面的命令重投已验证的旧制品。此操作只回退二进制，涉及不兼容的状态迁移时须事先停服备份两个独立状态目录并按需恢复。旧版本目录由管理员在确认可回退后清理。
