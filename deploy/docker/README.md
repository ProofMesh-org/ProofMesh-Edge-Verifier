# 用 Compose 加入 PMEV 试点

在 Linux x86-64 宿主机上，从完整仓库进入 `deploy/docker`。需要 rootful Docker Engine 28+
（runc，未开启 userns-remap）、支持本地 provider 的 Compose、AppArmor 4 和 apparmor_parser、
cgroup v2、Landlock 以及可用的非特权用户命名空间。仅支持本机 Docker，远程 context 不适用。

## 首次启动

从[试点站](https://proofmesh.goldbach.tech/account/tokens)领取专用验证令牌，授权说明见
[试点手册](../../docs/PILOT_ACCOUNT.md)。在 `deploy/docker/.env` 填入令牌和内存上限。选值不超过总内存一半
和当前可用内存六成中的较小值。worker 启动要求有效内存至少 7168 MiB，以下示例用 8 GiB。

首次在 `deploy/docker` 目录以私有权限创建 `.env`，再填写以下两项。

```bash
install -m 600 .env.example .env
```

```dotenv
PMEV_TOKEN=替换为你的令牌
PMEV_MEMORY=8g
```

在 `deploy/docker` 目录执行

```bash
docker compose up -d
docker compose logs -f lean worker
```

Compose 从 .env 读取 PMEV_TOKEN，作为 Secret 提供给 worker 的 /run/secrets/token。
.env 不进入 Git 或镜像构建上下文。已导出的同名 shell 变量会覆盖文件值。
从旧版迁移时将 token 文件内容移到 .env。轮换令牌后执行 `docker compose up -d --force-recreate worker`。
使用专用节点身份，避免和原生 worker 同时使用同一令牌。
首次启动会运行本仓库的 policy.sh，使用 sudo 加载 pmev-worker.apparmor，可能提示输入系统密码。
请先审阅策略和脚本。不会给容器 Docker socket、privileged、CAP_SYS_ADMIN 或宿主机 cgroup 树。

Compose 优先使用版本化镜像。镜像尚未发布或无法拉取时可从本仓库自动构建，
首次编译需要联网、时间和额外磁盘空间。lean 初始化容器从 Lean 官方 GitHub Release
下载 4.36.0 的 Linux 包，使用固定的官方发布资产 SHA-256 校验，并按试点手册中的固定 SHA-256 校验配置。
它核对中心为 https://proofmesh.goldbach.tech，保留发布配置中的信任根，移除自更新、
外部导出器路径和 P2P 配置。安装完成后原子移动到 tools 卷，下次复用。
worker 只读挂载 tools，home 卷持久化状态和 CAS。缺少证书导出器时只接可用的草稿任务。

## 启动与隔离

入口只向非 root worker 委托私有 cgroup 子树，禁用容器 swap（含 zram）。
默认沿用 home 卷的 UID、GID，新卷默认使用 1000:1000。可在首次启动前通过 .env 的
PMEV_UID 和 PMEV_GID 指定正整数。已有卷的所有权需与选定用户匹配。

正常启动只运行 start 自带的沙箱及 Lean 版本探测。PMEV_REQUIRE_SANDBOX=1
让无可用能力的 Docker 节点直接退出，原生部署默认行为保持不变。
每次执行由 PMEV 创建任务 cgroup 和独立命名空间，保留 Landlock、任务 seccomp、
资源限制和整组取消。外层 worker-seccomp.json 允许建沙箱所需的系统调用。
为了挂载私有 procfs，systempaths=unconfined 移除 Docker 默认路径遮罩与只读列表，
改用专用 AppArmor 规则限制敏感路径。两者覆盖不同，入口检查策略必须处于 enforce 模式。
遇到策略、内核或委托错误请检查日志，勿关闭安全检查。

## 升级与回退

发布者推送 worker-compose-v 开头的版本标签时，Actions 先从本次 checkout 构建唯一标签的镜像，
核对运行容器的镜像 ID 与源码 revision，嵌套验证通过后保存这个镜像。发布任务加载后重新核对 ID 和 revision，
再把同一镜像发布到 GHCR。
默认镜像版本见 compose.yaml。更新仓库，并在 .env 中按需指定 PMEV_VERSION（不含标签前缀）。
先等现有任务结束，再执行以下命令。回滚时换回旧版本，保留数据卷。

```bash
docker compose pull worker
docker compose up -d
```

本地源码试验可用 `docker compose up -d --build`。停止用 `docker compose down`，
不加 -v。停止不会卸载宿主机策略。在确认没有其他节点使用它后，
可运行 `sudo apparmor_parser -R ./pmev-worker.apparmor` 卸载。
