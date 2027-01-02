# 给新成员开通 PMEV 0.4.0 试点

正式验证需要 PM 账号和一枚带 `trusted_verifier` 的有效个人访问令牌。只体验草稿可用 `draft_verifier`。算力权限与出题、拆题、解题权限分开管理。

**先核对站点。** 本版节点的 `server_url` 和中心的 `PM_VERIFY_HOST_URL` 都是 `https://proofmesh.goldbach.tech`。登录、角色管理和签发个人令牌都应在同一站点完成。其他部署的账号、授权结果和令牌不能据此推定通用。

## 普通成员自动加入草稿池（本地候选功能）

中心启用 D70 且已装好匹配的 L1 检查器后，已获 `draft_verifier` 的成员完成同站授权、准备工具链、启动节点并保持空闲即可。无需为领取第一单申请可信验证或中心权限。本地验证使用模拟身份服务，实际站点是否启用需要单独确认。

首次显示 `PROBING` 时，中心会在没有业务单的情况下发送小型 Lean 考核。正常完成四道正例和四道反例并达到分数要求后，上报有效容量的节点显示 `ONLINE`，可接其他成员的 L1 草稿。只有一个节点时，自己的提交仍不能交给自己。考核不产生正式回执。

长时间停留在观察期时，先核对是否已授权验证、工具链是否匹配、节点是否暂停、是否有足够内存和空槽。中心可按 D70 核对检查器状态和考核计数。环境故障会自动退避。如果节点把反例报成通过，中心确认后会停止给它发放草稿。

## 需要额外开通正式验证时，成员与管理员各做什么

1. 新成员用自己的 GitHub 账号登录 [PM 个人中心](https://proofmesh.goldbach.tech/account)，把成员名告知管理员。
2. 管理员打开 [GitHub 团队](https://proofmesh.goldbach.tech/admin?tab=github)，找到这名成员。如果该成员已有 `admin` 或 `trusted_verifier`，可跳过改角色这一步。其余成员保留已有的非验证角色，将验证角色选为 `trusted_verifier`，点「保存角色」。无须授予 `admin`。
3. 成员重新登录或刷新权限，打开 [个人访问令牌](https://proofmesh.goldbach.tech/account/tokens)，单独签发一枚短期令牌，只选 `trusted_verifier`，备注写清机器名。明文只在签发时显示，直接在目标节点登记。

如果已经有一枚有效的草稿验证令牌，管理员也可以在 [成员令牌](https://proofmesh.goldbach.tech/admin?tab=access) 核对成员名、备注和令牌提示，点「设为可信算力」。这个动作会调整对应的验证权限。纯解题令牌不能直接提升为算力令牌。已有服务可保留原凭据，等中心的身份缓存刷新后检查。

同一账号再签一枚令牌可以给另一台机器用。判定两个独立成员时中心按成员 ID 去重。家庭节点无需加入 `PM_VERIFY_EDGE_CENTRAL_MEMBERS`，也无需 R2 密钥或回执密钥。

## 授权失败时先分清两种情况

- GitHub 网页警告 `redirect_uri` 与应用不匹配时，停止当前流程，从上面的个人中心重新发起。若仍提示相同错误，由应用维护者比对该站的 OAuth 应用及 `https://proofmesh.goldbach.tech/auth/github/callback`。无需更改成员角色。报障只提供入口域名和时间，不转发完整授权 URL、设备码或令牌。
- 设备登录轮询先返回 `authorization_pending`，随后出现 `403 no requested role granted`，说明本次申请没有角色获准。核对发起设备登录的服务地址、GitHub 确认页账号和该站成员权限。确认后重新发起并使用新设备码。已有其他站点的身份不能代替本次核对。

## 新节点安装

适用于有 systemd 用户会话的 Linux 或 WSL2，x86-64、glibc 2.39 及以上。使用普通用户。先装 Lean 4.36.0，在 `lean --version` 对应这个版本的目录执行以下 Bash 命令。仅供全新节点，已有配置请按 [0.4.0 自愿试点发布说明](https://github.com/ProofMesh-org/pmev-packs-pilot/releases/tag/worker-pilot-v0.4.0) 升级。

```bash
(
  set -euo pipefail
  umask 077
  cfg="$HOME/.config/pmev-worker"
  if [[ -e "$cfg/config.json" || -e "$cfg/token" ]]; then
    echo '请按现有节点升级流程操作' >&2
    exit 1
  fi
  lean --version | grep -F 'version 4.36.0,'
  root=$(lean --print-prefix)
  tmp=$(mktemp -d)
  cd "$tmp"
  trap 'rm -f -- "$tmp/install_home_worker.sh" "$tmp/worker-config.example.json" && rmdir -- "$tmp"' EXIT
  base=https://github.com/ProofMesh-org/pmev-packs-pilot/releases/download/worker-pilot-v0.4.0
  for file in install_home_worker.sh worker-config.example.json; do
    curl -fLsS --proto '=https' --proto-redir '=https' "$base/$file" -o "$file"
  done
  sha256sum -c - <<'SUMS'
2a6d307415b0b7dd58a62d956b8e4435ff579f22a779b9f56e6f4b50f92e85fc  install_home_worker.sh
ff232f4facc1f47f8c471d9b412c6be2f03d0c4e00d749950d98326d2b312d31  worker-config.example.json
SUMS
  mkdir -p "$cfg"
  python3 - "$root" "$cfg/config.json" <<'PY'
import json, pathlib, sys
config = json.loads(pathlib.Path("worker-config.example.json").read_text())
if config.get("server_url") != "https://proofmesh.goldbach.tech":
    raise SystemExit("试点服务地址不匹配，请先核对发布版本")
config["toolchains"]["leanprover/lean4:v4.36.0"] = sys.argv[1]
with open(sys.argv[2], "x", encoding="utf8") as output:
    json.dump(config, output, indent=2)
PY
  bash install_home_worker.sh
  "$HOME/.local/bin/pmev-worker" self-check
)
```

### Linux 和 WSL2 的崩溃转储

使用上面的 0.4.0 发布包时，建议在首次启动前加上这个用户级配置。它只影响 PMEV，尤其适用于 WSL2 把 Linux 崩溃写入 Windows 系统盘的机器。已有节点也可执行，等当前任务结束再执行 `systemctl --user restart pmev-worker.service`。仅重新加载配置不会改变运行中的进程。

```bash
(
  set -euo pipefail
  umask 077
  dir="$HOME/.config/systemd/user/pmev-worker.service.d"
  mkdir -p "$dir"
  file="$dir/50-core-guard.conf"
  if [[ ! -e "$file" && ! -L "$file" ]]; then
    set -o noclobber
    printf '%s\n' '[Service]' 'LimitCORE=1' 'CoredumpFilter=0x0' >"$file"
  fi
  systemctl --user daemon-reload
  systemctl --user show pmev-worker.service -p LimitCORE -p LimitCORESoft
)
```

正常情况下两项均为 `1`，单位为字节。0.4.0 的旧沙箱会在任务中把上限重置为零，内存过滤仍生效，系统可能保存小型转储头。包含 [D59 修复](DECISIONS.md#d59-限制-linux-和-wsl2-的崩溃转储)的新安装脚本已自带这两项设置。此前的发布包和校验值保持不变。

### 登记和启动

首次登记时，在节点本机的 Bash 终端粘贴新签发的令牌。输入不回显。只在自己的节点执行，避免替换别人的身份。

```bash
(
  set +x
  set -euo pipefail
  IFS= read -rs -p 'PM 个人访问令牌 ' pat </dev/tty
  printf '\n'
  printf '%s\n' "$pat" | "$HOME/.local/bin/pmev-worker" enroll
  unset pat
  systemctl --user start pmev-worker.service
)
```

## 如何判断接入成功

- 用 `systemctl --user is-active pmev-worker.service` 检查进程，稍后用 `~/.local/bin/pmev-worker status` 检查最近心跳、工具链、预热和正式任务能力。WSL2 需保持发行版运行。
- 核对转储限制时，在 Bash 执行 `pid=$(systemctl --user show -p MainPID --value pmev-worker.service)`。服务运行且 PID 大于零时，`grep 'Max core file size' "/proc/$pid/limits"` 应显示 `1 1 bytes`，`cat "/proc/$pid/coredump_filter"` 应显示 `00000000`。若宿主已将硬上限锁为零，保留零并核实内存过滤。WSL2 旧转储可在 Windows 的 `%LOCALAPPDATA%\Temp\wsl-crashes` 按时间和程序名核对，其中可能含有敏感数据。请勿整目录清理或公开上传。
- 管理员在[运行快照](EDGE_HEALTH.md)中确认节点版本、心跳和抽检记录。`PROBING` 期间可以收到抽检和符合条件的作业。0.4.0 晋级至少需要 4 次抽检通过、评分达到 0.8，授权和晋级是两个步骤。
- 若接不到正式任务，先确认令牌角色、导出器、环境和单任务可用内存。提交者不能参与自己任务的验证。令牌只交给 worker。可选的 [R2 直传](PRIVATE_R2.md) 另由管理员提供允许的账户源。
- 退出试点时停止用户服务，在个人中心吊销专用令牌。若需撤回成员后续签发权限，管理员还应检查 GitHub 团队中的角色和其他已签发令牌。
