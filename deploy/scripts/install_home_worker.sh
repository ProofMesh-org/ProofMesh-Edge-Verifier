#!/usr/bin/env bash
# 家用机安装脚本（Linux 与 WSL2）。只写当前用户的目录，不需要 root，不使用 Docker。
# 下载内容在 SHA-256 核对通过之前没有执行权限，也不会被运行。
#
# 节点互传（P2P）默认关闭，本脚本不会替你打开。在配置中主动开启后，其他成员的节点会看到本机的公网 IP。
set -euo pipefail
umask 077

# 发布流程把版本、地址和哈希填进这里；仓库里的模板留空，此时必须用参数给出哈希。
RELEASE_VERSION=""
RELEASE_URL_X86_64=""
RELEASE_SHA256_X86_64=""
# 一起安装的附件，以空格分隔，每个是“角色,Lean 版本,SHA-256,下载地址”。
RELEASE_COMPONENTS_X86_64=""
# 全部文件的总字节数，用来提前检查磁盘空间。
RELEASE_BYTES_X86_64=""
RELEASE_URL_AARCH64=""
RELEASE_SHA256_AARCH64=""
RELEASE_COMPONENTS_AARCH64=""
RELEASE_BYTES_AARCH64=""
# 仅在发布模板中按对应制品的实际依赖填写。自带的 --file / --url 不受此限制。
readonly MIN_GLIBC_X86_64=""

readonly MAX_BYTES=$((128 * 1024 * 1024))
readonly MAX_COMPONENT_BYTES=$((512 * 1024 * 1024))
readonly DISK_MARGIN=$((256 * 1024 * 1024))
readonly SERVICE="pmev-worker.service"
staging=""
staging_ready=no
operation=安装
step=检查参数
service_mode=none
show_start=yes
on_wsl=no

# 命令和重定向的错误可能含路径、代理或凭据。只把脚本自己的提示送到原输出流。
output_failure=0
exec {report_out}>&1 {report_err}>&2 >/dev/null 2>&1
say() { printf '%s\n' "$@" >&"$report_out" || output_failure=$?; }
warn() { printf '%s\n' "$@" >&"$report_err" || :; }

# 原有的提示写入失败时，在同一步停止。错误汇总则不能覆盖原始退出码。
notice() {
  printf '%s\n' "$@" >&"$report_err" || { local code=$?; step=显示操作进度; exit "$code"; }
}

check_output() {
  if ((output_failure != 0)); then
    step=显示操作进度
    exit "$output_failure"
  fi
}

usage() {
  cat <<'EOF'
用法：install_home_worker.sh [选项]

  --url URL          下载地址，只接受 https://
  --file PATH        安装本地文件，不下载
  --sha256 HEX       制品的 SHA-256；用 --url 或 --file 时必填
  --version VERSION  核对程序自报的版本
  --component 角色,LEAN版本,SHA256,来源
                     一起安装的附件，来源是本地文件或 https:// 地址；与 --url 或 --file 同用，可重复。
                     正式验证需要可用的 kproof-export，也可在配置中单独指定
  --proxy URL        为下载和 systemd 用户服务配置代理
                     服务使用 pmev-worker.service.d/proxy.conf。请勿传入敏感凭据
  --server-url URL   首次写入中心边缘地址（HTTPS），须与 --toolchain 同用
  --toolchain 名称=目录
                     Lean 名称与安装目录。已有配置不会被覆盖
  --trust-root-file PATH
                     首装时读取已向发布方核验的依赖包信任根 JSON，需新版程序
  --no-service       不安装 systemd 用户服务
  --skip-capability-check
                     系统能力预检失败时仍继续安装，实际运行条件待确认
  --uninstall        尝试停止服务并删除程序，保留配置、凭据、状态、缓存和代理设置
  --purge            与 --uninstall 同用，清理默认目录中的上述数据和服务代理设置
  --help             显示本说明

下载中断后重新运行可尝试续传。服务器不支持时会重新下载。
新配置默认关闭节点互传（P2P）。旧配置沿用原设置，开启后其他节点可看到本机公网 IP。
EOF
}

die() {
  warn "错误：$*"
  exit 1
}

next_steps() {
  say 'PMEV 安装结果' '中心授权、后台运行、隔离条件和接单能力均待确认。' \
    '新配置默认关闭节点互传（P2P）。旧配置沿用原设置，开启后其他节点可看到本机公网 IP。' \
    '请先查看本次安装的程序支持哪些命令：' \
    '  "$HOME/.local/share/pmev-worker/bin/pmev-worker" help' \
    '只有帮助列出 diagnose 时，才把上面的 help 换成 diagnose 做离线体检。跑分会实际运行工具。'
  if [[ $show_start == yes && $service_mode != none ]]; then
    say '确认站点无误且尚未提供身份时，如 help 列出 login，可运行以下命令，仅申请草稿验证权限。' \
      '  "$HOME/.local/share/pmev-worker/bin/pmev-worker" login' \
      '启动后可用 status 查看历史心跳。如有 progress 命令，可查询中心考核和接单资格。' \
      '旧版如需登记，可按帮助用 enroll 交互输入令牌。' \
      '请用私密终端，输入时可能显示令牌。粘贴后回车，再在空行按 Ctrl+D 结束输入。' \
      '确认隔离条件满足、没有其他实例在运行后，如需启动可执行：'
    if [[ $service_mode == enabled ]]; then
      say '  systemctl --user start pmev-worker.service'
    else
      say '  systemd-run --user --scope -p Delegate=yes -- "$HOME/.local/share/pmev-worker/bin/pmev-worker" start'
    fi
  fi
}

cleanup() {
  local code=$?
  # 初始化配置和写代理各有自己的子进程清理逻辑，只有主进程汇总一次。
  if ((BASH_SUBSHELL)); then return "$code"; fi
  # mktemp 成功后才允许清理它返回的目录。主流程已经失败时保留原退出码。
  if [[ $staging_ready == yes && -n $staging ]]; then
    rm -rf -- "$staging" || {
      local cleanup_code=$?
      warn '暂存目录清理失败，请检查当前用户的目录权限。'
      if ((code == 0)); then
        code=$cleanup_code
        step=清理暂存目录
      fi
    }
  fi
  if ((code != 0)); then
    warn "PMEV ${operation}未完成" "中断步骤：$step（退出码 $code）。"
    case $step in
      *用户服务*) warn '请先检查 systemd 用户实例和服务设置。后台可能仍在运行旧版，请核对状态，避免重复启动。' ;;
      *目录* | *写入* | *清理* | *删除* | *权限* | *链接* | *配置* | *附件*)
        warn '请核对已完成的步骤，检查当前用户的目录权限与磁盘空间。' ;;
    esac
    warn '后台运行和中心授权待确认。'
  elif [[ $operation == 安装 ]]; then
    next_steps
  elif [[ $operation == 卸载 ]]; then
    say 'PMEV 卸载结果' "$removal" \
      '后台是否停止待确认，进程可能仍在运行。卸载不撤销中心授权，如需撤销请另行处理。'
  fi
  if ((code == 0 && output_failure != 0)); then code=$output_failure; fi
  exit "$code"
}

have_user_systemd() {
  command -v systemctl >/dev/null 2>&1 && systemctl --user show-environment >/dev/null 2>&1
}

configure_proxy() {
  local proxy=$1
  [[ $proxy =~ ^(https?|socks5h?)://[^[:space:][:cntrl:]]+$ &&
    $proxy != *\"* && $proxy != *\'* && $proxy != *\\* ]] ||
    die "--proxy 需要 HTTP、HTTPS 或 SOCKS5 代理地址，不允许空白、引号或反斜线"
  export HTTPS_PROXY="$proxy" HTTP_PROXY="$proxy" https_proxy="$proxy" http_proxy="$proxy"
  export NO_PROXY="${NO_PROXY:-127.0.0.1,localhost,proofmesh.goldbach.tech}"
}

write_proxy_dropin() (
  # systemd 会展开 % 说明符。使用私有临时文件，原子替换旧的配置。
  local dir=$1 proxy=${2//%/%%} tmp
  [[ ! -L $dir ]] || die "不通过符号链接写入代理配置"
  mkdir -p -- "$dir"
  tmp=$(mktemp -- "$dir/.proxy.XXXXXXXX")
  trap 'rm -f -- "$tmp"' EXIT
  cat >"$tmp" <<EOF
[Service]
Environment=HTTPS_PROXY=$proxy
Environment=HTTP_PROXY=$proxy
Environment=NO_PROXY=127.0.0.1,localhost,proofmesh.goldbach.tech
EOF
  mv -fT -- "$tmp" "$dir/proxy.conf"
)

check_glibc() {
  local required=$1 current=""
  current=$(getconf GNU_LIBC_VERSION 2>/dev/null || true)
  current=${current#glibc }
  if [[ -z $current ]]; then
    current=$(ldd --version 2>/dev/null | head -n 1 | grep -oE '[0-9]+\.[0-9]+$' || true)
  fi
  if [[ ! $current =~ ^[0-9]+\.[0-9]+$ ]] ||
    [[ $(printf '%s\n' "$required" "$current" | sort -V | head -n 1) != "$required" ]]; then
    [[ $current =~ ^[0-9]{1,3}\.[0-9]{1,3}$ ]] || current=未知
    [[ $required =~ ^[0-9]{1,3}\.[0-9]{1,3}$ ]] || required=未知
    missing "glibc $required 或更新版本（当前 $current）。请使用满足要求的发行版"
  fi
}

missing() {
  capabilities_ok=no
  warn "预检未通过：$*"
}

# Linux 启动以来的百分秒，不受系统校时影响。
wsl_uptime() {
  local -n result=$1
  local stamp
  stamp=$(</proc/uptime) || return 1
  [[ ${stamp%% *} =~ ^([0-9]{1,10})\.([0-9]{2})$ ]] || return 1
  result=$((10#${BASH_REMATCH[1]} * 100 + 10#${BASH_REMATCH[2]}))
}

wsl_user_bus() {
  [[ ! -L $1 && -d $1 && -O $1 && ! -L $1/bus && -S $1/bus && -O $1/bus ]]
}

# WSL 冷启动时用户管理器和控制器可能先后出现。只接受同一轮、截止前的结果。
check_wsl_user_session() {
  local runtime="/run/user/$EUID" controller_file=$1 controllers
  local xdg_dir=${XDG_RUNTIME_DIR:-} bus=${DBUS_SESSION_BUS_ADDRESS:-} bus_mode=standard
  local now deadline attempt status=1 session_ready=no delegation=unknown
  if ! command -v systemctl >/dev/null || ! command -v timeout >/dev/null || ! wsl_uptime now; then
    missing "无法确认 WSL 用户服务和资源委派。请检查 systemctl、timeout 和 /proc/uptime"
    return
  fi
  deadline=$((now + 1000))
  # WSL 的默认 XDG_RUNTIME_DIR 也可能带尾斜线。只在比较时忽略它。
  if [[ ( -n $xdg_dir && ${xdg_dir%/} != "$runtime" ) ||
        ( -n $bus && $bus != "unix:path=$runtime/bus" ) ]]; then
    bus_mode=custom
    # 混用标准和自定义地址时保留原值，但不能因私有通道可用而跳过标准总线检查。
    if [[ ${xdg_dir%/} == "$runtime" || $bus == "unix:path=$runtime/bus" ]]; then
      bus_mode=mixed
    fi
  fi
  for ((attempt = 0; attempt < 20; attempt++)); do
    # 仅为本次安装补齐本用户确实存在的标准地址，尊重调用者已有的设置。
    session_ready=no
    if [[ $bus_mode == custom ]]; then
      session_ready=yes
    elif wsl_user_bus "$runtime"; then
      session_ready=yes
      [[ -n ${XDG_RUNTIME_DIR:-} ]] || export XDG_RUNTIME_DIR="$runtime"
      [[ -n ${DBUS_SESSION_BUS_ADDRESS:-} ]] || export DBUS_SESSION_BUS_ADDRESS="unix:path=$runtime/bus"
    fi
    status=0
    timeout -s KILL 1s systemctl --user show-environment \
      >/dev/null 2>&1 {report_out}>&- {report_err}>&- || status=$?
    delegation=unknown
    if [[ ! -r /sys/fs/cgroup/cgroup.controllers ]]; then
      delegation=no_cgroup
    elif controllers=$(cat "$controller_file" 2>/dev/null); then
      if [[ " $controllers " == *" memory "* && " $controllers " == *" pids "* ]]; then
        delegation=ready
      else
        delegation=missing
      fi
    fi
    # systemctl 可能经用户管理器的私有通道成功。标准总线在探测前后都须存在。
    if ((status != 0)) || { [[ $bus_mode != custom ]] && ! wsl_user_bus "$runtime"; }; then
      session_ready=no
    fi
    if ! wsl_uptime now || ((now >= deadline)); then
      missing "无法确认 WSL 用户服务和资源委派。预检超时或无法计时"
      return
    fi
    if [[ $session_ready == yes && $delegation == ready ]]; then return 0; fi
    # 余量须容得下等待和下一次完整探测。另设轮数上限以防时钟异常。
    ((deadline - now >= 150 && attempt < 19)) || break
    if ! sleep 0.5 || ! wsl_uptime now || ((deadline - now < 100)); then break; fi
  done

  if [[ $session_ready != yes ]]; then
    if ((status == 1)) && [[ $bus_mode == standard && -x /run/user/ && ! -L $runtime &&
          ( ! -e $runtime || ( -d $runtime && -O $runtime && -x $runtime &&
            ! -e $runtime/bus && ! -L $runtime/bus ) ) ]]; then
      missing "WSL 用户会话尚未就绪，标准用户总线缺失。请确认发行版已启用 systemd"
      warn '保持该发行版打开。若已另行取得可信的恢复脚本，请在其所在目录用 Windows PowerShell 检查（将 <名称> 换为该发行版名）：' \
        '  .\Repair-PmevWslSession.ps1 -Distribution <名称>' \
        '如需临时恢复，确认后将以发行版内 root 启动用户管理器，可能同时启动已启用的用户服务（含旧矿机）：' \
        '  .\Repair-PmevWslSession.ps1 -Distribution <名称> -StartUserManager' \
        '恢复后请用原普通用户重试原安装命令。下次冷启动可能仍需恢复。'
    else
      missing "无法确认 WSL 用户服务。请检查 systemd 用户实例、当前会话的总线设置和响应时间"
    fi
  fi
  if [[ $delegation == no_cgroup ]]; then
    missing "无法读取 cgroup v2 控制器列表"
  elif [[ $session_ready == yes && $delegation == missing ]]; then
    missing "用户服务已可用，但当前用户缺少 memory 或 pids 控制器的委派"
  elif [[ $delegation != ready ]]; then
    missing "无法确认当前用户已获 memory 和 pids 控制器的委派"
  fi
}

# 沙箱要用到的系统能力。这里只检查并说明原因，不改任何系统设置。
check_capabilities() {
  capabilities_ok=yes
  local release kernel controllers pressure
  local controller_file="/sys/fs/cgroup/user.slice/user-$EUID.slice/user@$EUID.service/cgroup.controllers"
  if [[ -n $1 ]]; then
    check_glibc "$1"
  fi
  release=$(uname -r)
  if [[ ! $release =~ ^([0-9]+)\.([0-9]+) ]] ||
    ((BASH_REMATCH[1] < 5 || (BASH_REMATCH[1] == 5 && BASH_REMATCH[2] < 14))); then
    missing "需要 Linux 内核 5.14 或更高版本"
  fi

  kernel=$release
  if [[ -r /proc/version ]]; then kernel+=" $(</proc/version)"; fi
  # 构建者、构建主机名和编译器信息不表示本机运行在 WSL。
  kernel=${kernel%%"("*}
  if [[ ${kernel,,} == *microsoft* || ${kernel,,} == *wsl* ]]; then
    on_wsl=yes
    check_wsl_user_session "$controller_file"
  else
    if ! have_user_systemd; then
      missing "用户服务不可用。请确认 systemd 用户实例和资源委派可用，WSL2 也需要 systemd"
    fi
    if [[ ! -r /sys/fs/cgroup/cgroup.controllers ]]; then
      missing "无法读取 cgroup v2 控制器列表"
    else
      controllers=$(cat "$controller_file" 2>/dev/null || true)
      if [[ " $controllers " != *" memory "* || " $controllers " != *" pids "* ]]; then
        missing "无法确认当前用户已获 memory 和 pids 控制器的委派"
      fi
    fi
  fi

  # 内核带 psi=0 启动时文件仍在，但读取会失败。
  pressure=$(cat /proc/pressure/memory 2>/dev/null || true)
  if [[ $pressure != some* ]]; then
    missing "无法读取 PSI 内存压力统计"
  fi

  if [[ ! -r /sys/kernel/security/lsm ]]; then
    show_start=no
    warn '提示：无法确认 Landlock 是否启用，隔离条件待确认。'
  elif [[ ,$(</sys/kernel/security/lsm), != *,landlock,* ]]; then
    missing "Landlock（内核未编译，或启动参数 lsm= 中没有 landlock）"
  fi

  if ! command -v unshare >/dev/null 2>&1; then
    show_start=no
    warn '提示：没有 unshare（util-linux），非特权 user namespace 待确认。'
  elif ! unshare --user --map-root-user --net --mount --pid --fork true >/dev/null 2>&1; then
    missing "非特权 user namespace：$(namespace_reason)"
  fi
  [[ $capabilities_ok == yes ]]
}

namespace_reason() {
  local sysctl=/proc/sys
  if [[ $(cat $sysctl/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null) == 1 ]]; then
    echo "检测到 AppArmor 限制，请核对适用于本程序的隔离策略"
  elif [[ $(cat $sysctl/kernel/unprivileged_userns_clone 2>/dev/null) == 0 ]]; then
    echo "sysctl kernel.unprivileged_userns_clone 为 0"
  elif [[ $(cat $sysctl/user/max_user_namespaces 2>/dev/null) == 0 ]]; then
    echo "sysctl user.max_user_namespaces 为 0"
  else
    echo "创建失败，请检查内核、容器和系统安全策略"
  fi
}

# 只初始化一条本机工具链。版本由 worker 在沙箱内核对，安装期间不登记身份。
init_config() (
  local target=$1 server=$2 name=${3%%=*} root=${3#*=} trust=$4 worker=$5 tmp pack=""
  local dir=${target%/*}
  [[ ! -L $dir && ! -L $target ]] || die "不通过符号链接初始化配置"
  if [[ -f $target ]]; then
    notice '已保留原配置，内容未核查。本次提供的中心地址、Lean 和信任根设置未生效。'
    return
  fi
  if [[ -e $dir/token || -L $dir/token || -e $dir/token.site || -L $dir/token.site || -v PMEV_WORKER_TOKEN ]]; then
    die "已有身份但缺少原配置，未写入新站点。请先核对原站、令牌和环境变量"
  fi
  local https='^https://([a-zA-Z0-9._-]+|\[[0-9a-fA-F:.]+\])(:[0-9]{1,5})?(/[-a-zA-Z0-9._~%/]*)?$'
  local loop='^http://(127\.0\.0\.1|\[::1\])(:[0-9]{1,5})?(/[-a-zA-Z0-9._~%/]*)?$'
  [[ $server =~ $https || $server =~ $loop ]] || die "请给出 HTTPS 中心地址，不能包含凭据、查询或片段"
  local port=${BASH_REMATCH[2]#:}
  [[ -z $port ]] || ((10#$port > 0 && 10#$port <= 65535)) || die "中心端口无效"
  [[ $name =~ ^leanprover/lean4:v[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}(-rc[0-9]{1,6})?$ ]] ||
    die "工具链名称应为 leanprover/lean4:vX.Y.Z 或其 -rcN 版本"
  [[ $root == /* && ! $root =~ [[:cntrl:]] && -f $root/bin/lean && -x $root/bin/lean ]] ||
    die "工具链目录应为绝对路径，且包含可执行的 bin/lean"
  if [[ -n $trust ]]; then
    [[ -f $trust && ! -L $trust ]] || die "请使用可信来源的信任根普通文件"
    # 不直接拼接外部 JSON。由校验过的 worker 按启动时的规则检查，再只输出公钥配置。
    pack=$(timeout 15 "$worker" check-trust-root <"$trust" {report_out}>&- {report_err}>&-) ||
      die "信任根检查失败，请核对 JSON 和程序是否支持 check-trust-root"
    [[ $pack == \{*\} ]] || die "信任根检查输出异常"
    pack=',"pack_trust_root":'$pack
  else
    notice '未配置依赖包信任根。若中心要求最低版本，考核和接单都会暂停。请向发布方核对信任根。'
  fi
  root=${root//\\/\\\\}
  root=${root//\"/\\\"}
  mkdir -p -- "$dir"
  tmp=$(mktemp -- "$dir/.config.XXXXXXXX")
  trap 'rm -f -- "$tmp"' EXIT
  printf '{"server_url":"%s","toolchains":{"%s":"%s"}%s}\n' "$server" "$name" "$root" "$pack" >"$tmp"
  # 同目录发布，若并发创建了配置，保留对方的版本。
  ln -T -- "$tmp" "$target" || die "无法新建配置，未覆盖已有文件"
  say '已新建配置，已指定 Lean，实际版本待确认。'
)

write_unit() (
  local target=$1 tmp
  # 保留用户屏蔽的服务和自定义链接，不能把服务内容写进链接目标。
  if [[ -L $target || ( -e $target && ! -f $target ) ]]; then
    die "用户服务文件是链接或其他特殊文件。请核对原有设置，已屏蔽的服务不会自动解除屏蔽"
  fi
  # 即使目录可写，也保留旧版直接写入时对文件本身的权限要求。
  if [[ -e $target && ! -w $target ]]; then
    die "已有用户服务文件不可写。请核对原有设置，文件未替换"
  fi
  tmp=$(mktemp -- "${target%/*}/.pmev-unit.XXXXXXXX")
  trap 'rm -f -- "$tmp"' EXIT
  cat >"$tmp" <<'UNIT'
[Unit]
Description=ProofMesh edge verifier worker
# 新版本最多试运行 3 次后回滚，这里必须留出足够的重启次数。
StartLimitIntervalSec=300
StartLimitBurst=10

[Service]
Type=exec
# Linux pipes ignore a zero core limit. One byte skips the pipe (including WSL).
LimitCORE=1
CoredumpFilter=0x0
# Cap glibc malloc arenas for the worker daemon; Lean child processes use mimalloc.
Environment=MALLOC_ARENA_MAX=2
# 可选。只填允许接收 KProof 的 R2 账户域名，不给 worker 配置 S3 密钥。
# Environment=PMEV_R2_UPLOAD_ENDPOINT=https://<account-id>.r2.cloudflarestorage.com
ExecStart="%h/.local/share/pmev-worker/bin/pmev-worker" start
# 自升级和回滚都靠退出后重新拉起来换用磁盘上的程序。
Restart=always
RestartSec=5
KillMode=mixed
TimeoutStopSec=30
UMask=0077
NoNewPrivileges=yes

# 让出桌面：任务子进程继承同样的低优先级。
Nice=10
CPUWeight=20
IOWeight=20
# 沙箱会按空闲内存算出更低的上限；这里是整个服务的兜底。
MemoryMax=50%
# 单个任务被 OOM 终止时，守护进程要活着上报升档。
OOMPolicy=continue
# 沙箱在本单元之下为每个任务建立子 cgroup，没有委派就不能执行任务。
Delegate=yes

[Install]
WantedBy=default.target
UNIT
  mv -fT -- "$tmp" "$target"
)

# 与 worker 共用任务锁（flock）：有任务在执行时不换程序，锁在脚本退出时释放。
lock_idle() {
  mkdir -p -- "$state_dir"
  if ! command -v flock >/dev/null 2>&1; then
    [[ ! -e $program ]] || die "需要 flock（util-linux）才能确认是否有任务正在执行"
    return
  fi
  exec 9>>"$state_dir/activity.lock"
  flock --exclusive --nonblock 9 || die "worker 正在执行任务或升级，请稍后再试"
}

matches() {
  [[ -f $2 ]] && printf '%s  %s\n' "$1" "$2" | sha256sum --check --status
}

fetch() {
  local url=$1 output=$2 limit=$3
  curl --proto '=https' --proto-redir '=https' --tlsv1.2 --fail --silent --show-error \
    --location --max-redirs 5 --connect-timeout 15 --speed-limit 1024 --speed-time 60 \
    --max-time 21600 --max-filesize "$limit" --continue-at - --output "$output" -- "$url"
}

# 取得一个文件并核对。下载位置与自升级器相同，中断后可以续传。
obtain() {
  local source=$1 hash=$2 limit=$3 target=$4 part=$components/downloads/$2.part status=0
  if [[ $source != https://* ]]; then
    [[ $source != *://* ]] || die "下载地址必须是 https://"
    [[ -f $source ]] || die "找不到本地文件，请检查文件位置和读取权限"
    cp -- "$source" "$target"
  else
    if ! matches "$hash" "$part"; then
      command -v curl >/dev/null 2>&1 || die "下载需要 curl"
      mkdir -p -- "${part%/*}"
      fetch "$source" "$part" "$limit" || status=$?
      # 33：服务器不支持续传；22：断点已超出文件末尾等 HTTP 错误。从头再试一次。
      if [[ -s $part ]] && ((status == 33 || status == 22)); then
        rm -f -- "$part"
        status=0
        fetch "$source" "$part" "$limit" || status=$?
      fi
      ((status == 0)) || die "下载失败（curl $status）。请检查网络和代理设置，重新运行可尝试续传"
    fi
    if ! matches "$hash" "$part"; then
      rm -f -- "$part"
      die "SHA-256 不匹配，请核对发布来源和文件校验值"
    fi
    mv -- "$part" "$target"
  fi
  chmod 600 -- "$target"
  (($(stat -c %s -- "$target") <= limit)) || die "制品超过大小上限"
  matches "$hash" "$target" || die "SHA-256 不匹配，请核对发布来源和文件校验值"
}

# 把附件放进 $staging/set，格式与自升级器写的相同。
stage_components() {
  local entry role lean hash source files="" set=$staging/set
  mkdir -- "$set"
  for entry in "$@"; do
    IFS=, read -r role lean hash source <<<"$entry"
    hash=${hash,,}
    [[ $role =~ ^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$ && $lean =~ ^[0-9A-Za-z.+-]*$ &&
      $hash =~ ^[0-9a-f]{64}$ && -n $source ]] || die "附件格式错误，请核对角色、版本、SHA-256 和来源"
    mkdir -- "$set/$role" 2>/dev/null || die "无法准备附件目录，请检查角色是否重复和目录权限"
    obtain "$source" "$hash" "$MAX_COMPONENT_BYTES" "$set/$role/$role"
    chmod 755 -- "$set/$role/$role"
    sync -- "$set/$role/$role"
    if [[ $role == kproof-export ]]; then
      if [[ -n $lean ]]; then has_export=yes; else has_export=unversioned; fi
    fi
    files+="${files:+,}{\"role\":\"$role\",\"sha256\":\"$hash\"${lean:+,\"lean_version\":\"$lean\"}}"
  done
  printf '{"files":[%s]}\n' "$files" >"$set/bundle.json"
  sync -- "$set/bundle.json"
}

check_disk() {
  local free
  free=$(df --output=avail -B1 -- "$app_dir" | tail -n 1)
  ((free >= $1 + DISK_MARGIN)) ||
    die "磁盘空间不足，请先为安装目录腾出空间"
}

# 与自升级器共用，避免两边同时写同一个下载文件。
lock_downloads() {
  mkdir -p -- "$state_dir"
  if command -v flock >/dev/null 2>&1; then
    exec 8>>"$state_dir/download.lock"
    flock --exclusive --nonblock 8 || die "worker 正在下载更新，请稍后再试"
  fi
}

uninstall() {
  step=移除用户服务文件
  if have_user_systemd; then
    systemctl --user disable --now "$SERVICE" >/dev/null 2>&1 || warn '未能确认用户服务已停用，请核查后台状态。'
  else
    warn '用户服务不可用，未能请求停止服务。'
  fi
  rm -f -- "$unit_path"
  if [[ $1 == yes && ! -L ${unit_path}.d ]]; then
    step=清理用户服务代理设置
    rm -f -- "${unit_path}.d/proxy.conf"
    rmdir -- "${unit_path}.d" 2>/dev/null || true
  elif [[ $1 == yes ]]; then
    warn '用户服务代理目录是符号链接，已跳过代理设置清理。'
  fi
  if have_user_systemd; then
    systemctl --user daemon-reload || warn '用户服务配置重新加载失败，请核查后台状态。'
  fi
  step=删除程序和快捷链接
  if [[ -L $link && $(readlink -- "$link") == "$program" ]]; then
    rm -f -- "$link"
  fi
  rm -rf -- "$app_dir"
  if [[ $1 == yes ]]; then
    say '已处理默认程序目录。'
    step=清理配置、凭据、状态和缓存
    rm -rf -- "$state_dir" "$HOME/.config/pmev-worker" "$HOME/.cache/pmev-worker"
    removal='彻底清理已处理默认配置、凭据、状态和缓存目录，不涉及其他位置的副本。'
  else
    removal='普通卸载已处理默认程序目录，保留配置、凭据、状态、缓存和代理设置。'
  fi
}

main() {
  local url="" file="" sha256="" version="" service=yes action=install purge=no check=yes
  local bytes="" entries=() server_url="" toolchain="" config_path proxy="" min_glibc="" trust=""
  local has_export=no
  while (($#)); do
    case $1 in
      --url | --file | --sha256 | --version | --component | --server-url | --toolchain | --trust-root-file | --proxy)
        (($# >= 2)) || die "$1 缺少参数"
        case $1 in
          --url) url=$2 ;;
          --file) file=$2 ;;
          --sha256) sha256=$2 ;;
          --version) version=$2 ;;
          --component) entries+=("$2") ;;
          --server-url) server_url=$2 ;;
          --toolchain) toolchain=$2 ;;
          --trust-root-file) trust=$2; [[ -n $trust ]] || die "缺少信任根文件路径" ;;
          --proxy) configure_proxy "$2"; proxy=$2 ;;
        esac
        shift
        ;;
      --no-service) service=no ;;
      --skip-capability-check) check=no ;;
      --uninstall) action=uninstall; operation=卸载 ;;
      --purge) purge=yes ;;
      --help)
        operation=帮助
        usage >&"$report_out"
        return
        ;;
      *) die "未知选项，请用 --help 查看用法" ;;
    esac
    shift
  done

  step=检查运行环境
  [[ $(uname -s) == Linux ]] || die "只支持 Linux 与 WSL2"
  ((EUID != 0)) || die "请用普通用户运行，不要使用 root 或 sudo"
  [[ ${HOME:-} == /?* && -d $HOME ]] || die "HOME 未设置或不是目录"
  app_dir=$HOME/.local/share/pmev-worker
  program=$app_dir/bin/pmev-worker
  # worker 按自己的 SHA-256 在这里查找附件，所以换掉 worker 就换掉了整套文件。
  components=$program.components
  state_dir=$HOME/.local/state/pmev-worker
  link=$HOME/.local/bin/pmev-worker
  unit_path=$HOME/.config/systemd/user/$SERVICE
  config_path=$HOME/.config/pmev-worker/config.json

  if [[ $action == uninstall ]]; then
    uninstall "$purge"
    return
  fi
  step=核对安装参数和发布信息
  [[ $purge == no ]] || die "--purge 只能与 --uninstall 同用"
  [[ -z $url || -z $file ]] || die "--url 与 --file 只能选一个"

  if [[ -z $url && -z $file ]]; then
    [[ -z $sha256 && -z $version && ${#entries[@]} -eq 0 ]] ||
      die "--sha256、--version 和 --component 要与 --url 或 --file 同用"
    version=$RELEASE_VERSION
    case $(uname -m) in
      x86_64)
        min_glibc=$MIN_GLIBC_X86_64
        url=$RELEASE_URL_X86_64 sha256=$RELEASE_SHA256_X86_64 bytes=$RELEASE_BYTES_X86_64
        read -ra entries <<<"$RELEASE_COMPONENTS_X86_64"
        ;;
      aarch64)
        url=$RELEASE_URL_AARCH64 sha256=$RELEASE_SHA256_AARCH64 bytes=$RELEASE_BYTES_AARCH64
        read -ra entries <<<"$RELEASE_COMPONENTS_AARCH64"
        ;;
      *) die "没有适用于本机架构的发布包" ;;
    esac
    [[ -n $url ]] || die "此脚本没有写入发布信息，请用 --url 或 --file 加 --sha256 指定制品"
  fi
  sha256=${sha256,,}
  [[ $sha256 =~ ^[0-9a-f]{64}$ ]] || die "SHA-256 应为 64 位十六进制，请核对 --sha256"

  step=系统能力预检
  if ! check_capabilities "$min_glibc"; then
    [[ $check == no ]] || die "系统能力不足，请先解决上述预检问题再重试"
    show_start=no
    notice '系统能力不足，按本次选项继续安装。请先解决上述问题，隔离条件待确认。'
  fi

  step=准备安装目录和暂存目录
  mkdir -p -- "$app_dir/bin"
  staging=$(mktemp -d -- "$app_dir/.staging.XXXXXXXX")
  staging_ready=yes
  local candidate=$staging/pmev-worker
  step=核对下载地址
  [[ -z $url || $url == https://* ]] || die "下载地址必须是 https://"
  if [[ -n $bytes ]]; then
    step=检查磁盘空间
    check_disk "$bytes"
  fi
  step=获取下载锁
  lock_downloads
  step='获取程序文件并校验 SHA-256'
  obtain "${url:-$file}" "$sha256" "$MAX_BYTES" "$candidate"

  step=设置程序执行权限
  chmod 755 -- "$candidate"
  local report
  step=程序自检和版本核对
  report=$(timeout 30 "$candidate" self-check </dev/null {report_out}>&- {report_err}>&-) || die "程序自检失败，请确认安装包适用于本系统"
  [[ $report =~ ^pmev-worker\ ([0-9A-Za-z.+-]+)\ self-check\ ok$ ]] || die "程序自检输出异常，请核对安装包来源"
  [[ -z $version || ${BASH_REMATCH[1]} == "$version" ]] || die "自检通过，但程序版本不匹配，请核对发布版本"
  version=${BASH_REMATCH[1]}
  say '程序 SHA-256 校验和自检通过。自检只核对程序启动和版本响应。'

  if ((${#entries[@]})); then
    step=准备并校验附件
    stage_components "${entries[@]}"
  fi
  step=确认是否有任务正在执行
  lock_idle
  step=将候选程序同步到磁盘
  sync -- "$candidate"
  if [[ -n $server_url || -n $toolchain || -n $trust ]]; then
    step=初始化配置
    [[ -n $server_url && -n $toolchain ]] || die "--server-url 与 --toolchain 须一起提供"
    init_config "$config_path" "$server_url" "$toolchain" "$trust" "$candidate"
  fi
  local old set
  old=$(sha256sum 2>/dev/null <"$program" || true)
  # 先放好附件再换程序：换程序是一次改名，之前的一套始终完整。
  if ((${#entries[@]})); then
    step=写入附件
    mkdir -p -- "$components"
    rm -rf -- "${components:?}/$sha256"
    mv -T -- "$staging/set" "$components/$sha256"
    say '附件已写入，程序尚待替换。'
  else
    notice '本次未随包安装证明导出工具。可另行配置，正式验证能力待确认。'
  fi
  step=写入并替换程序
  mv -fT -- "$candidate" "$program"
  say '程序已写入。'
  if [[ $has_export == yes ]]; then
    say '已随包安装证明导出工具。请核对匹配的 Lean 版本，正式验证能力待确认。'
  elif [[ $has_export == unversioned ]]; then
    say '已随包安装证明导出工具，但未标明 Lean 版本，无法自动选用。请核对附件或单独配置，正式验证能力待确认。'
  elif ((${#entries[@]})); then
    say '已安装其他附件，本次未随包安装证明导出工具。可另行配置，正式验证能力待确认。'
  fi
  step=清理旧附件
  # 重装同一版本时可能还有一次升级在试运行，旧的附件要留给回滚用。
  if [[ ${old%% *} != "$sha256" ]]; then
    for set in "$components"/*/; do
      case $set in
        "$components/$sha256/" | "$components/downloads/") ;;
        *) rm -rf -- "$set" ;;
      esac
    done
  fi
  # 先放开任务锁，重启后的 worker 才能领取任务。
  exec 8>&- 9>&-
  step=设置程序快捷链接
  mkdir -p -- "${link%/*}"
  if [[ -L $link || ! -e $link ]]; then
    ln -sfn -- "$program" "$link"
  else
    say '快捷链接位置已有其他文件，未改动。请使用下方完整命令。'
  fi

  check_output
  if [[ ! -f $config_path ]]; then
    show_start=no
    notice '缺少配置或无法确认配置文件存在。请核对账号和目录权限，确认缺失后可重新安装并同时指定 --server-url 与 --toolchain。仅登记令牌无法启动。'
  elif [[ -z $server_url ]]; then
    say '已保留原配置，内容未核查。请核对中心地址和 Lean 设置。'
  fi
  if [[ $service == no ]]; then
    service_mode=manual
    say '本次未安装服务，原有服务和代理设置未改动。手动运行也需要 systemd 用户实例和资源委派。'
    if [[ -n $proxy ]]; then say '代理参数只用于本次安装。'; fi
  elif have_user_systemd; then
    step=写入用户服务文件
    mkdir -p -- "${unit_path%/*}"
    write_unit "$unit_path"
    say '已写入用户服务文件。'
    if [[ -n $proxy ]]; then
      step=写入用户服务代理设置
      write_proxy_dropin "${unit_path}.d" "$proxy"
      say '已写入代理设置，用户服务能否通过代理连接仍待确认。'
    elif [[ -n ${HTTPS_PROXY:-${https_proxy:-}} && ! -f ${unit_path}.d/proxy.conf ]]; then
      notice '用户服务不会自动继承终端代理设置。需要时请用 --proxy 指定，请勿传入凭据。'
    else
      say '本次未更改代理设置，已有设置会保留。'
    fi
    check_output
    step=重新加载用户服务配置
    systemctl --user daemon-reload
    step=启用用户服务
    systemctl --user enable "$SERVICE"
    say '已启用用户服务，后台运行待确认。'
    # 只重启已在运行的服务；首次安装要先登记。
    step=尝试重启原先运行的用户服务
    systemctl --user try-restart "$SERVICE"
    service_mode=enabled
    say '只对原本在运行的服务尝试重启，未运行的服务不会因此启动。'
    if [[ $on_wsl == yes ]]; then
      say 'WSL2 需要保持发行版运行，休眠后节点会离线。'
    fi
  else
    say '用户服务不可用，本次未安装服务，旧代理设置未改动。请恢复 systemd 用户实例和资源委派后再试。'
  fi
}

trap cleanup EXIT
main "$@"
