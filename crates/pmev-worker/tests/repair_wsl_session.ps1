using namespace System.Management.Automation.Language
# 直接用 Windows PowerShell 5.1 或 pwsh -NoProfile -NonInteractive -File 运行，无需 WSL 或 Pester。
# 只读生产脚本。先移除整个进程入口、替换时钟并校验剩余调用，再执行内存中的副本。
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$path = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../../../deploy/scripts/Repair-PmevWslSession.ps1')).Path
$bytes = [IO.File]::ReadAllBytes($path)
if ([BitConverter]::ToString($bytes, 0, 3) -ne 'EF-BB-BF') { throw '恢复脚本需要 UTF-8 BOM' }
$tokens = $errors = $null
$tree = [Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw $errors[0] }

function Find-WslEntry([ScriptBlockAst]$Tree) {
    $functions = @($Tree.FindAll({param($n) $n -is [FunctionDefinitionAst] -and $n.Name -eq 'Invoke-PmevWsl'}, $true))
    if ($functions.Count -ne 1 -or $functions[0] -notin $Tree.EndBlock.Statements) {
        throw 'WSL 进程入口不唯一或不在脚本顶层，拒绝运行'
    }
    $functions[0].Extent
}

$entry = Find-WslEntry $tree
$stub = 'function Invoke-PmevWsl([string[]]$Arguments, [int]$TimeoutMs) { Get-FakeWslReply $Arguments $TimeoutMs }'
$source = $tree.Extent.Text.Remove($entry.StartOffset, $entry.Text.Length).Insert($entry.StartOffset, $stub)
$source = $source.Replace('[Diagnostics.Stopwatch]::StartNew()', '$fixture.Clock')
$testTree = [Parser]::ParseInput($source, [ref]$tokens, [ref]$errors)
if ($errors.Count -or (Find-WslEntry $testTree).Text -cne $stub -or -not $source.Contains('$fixture.Clock')) {
    throw '隔离 WSL 或替换时钟失败，拒绝运行'
}
$commands = @('Get-FakeWslReply', 'Set-StrictMode', 'Start-Sleep', 'Write-Host', 'Where-Object')
$commands += @($testTree.FindAll({param($n) $n -is [FunctionDefinitionAst]}, $true) | ForEach-Object { $_.Name })
foreach ($call in $testTree.FindAll({param($n) $n -is [CommandAst]}, $true)) {
    if ($call.GetCommandName() -notin $commands -or $call.InvocationOperator -ne 'Unknown' -or $call.Redirections.Count) {
        throw "未隔离的命令 $($call.Extent.Text)"
    }
}
$methods = @('Min','ContainsKey','Trim','TrimEnd','Substring','Escape','NewGuid','ToString','ShouldProcess')
foreach ($call in $testTree.FindAll({param($n) $n -is [InvokeMemberExpressionAst]}, $true)) {
    if ($call.Member.Extent.Text -eq 'new' -and $call.Expression.Extent.Text -eq '[TimeoutException]') { continue }
    if ($call.Member.Extent.Text -notin $methods) { throw "未隔离的方法 $($call.Extent.Text)" }
}
$binding = $testTree.ParamBlock.Attributes | Where-Object { $_.TypeName.Name -eq 'CmdletBinding' }
if ($binding.Extent.Text -notmatch 'SupportsShouldProcess' -or $binding.Extent.Text -notmatch 'ConfirmImpact\s*=\s*[''"]High[''"]') {
    throw '恢复必须使用高影响确认'
}
# 正常路径和 -WhatIf 保留真实 ShouldProcess；仅在模拟交互式拒绝时直接返回 false。
$checks = @($testTree.FindAll({param($n) $n -is [InvokeMemberExpressionAst] -and $n.Member.Extent.Text -eq 'ShouldProcess'}, $true))
if ($checks.Count -ne 1 -or $checks[0].Expression.Extent.Text -ne '$PSCmdlet') { throw '缺少唯一确认点' }
$check = $checks[0].Extent
$instrumented = '$( $fixture.Confirmations++; $fixture.Prompt = $messages -join " "; ' +
                '$fixture.Impact = $ConfirmPreference; if ($fixture.Deny) { $false } else { ' + $check.Text + ' } )'
$repair = [scriptblock]::Create($source.Remove($check.StartOffset, $check.Text.Length).Insert($check.StartOffset, $instrumented))

function Start-Sleep([int]$Milliseconds) {
    if ($Milliseconds -le 0 -or $Milliseconds -gt 5000) { Reject-Call "异常等待 $Milliseconds ms" }
    $fixture.Clock.ElapsedMilliseconds += $Milliseconds
}

function Reject-Call([string]$Reason) {
    $fixture.Violation = $Reason
    throw $Reason
}

function New-Reply([string]$Output = '', [int]$Code = 0, [string]$Err = '') {
    if ($Output) { $Output += "`n" }
    if ($Err) { $Err += "`n" }
    [pscustomobject]@{ ExitCode = $Code; StdOut = $Output; StdErr = $Err }
}

function Get-FakeWslReply([string[]]$Argv, [int]$Timeout) {
    $f = $fixture
    $f.Calls++
    if ($Timeout -le 0 -or $Timeout -gt 5000 -or ($f.Clock.ElapsedMilliseconds + $Timeout) -gt 120000) {
        Reject-Call "超出时间预算 $Timeout ms / $($f.Clock.ElapsedMilliseconds) ms"
    }
    if ($Argv -match '\s|^$') { Reject-Call '命令必须按参数传递' }
    $line = $Argv -join ' '
    $rechecking = $f.Confirmations -gt 0 -and $f.Starts -eq 0
    if ($line -ceq '--list --running --verbose') {
        $f.RunningChecked = $true
        if ($rechecking) { $f.Rechecked.List = $true }
        if ($f.ListTimeout) {
            if ($f.Calls -gt 1) { Reject-Call '发行版列表超时不可继续探测' }
            throw [TimeoutException]::new('list timeout')
        }
        if ($rechecking -and $f.Gone) { return New-Reply '  NAME STATE VERSION' }
        return New-Reply ("  NAME STATE VERSION`r`n" + $f.List)
    }

    if (-not $f.RunningChecked) { Reject-Call "未紧邻检查运行状态 $line" }
    $f.RunningChecked = $false
    $f.Guest++
    $distro = $f.Distribution
    $id = $f.Uid
    $service = "user@$id.service"
    if ($line -ceq "-d $distro -u root --exec /usr/bin/systemctl --no-ask-password --no-block start $service") {
        $f.Starts++
        if (-not $rechecking -or $f.Confirmations -ne 1 -or $f.Deny -or $f.Rechecked.Count -ne 6) {
            Reject-Call "未在确认后完成复核或重复启动 ($($f.Rechecked.Keys -join ','))"
        }
        if ($f.StartError -eq 'timeout') { throw [TimeoutException]::new('start timeout') }
        if ($f.StartError -eq 'denied') { return New-Reply '' 1 'untrusted-stderr' }
        return New-Reply
    }
    $prefix = "-d $distro --exec "
    if (-not $line.StartsWith($prefix, [StringComparison]::Ordinal)) { Reject-Call "错误的发行版或身份 $line" }
    $cmd = $line.Substring($prefix.Length)
    if ($cmd -ceq $f.TimeoutCommand -and $f.TimeoutCount -gt 0) {
        $f.TimeoutCount--
        $f.Clock.ElapsedMilliseconds += $Timeout
        throw [TimeoutException]::new('模拟普通用户探测超时')
    }
    $manager = $f.Manager
    if ($f.Starts) { $manager = $f.AfterStart }
    elseif ($rechecking -and $f.ChangedManager) { $manager = $f.ChangedManager }
    elseif ($manager -eq 'activating' -and $f.Clock.ElapsedMilliseconds -ge 1000) { $manager = $f.AfterActivation }
    $socket = ($manager -eq 'active' -and $f.Clock.ElapsedMilliseconds -ge $f.SocketMs) -or ($rechecking -and $f.NewSocket)
    $bus = "/run/user/$id/bus"
    $envPrefix = "/usr/bin/env XDG_RUNTIME_DIR=/run/user/$id DBUS_SESSION_BUS_ADDRESS=unix:path=$bus "
    $group = "/user.slice/user-$id.slice/$service"
    $probe = '/usr/bin/systemctl --user show --property=Version --value'
    switch -CaseSensitive ($cmd) {
        '/usr/bin/id -u' {
            if ($rechecking) { $f.Rechecked.Uid = $true }
            if (($rechecking -and $f.ChangedUid) -or ($f.Starts -and $f.PostUid) -or
                ($f.ControllerChecks -and $f.LateUid) -or ($f.RetryUid -and $f.TimeoutCount -eq 0)) {
                return New-Reply '1001'
            }
            return New-Reply $f.Uid
        }
        '/usr/bin/cat /proc/1/stat' {
            if ($rechecking) { $f.Rechecked.Instance = $true }
            $stamp = if ($rechecking -and $f.Restarted) { 12346 } else { 12345 }
            return New-Reply "1 (systemd) S 0 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 $stamp"
        }
        '/usr/bin/systemctl is-system-running' {
            if ($f.Clock.ElapsedMilliseconds -lt $f.BootMs) { return New-Reply $f.BootState 1 }
            return New-Reply 'running'
        }
        "/usr/bin/systemctl show --property=LoadState,ActiveState $service" {
            if ($rechecking) { $f.Rechecked.Manager = $true }
            return New-Reply "LoadState=$($f.Load)`nActiveState=$manager"
        }
        '/usr/bin/printenv XDG_RUNTIME_DIR' {
            if ($f.RuntimeDir) { return New-Reply $f.RuntimeDir }
            return New-Reply '' 1
        }
        '/usr/bin/printenv DBUS_SESSION_BUS_ADDRESS' {
            if ($f.BusAddress) { return New-Reply $f.BusAddress }
            return New-Reply '' 1
        }
        "/usr/bin/env LC_ALL=C /usr/bin/stat --format=%F:%u $bus" {
            if ($rechecking) { $f.Rechecked.Socket = $true }
            if ($f.StatError) { return New-Reply '' 1 'Permission denied' }
            if ($f.WrongOwner) { return New-Reply 'socket:1001' }
            if ($socket) { return New-Reply "socket:$id" }
            return New-Reply '' 1 "/usr/bin/stat: cannot statx '$bus': No such file or directory"
        }
        ('/usr/bin/env LC_ALL=C ' + $probe) {
            if ($rechecking) { $f.Rechecked.Probe = $true }
            if ($f.Contradiction) { return New-Reply '255' }
            return New-Reply '' 1 ('Failed to connect to bus: ' + $f.BusReason)
        }
        ($envPrefix + $probe) {
            if (-not $socket) { Reject-Call '总线不存在时不得补路径' }
            $f.BusChecks++
            if ($f.BusError) { return New-Reply '' 1 'untrusted-stderr' }
            return New-Reply '255'
        }
        "/usr/bin/cat /sys/fs/cgroup$group/cgroup.controllers" {
            $f.ControllerChecks++
            return New-Reply $f.Controllers
        }
    }
    $scope = $envPrefix + '/usr/bin/systemd-run --user --scope --quiet --slice=app.slice --property=Delegate=yes --unit='
    if ($cmd -cmatch ('^' + [regex]::Escape($scope) + '(pmev-check-[0-9a-f]{32}\.scope) ')) {
        $f.Scopes++
        $unit = $Matches[1]
        $cg = "$group/app.slice/$unit"
        if ($cmd -cne "$scope$unit /usr/bin/cat /proc/self/cgroup /sys/fs/cgroup$cg/cgroup.controllers" -or
            -not $f.BusChecks -or -not $f.ControllerChecks) { Reject-Call "非法或过早的 scope $cmd" }
        if ($f.WrongScope) { $cg = "$group/app.slice/other.scope" }
        return New-Reply "0::$cg`n$($f.ScopeControllers)"
    }
    Reject-Call "意外命令 $line"
}

$caseCount = 0
function Test-Repair {
    param(
        [string]$Name, [hashtable]$Options = @{}, [string]$Distribution = 'Ubuntu-24.04',
        [switch]$Check, [switch]$WhatIfOnly, [switch]$Success, [switch]$NoGuest, [switch]$NoCall,
        [hashtable]$Defaults = @{}, [switch]$OmitConfirm,
        [int]$Starts = 0, [int]$Scopes = 0, [int]$MinElapsed = 0, [int]$MaxElapsed = 120000,
        [int]$Confirmations = 0, [string]$ErrorText = ''
    )
    $fixture = @{
        Clock = [pscustomobject]@{ ElapsedMilliseconds = 0L }
        Calls = 0; Guest = 0; Starts = 0; Scopes = 0; Confirmations = 0; Rechecked = @{}
        BusChecks = 0; ControllerChecks = 0; Violation = ''; Deny = $false; Prompt = ''; Impact = ''
        Distribution = $Distribution; LateUid = $false; PostUid = $false; WrongScope = $false
        TimeoutCommand = ''; TimeoutCount = 1; BootState = 'starting'; BusError = $false; BusReason = 'No such file or directory'
        List = '* Ubuntu-24.04   Running  2'; ListTimeout = $false; Gone = $false; RunningChecked = $false
        Uid = '1000'; ChangedUid = $false; RetryUid = $false; Restarted = $false; BootMs = 0
        Manager = 'inactive'; ChangedManager = ''; AfterStart = 'active'; AfterActivation = 'active'; Load = 'loaded'
        NewSocket = $false; SocketMs = 0; RuntimeDir = ''; BusAddress = ''; StatError = $false; WrongOwner = $false
        Contradiction = $false; StartError = ''; Controllers = 'memory pids'; ScopeControllers = 'memory pids'
    }
    foreach ($key in $Options.Keys) {
        if (-not $fixture.ContainsKey($key)) { throw "未定义的测试条件 $key" }
        $fixture[$key] = $Options[$key]
    }
    $params = @{ Distribution = $Distribution }
    $PSDefaultParameterValues = $Defaults
    $ConfirmPreference = 'None'
    if (-not $fixture.Deny -and -not $OmitConfirm) { $params.Confirm = $false }
    if (-not $Check) { $params.StartUserManager = $true }
    if ($WhatIfOnly) { $params.WhatIf = $true }
    $messages = [Collections.Generic.List[string]]::new()
    $failure = ''
    try {
        & $repair @params *>&1 | ForEach-Object { $messages.Add($_.ToString()) }
    } catch {
        $failure = $_.Exception.Message
    }
    $details = ($messages -join ' ') + " $failure"
    if ($fixture.Violation) { throw "[$Name] $($fixture.Violation)" }
    if ($Starts -or $Scopes) { $Confirmations = 1 }
    if ($Success -ne ($failure -eq '') -or -not $failure.Contains($ErrorText) -or $fixture.Starts -ne $Starts -or
        $fixture.Scopes -ne $Scopes -or ($NoGuest -and ($fixture.Guest -or -not $fixture.Calls)) -or
        ($NoCall -and $fixture.Calls) -or $fixture.Clock.ElapsedMilliseconds -lt $MinElapsed -or
        $fixture.Clock.ElapsedMilliseconds -gt $MaxElapsed -or $fixture.Confirmations -ne $Confirmations) {
        throw "[$Name] 调用 $($fixture.Calls)，确认 $($fixture.Confirmations)，启动 $($fixture.Starts)，scope $($fixture.Scopes)，等待 $($fixture.Clock.ElapsedMilliseconds) ms。$details"
    }
    if ($Success -and (-not $fixture.BusChecks -or -not $fixture.ControllerChecks)) { throw "[$Name] 缺少用户复验" }
    if ($details.Contains('当前用户会话已就绪') -ne [bool]$Success -or $details.Contains('untrusted-stderr')) {
        throw "[$Name] 输出错误 $details"
    }
    if ($fixture.Deny -and $fixture.Impact -ne 'High') { throw "[$Name] 继承了调用者的免确认偏好" }
    if ($fixture.Confirmations -and $fixture.Manager -eq 'inactive') {
        foreach ($term in $Distribution, "UID $($fixture.Uid)", '发行版内 root', '旧矿机') {
            if (-not $fixture.Prompt.Contains($term)) { throw "[$Name] 确认前缺少风险提示 $term" }
        }
    }
    $script:caseCount++
}

Test-Repair '只查，缺失' -Check -ErrorText '标准用户总线缺失'
Test-Repair '只查，已就绪' @{ Manager = 'active' } -Check -Success
Test-Repair '默认参数不能替用户选择发行版' -Check -Defaults @{ '*:Distribution' = 'Ubuntu-24.04' } -NoCall -ErrorText '默认参数'
Test-Repair '默认参数不能开启恢复' -Check -Defaults @{ '*:StartUserManager' = $true } -NoCall -ErrorText '默认参数'
Test-Repair '默认参数不能关闭确认' -Defaults @{ '*:Confirm' = $false } -OmitConfirm -NoCall -ErrorText '默认参数'
foreach ($pattern in 'Repair-PmevWslSession.ps1:cf', 'Repair*:Conf', '*WslSession.ps1:Confirm', '*:C*nfirm') {
    Test-Repair "不能通过 $pattern 关闭确认" -Defaults @{ $pattern = $false } -NoCall -ErrorText '默认参数'
}
Test-Repair '默认参数已禁用' -Defaults @{ '*:Confirm' = $false; Disabled = $true } -Success -Starts 1 -Scopes 1
Test-Repair '无关默认参数' -Defaults @{ 'Remove-Item:Confirm' = $false } -Success -Starts 1 -Scopes 1
Test-Repair '恢复模式，已就绪' @{ Manager = 'active' } -Success -Scopes 1
Test-Repair '停机发行版' @{ List = '* Debian Running 2' } -NoGuest
Test-Repair '列表误含停机发行版' @{ List = '* Ubuntu-24.04 Stopped 2' } -NoGuest
Test-Repair '拒绝 WSL1' @{ List = '* Ubuntu-24.04 Running 1' } -NoGuest
Test-Repair '拒绝相似名称' @{ List = '* Ubuntu-24.04-dev Running 2' } -NoGuest
Test-Repair '重名' @{ List = "* Ubuntu-24.04 Running 2`r`n  Ubuntu-24.04 Running 2" } -NoGuest
Test-Repair '列表超时' @{ ListTimeout = $true } -NoGuest -ErrorText 'WSL2 运行状态超时'
foreach ($bad in '-d', 'Ubuntu;id', 'Ubuntu 24', '..\Ubuntu', "Ubuntu`n") {
    Test-Repair "名称 $bad" -Distribution $bad -NoCall
}
foreach ($uid in '0', '-1', '01000', '4294967295', '1000;id', "1000`n1001") {
    Test-Repair "UID $uid" @{ Uid = $uid } -ErrorText 'UID'
}
Test-Repair '查询无权限' @{ StatError = $true } -ErrorText '总线'
Test-Repair '总线属主不符' @{ Manager = 'active'; WrongOwner = $true } -ErrorText '总线'
Test-Repair '运行目录允许一个尾斜线' @{ RuntimeDir = '/run/user/1000/'; Manager = 'active' } -Check -Success
Test-Repair '运行目录尾斜线可恢复' @{ RuntimeDir = '/run/user/1000/'; BusAddress = 'unix:path=/run/user/1000/bus' } -Success -Starts 1 -Scopes 1
foreach ($dir in '/run/user/1000//', '/run/user/1001/', '/run/user/1000/../1000/') {
    Test-Repair "拒绝运行目录 $dir" @{ RuntimeDir = $dir } -ErrorText 'XDG_RUNTIME_DIR'
}
foreach ($address in 'unix:path=/run/user/1001/bus', 'unix:path=/run/user/1000/bus/') {
    Test-Repair "拒绝总线地址 $address" @{ BusAddress = $address } -ErrorText 'DBUS_SESSION_BUS_ADDRESS'
}
Test-Repair '文件缺失但用户服务可达' @{ Contradiction = $true } -ErrorText '总线'
Test-Repair '管理器未加载' @{ Load = 'not-found' } -ErrorText '加载'
Test-Repair '管理器故障' @{ Manager = 'failed' } -ErrorText '运行状态'
Test-Repair 'systemd 降级' @{ BootState = 'degraded'; BootMs = 10000 } -ErrorText 'systemd'
Test-Repair 'systemd 未知转就绪' @{ BootState = 'unknown'; BootMs = 1000; Manager = 'active' } -Check -Success -MinElapsed 1000
Test-Repair '只查临退出前用户改变' @{ Manager = 'active'; LateUid = $true } -Check -ErrorText 'UID'
foreach ($cmd in '/usr/bin/id -u', '/usr/bin/cat /proc/1/stat', '/usr/bin/systemctl is-system-running') {
    Test-Repair "首次只读探测超时后重试 $cmd" @{ TimeoutCommand = $cmd; Manager = 'active' } -Check -Success -MinElapsed 5000
}
Test-Repair '身份探测反复超时受总限约束' @{ TimeoutCommand = '/usr/bin/id -u'; TimeoutCount = 100 } -MinElapsed 120000 -ErrorText '等待用户会话超时'
Test-Repair '首次 PID1 超时后 UID 改变' @{ TimeoutCommand = '/usr/bin/cat /proc/1/stat'; RetryUid = $true } -MinElapsed 5000 -ErrorText 'UID'
Test-Repair '激活中转为就绪' @{ Manager = 'activating' } -Success -Scopes 1 -MinElapsed 1000
Test-Repair '激活中回到非活动状态不代为启动' @{ Manager = 'activating'; AfterActivation = 'inactive' } -ErrorText '已停止'
Test-Repair '刚激活后总线稍晚出现' @{ Manager = 'activating'; SocketMs = 3000 } -Check -Success -MinElapsed 3000
Test-Repair '未见激活过程且总线缺失' @{ Manager = 'active'; SocketMs = 3000 } -MaxElapsed 0 -ErrorText '总线'
Test-Repair '刚激活但总线查询无权限' @{ Manager = 'activating'; StatError = $true } -MaxElapsed 1000 -ErrorText '总线'
Test-Repair '刚激活但总线属主错误' @{ Manager = 'activating'; WrongOwner = $true } -MaxElapsed 1000 -ErrorText '总线'
Test-Repair '慢启动' @{ BootMs = 65000; Manager = 'active' } -Check -Success -MinElapsed 65000
Test-Repair '总超时' @{ BootMs = 300000 } -MinElapsed 120000 -ErrorText '等待用户会话超时'
Test-Repair '缺 pids' @{ Manager = 'active'; Controllers = 'memory' } -ErrorText 'pids'
Test-Repair '缺 memory' @{ Manager = 'active'; Controllers = 'pids' } -ErrorText 'memory'
Test-Repair 'WhatIf' -WhatIfOnly -Confirmations 1 -ErrorText '取消'
Test-Repair '用户拒绝' @{ Deny = $true } -Confirmations 1 -ErrorText '取消'
Test-Repair '确认后离线' @{ Gone = $true } -Confirmations 1 -ErrorText 'WSL2'
Test-Repair '确认后重启' @{ Restarted = $true } -Confirmations 1 -ErrorText '实例'
Test-Repair '确认后用户改变' @{ ChangedUid = $true } -Confirmations 1 -ErrorText 'UID'
Test-Repair '确认后管理器故障' @{ ChangedManager = 'failed' } -Confirmations 1 -ErrorText '运行状态'
Test-Repair '确认后转为可用' @{ ChangedManager = 'active' } -Confirmations 1 -ErrorText '变化'
Test-Repair '确认后总线出现' @{ NewSocket = $true } -Confirmations 1 -ErrorText '总线'
Test-Repair '一次恢复' -Success -Starts 1 -Scopes 1
Test-Repair '一次启动后等待总线，不重发' @{ SocketMs = 3000 } -Success -Starts 1 -Scopes 1 -MinElapsed 3000
Test-Repair '一次启动后总线始终缺失' @{ SocketMs = 240000 } -Starts 1 -MinElapsed 120000 -ErrorText '等待用户会话超时'
Test-Repair '明确缺少总线环境' @{ BusReason = '$DBUS_SESSION_BUS_ADDRESS and $XDG_RUNTIME_DIR not defined (consider using --machine=...)' } -Success -Starts 1 -Scopes 1
Test-Repair '非默认发行版和 UID' @{ List = "* Debian Running 2`r`n  Linux_test-2 运行中 2"; Uid = '1007' } -Distribution 'Linux_test-2' -Success -Starts 1 -Scopes 1
Test-Repair '启动超时不重发' @{ StartError = 'timeout' } -Starts 1 -ErrorText '不会重发'
Test-Repair '启动被拒不重发' @{ StartError = 'denied' } -Starts 1 -ErrorText '不会重发'
Test-Repair '启动后仍离线' @{ AfterStart = 'inactive' } -Starts 1 -ErrorText '超时'
Test-Repair '启动后默认用户改变' @{ PostUid = $true } -Starts 1 -ErrorText 'UID'
Test-Repair '启动后用户总线探测失败' @{ BusError = $true } -Starts 1 -ErrorText 'systemctl --user'
Test-Repair '恢复后委派不足' @{ Controllers = 'pids' } -Starts 1 -ErrorText 'memory'
Test-Repair 'scope 实际缺 pids' @{ ScopeControllers = 'memory' } -Starts 1 -Scopes 1 -ErrorText 'pids'
Test-Repair 'scope 不是当前进程' @{ WrongScope = $true } -Starts 1 -Scopes 1 -ErrorText 'Delegate=yes'
Write-Output "PASS $caseCount isolated WSL session cases (PowerShell $($PSVersionTable.PSVersion))"
