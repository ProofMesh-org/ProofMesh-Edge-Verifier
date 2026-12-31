#requires -Version 5.1
<#
.SYNOPSIS
    检查已打开的 WSL2 发行版中默认普通用户的 systemd 会话。
.DESCRIPTION
    保持该发行版的终端打开。默认只读，不创建作用域。
    -StartUserManager 在确认后可临时启动用户管理器，并以普通用户验证
    Delegate=yes 作用域。已有启用的用户服务（包括旧矿机）可能随之启动。
    不修改常驻设置。一次恢复不能保证下次冷启动仍然有效。
.EXAMPLE
    .\Repair-PmevWslSession.ps1 -Distribution Ubuntu-24.04
.EXAMPLE
    .\Repair-PmevWslSession.ps1 -Distribution Ubuntu-24.04 -StartUserManager
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High', PositionalBinding = $false)]
param(
    [Parameter(Mandatory = $true)]
    [ValidateScript({ $_ -cmatch '\A[A-Za-z0-9][A-Za-z0-9._-]{0,63}\z' })]
    [string]$Distribution,
    [switch]$StartUserManager
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
# PowerShell counts defaults from a profile (even '*:Confirm' = $false) as
# bound arguments. Do not let a profile choose the distro or authorize a start.
if (-not $PSDefaultParameterValues['Disabled']) {
    foreach ($key in $PSDefaultParameterValues.Keys) {
        if ($key -notmatch '^(.+):([^:]+)$') { continue }
        $commandPattern = $Matches[1].Trim([char[]]" '`"")
        $parameterPattern = $Matches[2].Trim([char[]]" -'`"")
        if ('Repair-PmevWslSession.ps1' -notlike $commandPattern -and
            $MyInvocation.MyCommand.Name -notlike $commandPattern -and
            $MyInvocation.InvocationName -notlike $commandPattern -and $PSCommandPath -notlike $commandPattern) { continue }
        if ('Distribution' -like "$parameterPattern*" -or ($StartUserManager -and (
            'StartUserManager' -like "$parameterPattern*" -or 'Confirm' -like "$parameterPattern*" -or
            'cf' -like "$parameterPattern*"))) {
            throw '请移除匹配本脚本的默认参数，或在 -NoProfile 的新 PowerShell 窗口中明确指定发行版和操作。'
        }
    }
}
# Only an explicit -Confirm:$false can waive the prompt, not a caller's preference.
if (-not $PSBoundParameters.ContainsKey('Confirm')) { $ConfirmPreference = 'High' }

function Invoke-PmevWsl([string[]]$Arguments, [int]$TimeoutMs) {
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
        throw '请从 Windows PowerShell 或 Windows 上的 pwsh 运行此脚本。'
    }
    # Native System32 even in a WOW64 process. Never search PATH or invoke a shell.
    $windows = [Environment]::GetFolderPath([Environment+SpecialFolder]::Windows)
    $system = if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
        'Sysnative'
    } else { 'System32' }
    $exe = [IO.Path]::Combine($windows, $system, 'wsl.exe')
    if (-not $windows -or -not [IO.File]::Exists($exe)) { throw '未找到系统 wsl.exe。' }
    # ProcessStartInfo.ArgumentList is unavailable in Windows PowerShell 5.1.
    foreach ($arg in $Arguments) {
        if ($arg -cnotmatch '\A[A-Za-z0-9._/:@=,%+-]+\z') { throw 'WSL 参数无效。' }
    }
    $process = [Diagnostics.Process]::new()
    $output = [IO.MemoryStream]::new()
    try {
        $info = $process.StartInfo
        $info.FileName = $exe
        $info.WorkingDirectory = $windows
        $info.Arguments = $Arguments -join ' '
        $info.UseShellExecute = $false
        $info.CreateNoWindow = $true
        $info.RedirectStandardOutput = $true
        $info.RedirectStandardError = $true
        $info.StandardErrorEncoding = [Text.Encoding]::UTF8
        $info.RedirectStandardInput = $true
        # Avoid translating unrelated Windows development tools into Linux PATH.
        # Keep explicit bus settings visible to the user probes, never to root.
        $info.EnvironmentVariables['PATH'] = [IO.Path]::Combine($windows, 'System32')
        $forward = @($info.EnvironmentVariables['WSLENV'] -split ':' -match '^(XDG_RUNTIME_DIR|DBUS_SESSION_BUS_ADDRESS)(/.*)?$')
        $info.EnvironmentVariables.Remove('WSLENV')
        if ($Arguments[0] -ceq '-d' -and $Arguments[2] -ceq '--exec' -and $forward.Count) {
            $info.EnvironmentVariables['WSLENV'] = $forward -join ':'
        }
        $watch = [Diagnostics.Stopwatch]::StartNew()
        if (-not $process.Start()) { throw 'wsl.exe' }
        $process.StandardInput.Close()
        $stdout = $process.StandardOutput.BaseStream.CopyToAsync($output)
        $stderr = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit([Math]::Max(0, [int]($TimeoutMs - $watch.ElapsedMilliseconds))) -or
            -not [Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($stdout, $stderr),
                [Math]::Max(0, [int]($TimeoutMs - $watch.ElapsedMilliseconds)))) {
            # End only this Windows client. A dispatched systemd job may still run.
            try { $process.Kill() } catch {}
            throw [TimeoutException]::new('WSL 命令超时，无法核实会话。')
        }
        # wsl --list normally writes UTF-16LE. Linux programs write UTF-8.
        $bytes = $output.ToArray()
        $encoding = [Text.Encoding]::UTF8
        if ($Arguments[0] -ceq '--list' -and $bytes.Length -ge 2 -and
            ($bytes[1] -eq 0 -or ($bytes[0] -eq 255 -and $bytes[1] -eq 254))) {
            $encoding = [Text.Encoding]::Unicode
        }
        [pscustomobject]@{
            ExitCode = $process.ExitCode
            StdOut = $encoding.GetString($bytes).TrimStart([char]0xfeff)
            StdErr = $stderr.Result
        }
    } catch [TimeoutException] { throw } catch {
        throw '无法执行系统 WSL 命令，请检查 Windows 的 WSL 功能。'
    } finally {
        $process.Dispose()
        $output.Dispose()
    }
}

function Invoke-PmevChecked([string[]]$Command) {
    $left = $deadline - $clock.ElapsedMilliseconds
    if ($left -le 0) { throw [TimeoutException]::new($timeoutMessage) }
    $result = Invoke-PmevWsl -Arguments $Command -TimeoutMs ([Math]::Min(5000, [int]$left))
    if ($clock.ElapsedMilliseconds -ge $deadline) { throw [TimeoutException]::new($timeoutMessage) }
    return $result
}

function Assert-PmevRunning {
    try {
        $list = Invoke-PmevChecked @('--list', '--running', '--verbose')
    } catch [TimeoutException] {
        if ($clock.ElapsedMilliseconds -ge $deadline) { throw $timeoutMessage }
        throw "核实 $Distribution 的 WSL2 运行状态超时，请重新检查。"
    }
    $name = [regex]::Escape($Distribution)
    $rows = @($list.StdOut -split '\r?\n' | Where-Object { $_ -cmatch "^\s*\*?\s*$name\s+" })
    if ($list.ExitCode -ne 0 -or $list.StdErr -or $rows.Count -ne 1 -or
        $rows[0] -cnotmatch "^\s*\*?\s*$name\s+(Running|正在运行|运行中|Em [Ee]xecução)\s+2\s*$") {
        throw "无法确认 $Distribution 是正在运行的 WSL2 发行版。请打开该发行版并保持终端开启。"
    }
}

function Invoke-PmevUser([string[]]$Command) {
    # WSL has no atomic running-only exec. Recheck immediately before each call.
    Assert-PmevRunning
    Invoke-PmevChecked (@('-d', $Distribution, '--exec') + $Command)
}

function Wait-PmevRetry {
    $left = $deadline - $clock.ElapsedMilliseconds
    if ($left -le 0) { throw $timeoutMessage }
    Start-Sleep -Milliseconds ([Math]::Min(1000, [int]$left))
}

function Get-PmevValue([string[]]$Command, [switch]$Initial) {
    do {
        try {
            $result = Invoke-PmevUser $Command
            break
        } catch [TimeoutException] {
            if (-not $Initial) { throw }
            Wait-PmevRetry
        }
    } while ($true)
    if ($result.ExitCode -ne 0 -or $result.StdErr) { throw '无法核实当前 WSL 用户或系统状态。' }
    return $result.StdOut.TrimEnd([char[]]"`r`n")
}

function Get-PmevIdentity([switch]$Initial) {
    $id = Get-PmevValue @('/usr/bin/id', '-u') -Initial:$Initial
    if ($id -cnotmatch '\A[1-9][0-9]{0,9}\z' -or [long]$id -ge 4294967295) {
        throw '请使用默认用户为普通用户的发行版，UID 必须是非零数字。'
    }
    # PID 1 start time (field 22) changes when the distro restarts in the WSL VM.
    # Retry this read independently so a timeout cannot replace the pinned UID.
    $init = Get-PmevValue @('/usr/bin/cat', '/proc/1/stat') -Initial:$Initial
    if ($init -cnotmatch '\A1 \(systemd\) [A-Z] (?:-?[0-9]+ ){18}([0-9]+)(?: |\z)') {
        throw '无法确认当前发行版由 systemd 启动。'
    }
    [pscustomobject]@{ Uid = $id; Started = $Matches[1] }
}

function Assert-PmevIdentity {
    $now = Get-PmevIdentity
    if ($now.Uid -cne $identity.Uid -or $now.Started -cne $identity.Started) {
        throw '发行版实例或默认用户 UID 已变化，请重新检查。'
    }
}

function Get-PmevSession([switch]$WaitForSocket) {
    Assert-PmevIdentity
    $system = Invoke-PmevUser @('/usr/bin/systemctl', 'is-system-running')
    $state = $system.StdOut.Trim()
    if ($state -cin @('initializing', 'starting', 'unknown')) { return 'waiting' }
    if ($system.ExitCode -ne 0 -or $system.StdErr -or $state -cne 'running') {
        throw '无法确认 systemd 正常运行，请稍后用默认模式重新检查。'
    }
    $unit = Get-PmevValue @('/usr/bin/systemctl', 'show', '--property=LoadState,ActiveState', $service)
    $fields = @($unit -split '\r?\n')
    if ($fields.Count -ne 2 -or $fields -cnotcontains 'LoadState=loaded') {
        throw "无法确认 $service 已加载。"
    }
    if ($fields -ccontains 'ActiveState=activating') { return 'activating' }
    $inactive = $fields -ccontains 'ActiveState=inactive'
    if (-not $inactive -and $fields -cnotcontains 'ActiveState=active') {
        throw "无法确认 $service 的运行状态。"
    }

    # Never replace an explicitly configured bus with a different one.
    foreach ($entry in $sessionEnv) {
        $key, $expected = $entry -split '=', 2
        $envResult = Invoke-PmevUser @('/usr/bin/printenv', $key)
        if ($envResult.ExitCode -eq 1 -and -not $envResult.StdOut -and -not $envResult.StdErr) { continue }
        $actual = $envResult.StdOut.TrimEnd([char[]]"`r`n")
        $runtimeSlash = $key -ceq 'XDG_RUNTIME_DIR' -and $actual -ceq "$expected/"
        if ($envResult.ExitCode -ne 0 -or $envResult.StdErr -or ($actual -cne $expected -and -not $runtimeSlash)) {
            throw "无法确认 $key 指向当前用户的标准会话。"
        }
    }
    $bus = Invoke-PmevUser @('/usr/bin/env', 'LC_ALL=C', '/usr/bin/stat', '--format=%F:%u', $busPath)
    $probe = @('/usr/bin/systemctl', '--user', 'show', '--property=Version', '--value')
    # A permission error, stale socket, symlink or unexpected output is not ENOENT.
    $absent = $bus.ExitCode -eq 1 -and -not $bus.StdOut -and
        $bus.StdErr.TrimEnd() -cmatch "\A(?:/usr/bin/)?stat: cannot statx? '$busPath': No such file or directory\z"
    if ($inactive) {
        if (-not $absent) {
            throw "无法确认 $service 未运行且标准用户总线缺失。"
        }
        $user = Invoke-PmevUser (@('/usr/bin/env', 'LC_ALL=C') + $probe)
        $missingBus = '\AFailed to connect to (?:local user bus via local transport|bus): ' +
            '(?:No such file or directory|No medium found|\$DBUS_SESSION_BUS_ADDRESS and \$XDG_RUNTIME_DIR not defined)' +
            '(?: \(consider using .+\))?\z'
        if ($user.ExitCode -ne 1 -or $user.StdOut -or $user.StdErr.TrimEnd() -cnotmatch $missingBus) {
            throw '用户服务与总线状态不一致或无法核实。'
        }
        return 'missing'
    }
    if ($WaitForSocket -and $absent) { return 'waiting' }
    if ($bus.ExitCode -ne 0 -or $bus.StdErr -or $bus.StdOut.TrimEnd() -cne "socket:$uid") {
        throw '用户管理器已运行，但无法核实当前用户的总线套接字。'
    }
    $user = Invoke-PmevUser (@('/usr/bin/env') + $sessionEnv + $probe)
    if ($user.ExitCode -ne 0 -or $user.StdErr -or $user.StdOut.Trim() -cnotmatch '^[0-9][^\r\n]*$') {
        throw '用户管理器已运行，但 systemctl --user 无法确认用户服务可用。'
    }
    $controllers = Invoke-PmevUser @('/usr/bin/cat', "$cgroup/cgroup.controllers")
    if ($controllers.ExitCode -ne 0 -or $controllers.StdErr) { throw '无法读取当前用户的资源委派。' }
    Assert-PmevControllers $controllers.StdOut
    return 'ready'
}

function Assert-PmevControllers([string]$Text) {
    $controllers = $Text.Trim() -split '\s+'
    if ($controllers -cnotcontains 'memory' -or $controllers -cnotcontains 'pids') {
        throw '当前用户缺少 memory 或 pids 控制器的委派。'
    }
}

function Wait-PmevSession([switch]$AfterStart) {
    $activating = [bool]$AfterStart
    do {
        try { $status = Get-PmevSession -WaitForSocket:$activating } catch [TimeoutException] {
            if ($clock.ElapsedMilliseconds -ge $deadline) { throw }
            $status = 'waiting'
        }
        if ($status -eq 'activating') { $activating = $true }
        if ($activating -and -not $AfterStart -and $status -eq 'missing') {
            throw '正在激活的用户管理器已停止，请重新检查。'
        }
        if ($status -eq 'ready' -or ($status -eq 'missing' -and -not $AfterStart)) { return $status }
        Wait-PmevRetry
    } while ($true)
}

function Test-PmevScope {
    # Read both files in the same short-lived scope. Verify membership as well
    # as its own controllers rather than relying on the parent's controller list.
    $scope = 'pmev-check-' + [guid]::NewGuid().ToString('N') + '.scope'
    $path = "$cgroup/app.slice/$scope"
    $result = Invoke-PmevUser (@('/usr/bin/env') + $sessionEnv + @(
        '/usr/bin/systemd-run', '--user', '--scope', '--quiet', '--slice=app.slice',
        '--property=Delegate=yes', "--unit=$scope", '/usr/bin/cat', '/proc/self/cgroup', "$path/cgroup.controllers"
    ))
    $lines = @($result.StdOut.TrimEnd() -split '\r?\n')
    if ($result.ExitCode -ne 0 -or $result.StdErr -or $lines.Count -ne 2 -or
        $lines[0] -cne ('0::' + $path.Substring('/sys/fs/cgroup'.Length))) {
        throw '无法验证当前普通用户的 Delegate=yes 临时作用域。'
    }
    Assert-PmevControllers $lines[1]
}

$clock = [Diagnostics.Stopwatch]::StartNew()
$deadline = 120000L
$timeoutMessage = '等待用户会话超时，请保持该发行版终端打开，稍后用默认模式重新检查。'
$identity = Get-PmevIdentity -Initial
$uid = $identity.Uid
$target = "$Distribution（默认用户 UID $uid）"
$service = "user@$uid.service"
$busPath = "/run/user/$uid/bus"
$sessionEnv = @("XDG_RUNTIME_DIR=/run/user/$uid", "DBUS_SESSION_BUS_ADDRESS=unix:path=$busPath")
$cgroup = "/sys/fs/cgroup/user.slice/user-$uid.slice/$service"
$status = Wait-PmevSession
if ($status -eq 'missing' -and -not $StartUserManager) {
    throw "$target 的 $service 已加载但未运行，标准用户总线缺失。可用 -StartUserManager 申请临时恢复。"
}
if ($StartUserManager) {
    $action = '以普通用户创建一次 Delegate=yes 临时作用域，验证资源委派'
    if ($status -eq 'missing') {
        $action = "以发行版内 root 临时启动 $service，可能连带启动已有启用的用户服务（包括旧矿机）。随后$action"
    }
    Write-Host "$target。$action。"
    $beforePrompt = $clock.ElapsedMilliseconds
    if (-not $PSCmdlet.ShouldProcess($target, $action)) { throw '已取消，未启动用户管理器或验证作用域。' }
    $deadline += $clock.ElapsedMilliseconds - $beforePrompt
    if ((Get-PmevSession) -ne $status) { throw '确认后用户会话状态已变化，请重新检查。' }
    if ($status -eq 'missing') {
        Assert-PmevIdentity
        Assert-PmevRunning
        try {
            $start = Invoke-PmevChecked @('-d', $Distribution, '-u', 'root', '--exec',
                '/usr/bin/systemctl', '--no-ask-password', '--no-block', 'start', $service)
        } catch {
            throw '启动请求结果未知，不会重发或停止用户管理器。请用默认模式重新检查。'
        }
        if ($start.ExitCode -ne 0 -or $start.StdErr) {
            throw '无法确认用户管理器启动请求已受理，不会重发。请用默认模式重新检查。'
        }
        $null = Wait-PmevSession -AfterStart
    }
    Assert-PmevIdentity
    Test-PmevScope
}
Assert-PmevIdentity
Write-Host "$target 当前用户会话已就绪。请保持该发行版终端打开，以同一普通用户重试原安装脚本。下次冷启动可能需要重新检查。"
