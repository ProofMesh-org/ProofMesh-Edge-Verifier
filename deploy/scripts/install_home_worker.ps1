<#
.SYNOPSIS
    Home-machine installer for ProofMesh Edge Verifier (pmev-worker) on Windows.

.DESCRIPTION
    Installs pmev-worker.exe into %LOCALAPPDATA%\pmev-worker\ for the current user only.
    No Administrator privileges and no Docker are required.

    Security guarantees:
    - Verifies the SHA-256 digest of pmev-worker.exe BEFORE executing or installing it.
    - Locks down %LOCALAPPDATA%\pmev-worker\{bin,config,state,cache} ACLs to the current user only.
    - Never accepts a Personal Access Token (PAT) via command-line arguments.
      Only if local enrollment is needed, enter the token interactively via stdin:
        & "$env:LOCALAPPDATA\pmev-worker\bin\pmev-worker.exe" enroll
    - Peer-to-peer (P2P) sharing stays DISABLED by default and is never enabled by this script.
      Opting into P2P in your local configuration exposes this machine's public IP address
      to other members' worker nodes (see docs/DECISIONS.md D37).

.PARAMETER BinaryPath
    Path to the local pmev-worker.exe binary to verify and install.

.PARAMETER ExpectedSha256
    Expected 64-character hexadecimal SHA-256 digest of BinaryPath (mandatory for install).

.PARAMETER ServerUrl
    Center edge server URL (https://..., or http://127.0.0.1... / http://[::1]... for local dev).

.PARAMETER LeanDir
    Optional path to a dedicated copy of the Lean toolchain directory (containing bin\lean.exe).
    On Windows, pmev-worker adds a read-only AppContainer ACE to this directory; use a dedicated copy.

.PARAMETER Toolchain
    Lean toolchain identifier paired with -LeanDir (default: leanprover/lean4:v4.36.0).

.PARAMETER TrustRootFile
    Optional path to a JSON file describing pack_trust_root (version, base_keys, base_threshold,
    extension_keys, extension_threshold, reserved_namespaces).

.PARAMETER TrustRootBaseUrl
    Optional HTTPS (or loopback HTTP) base URL serving signed trust-root rotation documents
    (v<N>.pmroot) for automatic key rotation and anti-withholding protection (O1 / D42).

.PARAMETER InstallTask
    Requests a limited, per-user Scheduled Task at logon. If registration fails,
    the installer tries a current-user logon entry instead. Both files must be
    in place first. An installation failure does not remove old startup entries.

.PARAMETER Uninstall
    Attempts to stop and remove autostart entries and removes the program directory.
    Keeps config, state and cache. Confirm that the worker has stopped separately.

.PARAMETER Purge
    Requests removal of the entire installation directory, including local credentials,
    state and cache. This does not revoke access at the center.
#>

[CmdletBinding()]
param(
    [string]$BinaryPath = '',
    [string]$ExpectedSha256 = '',
    [string]$ServerUrl = '',
    [string]$LeanDir = '',
    [string]$Toolchain = 'leanprover/lean4:v4.36.0',
    [string]$TrustRootFile = '',
    [string]$TrustRootBaseUrl = '',
    [switch]$InstallTask,
    [switch]$Uninstall,
    [switch]$Purge
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
# File cmdlets may otherwise include absolute paths in progress and verbose streams.
$VerbosePreference = 'SilentlyContinue'
$DebugPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'

$MaxBinaryBytes = 128 * 1024 * 1024
$MaxTrustRootBytes = 64 * 1024
$TaskName = 'pmev-worker'

function Fail {
    param([Parameter(Mandatory = $true)][string]$Message)
    # Callers supply only fixed, safe instructions. Never print a caught exception.
    $report.Failure = $Message
    Write-Error -Message $Message -ErrorAction Stop
}

function Invoke-Native {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter(Mandatory = $true)][string[]]$ArgumentList
    )
    # In Windows PowerShell 5.1, redirecting stderr (2>&1) while $ErrorActionPreference = 'Stop'
    # turns any stderr line into an immediate terminating NativeCommandError before $LASTEXITCODE
    # can be inspected. Temporarily lower ErrorActionPreference inside try/finally.
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $raw = & $FilePath @ArgumentList 2>&1
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prev
    }
    $text = ($raw | ForEach-Object { [string]$_ }) -join "`n"
    return [pscustomobject]@{
        ExitCode = $code
        Output   = $text.Trim()
    }
}

function Test-IsReparsePoint {
    param([Parameter(Mandatory = $true)][string]$LiteralPath)
    if (-not (Test-Path -LiteralPath $LiteralPath)) {
        return $false
    }
    $item = Get-Item -LiteralPath $LiteralPath -Force
    return (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)
}

function Assert-SafeUrl {
    param(
        [Parameter(Mandatory = $true)][string]$Value,
        [Parameter(Mandatory = $true)][string]$Label
    )
    if ([string]::IsNullOrWhiteSpace($Value)) {
        Fail "$Label 不能为空。请核对安装参数。"
    }
    if ($Value.Length -gt 2048) {
        Fail "$Label 不能超过 2048 个字符。"
    }
    if ($Value -match '[\x00-\x20\x7f\\]') {
        Fail "$Label 不能包含空白、控制字符或反斜杠。"
    }
    $uri = $null
    if (-not [System.Uri]::TryCreate($Value, [System.UriKind]::Absolute, [ref]$uri)) {
        Fail "$Label 格式不正确。请填写完整网址。"
    }
    if (-not [string]::IsNullOrEmpty($uri.UserInfo)) {
        Fail "$Label 不应包含账号或凭据。请使用不含凭据的地址。"
    }
    if (-not [string]::IsNullOrEmpty($uri.Query) -or -not [string]::IsNullOrEmpty($uri.Fragment)) {
        Fail "$Label 不应包含查询参数或片段标识。请核对网址。"
    }
    $scheme = $uri.Scheme.ToLowerInvariant()
    if ($scheme -eq 'https') {
        return
    }
    if ($scheme -eq 'http') {
        $hostName = $uri.Host.ToLowerInvariant()
        if ($hostName -eq '127.0.0.1' -or $hostName -eq '::1' -or $hostName -eq '[::1]') {
            return
        }
    }
    Fail "$Label 请使用 HTTPS。只有指定的本机回环地址可使用 HTTP。"
}

function Test-Sha256Hex {
    param([string]$Value)
    return ($Value -match '^[0-9a-fA-F]{64}$')
}

function Get-LowerSha256 {
    param([Parameter(Mandatory = $true)][string]$LiteralPath)
    return (Get-FileHash -LiteralPath $LiteralPath -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Ensure-PrivateDirectory {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$UserSid
    )
    if (Test-Path -LiteralPath $Path) {
        if (Test-IsReparsePoint -LiteralPath $Path) {
            Fail '安装目录是链接或目录联接，无法安全设置权限。请核对安装位置。'
        }
        $existing = Get-Item -LiteralPath $Path -Force
        if (-not $existing.PSIsContainer) {
            Fail '安装目录位置已有同名文件。请先核对该文件。'
        }
    } else {
        New-Item -ItemType Directory -Path $Path -Force | Out-Null
    }

    $grantArg = "*$($UserSid):(OI)(CI)F"
    $res = Invoke-Native -FilePath 'icacls.exe' -ArgumentList @($Path, '/inheritance:r', '/grant:r', $grantArg)
    if ($res.ExitCode -ne 0) {
        Fail '无法设置安装目录权限。请核对当前用户对该目录的访问权限。'
    }
}

# Move-Item treats an existing directory as a parent instead of the file to replace.
function Assert-WorkerFileTarget {
    param([string]$Path, [string]$Label, [switch]$Required)
    if (Test-Path -LiteralPath $Path) {
        $item = Get-Item -LiteralPath $Path -Force
        if (-not $item.PSIsContainer -and -not ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            return
        }
    } elseif (-not $Required) {
        return
    }
    Fail "${Label}位置待确认。请核对文件是否缺失、为同名目录或链接。暂时不要启动，请另查已有自启动设置。"
}

function Write-Utf8NoBomAtomic {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Content,
        [Parameter(Mandatory = $true)][string]$UserSid
    )
    $parent = Split-Path -Path $Path -Parent
    $tempName = ".tmp-$([System.Guid]::NewGuid().ToString('N')).json"
    $tempPath = Join-Path -Path $parent -ChildPath $tempName
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    try {
        [System.IO.File]::WriteAllText($tempPath, $Content, $utf8NoBom)
        $grantArg = "*$($UserSid):F"
        $res = Invoke-Native -FilePath 'icacls.exe' -ArgumentList @($tempPath, '/inheritance:r', '/grant:r', $grantArg)
        if ($res.ExitCode -ne 0) {
            Fail '无法设置临时配置文件的权限。请核对配置目录权限。'
        }
        $saved = Move-Item -LiteralPath $tempPath -Destination $Path -Force -PassThru
        if ($null -eq $saved -or $saved.FullName -ne $Path) {
            Fail '配置文件位置待确认。暂时不要启动，请核对实际位置和已有自启动设置。'
        }
        if ($existingConfig) {
            $report.Done += '已更新配置。'
        } else {
            $report.Done += '已新建配置。'
        }
        $report.Failure = '清理临时配置时中断，请核对目录权限。'
    } finally {
        if (Test-Path -LiteralPath $tempPath) {
            Remove-Item -LiteralPath $tempPath -Force -ErrorAction SilentlyContinue
        }
    }
}

function Check-WindowsSandboxPrerequisites {
    $services = @('BFE', 'MpsSvc')
    foreach ($svcName in $services) {
        $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
        if ($null -eq $svc -or $svc.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Running) {
            $report.IsolationPending = $true
            Write-Warning "未能确认 $svcName 服务正在运行。请在 Windows 服务列表中核对。"
        }
    }

    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
    if ($principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Write-Warning '当前窗口已提升权限。建议使用普通用户窗口安装和运行矿机。'
    }
}

function Read-TrustRootObject {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        Fail '找不到信任根配置文件。请核对 -TrustRootFile。'
    }
    if (Test-IsReparsePoint -LiteralPath $Path) {
        Fail '信任根配置文件是链接。请使用可信来源的普通文件。'
    }
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.Length -le 0 -or $item.Length -gt $MaxTrustRootBytes) {
        Fail '信任根配置文件为空或超过 64 KiB。请核对文件。'
    }
    $raw = [System.IO.File]::ReadAllText($item.FullName, [System.Text.Encoding]::UTF8)
    $parsed = $raw | ConvertFrom-Json
    if ($null -eq $parsed) {
        Fail '信任根配置不是有效的 JSON 对象。请核对文件格式。'
    }

    $allowedKeys = @(
        'version',
        'base_keys',
        'base_threshold',
        'extension_keys',
        'extension_threshold',
        'reserved_namespaces'
    )
    $propNames = @($parsed.PSObject.Properties | ForEach-Object { $_.Name })
    foreach ($name in $propNames) {
        if ($allowedKeys -notcontains $name) {
            Fail '信任根配置含未知字段。请核对文件版本。'
        }
    }
    foreach ($required in @('version', 'base_keys', 'base_threshold', 'extension_threshold')) {
        if ($propNames -notcontains $required) {
            Fail '信任根配置缺少必填字段。请核对文件是否完整。'
        }
    }

    $version = [uint64]$parsed.version
    if ($version -lt 1) {
        Fail '信任根配置的版本号必须大于或等于 1。'
    }
    $baseKeys = @($parsed.base_keys)
    if ($baseKeys.Count -lt 1) {
        Fail '信任根配置至少需要一个基础公钥。'
    }
    foreach ($k in $baseKeys) {
        if (-not (Test-Sha256Hex -Value ([string]$k))) {
            Fail '信任根配置中的基础公钥应为 64 位十六进制数。'
        }
    }
    $extKeys = @()
    if ($propNames -contains 'extension_keys' -and $null -ne $parsed.extension_keys) {
        $extKeys = @($parsed.extension_keys)
        foreach ($k in $extKeys) {
            if (-not (Test-Sha256Hex -Value ([string]$k))) {
                Fail '信任根配置中的扩展公钥应为 64 位十六进制数。'
            }
        }
    }
    $reserved = @()
    if ($propNames -contains 'reserved_namespaces' -and $null -ne $parsed.reserved_namespaces) {
        $reserved = @($parsed.reserved_namespaces)
    }

    $baseThreshold = [int]$parsed.base_threshold
    if ($baseThreshold -lt 1 -or $baseThreshold -gt $baseKeys.Count) {
        Fail '信任根配置的基础签名门槛须在 1 和基础公钥数之间。'
    }
    $totalKeys = $baseKeys.Count + $extKeys.Count
    $extThreshold = [int]$parsed.extension_threshold
    if ($extThreshold -lt 1 -or $extThreshold -gt $totalKeys) {
        Fail '信任根配置的扩展签名门槛须在 1 和公钥总数之间。'
    }

    $obj = [ordered]@{
        version             = $version
        base_keys           = $baseKeys
        base_threshold      = $baseThreshold
        extension_keys      = $extKeys
        extension_threshold = $extThreshold
        reserved_namespaces = $reserved
    }
    return $obj
}

$RunRegPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'

function Remove-WorkerScheduledTask {
    $existing = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($null -ne $existing) {
        try {
            Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        } catch {
            # Ignore if the task is not currently running.
        }
        try {
            Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
            $report.Done += '已注销计划任务。'
        } catch {
            Write-Warning '未能注销计划任务。请在任务计划程序中核对自启动设置。'
        }
    }
    if (Test-Path -LiteralPath $RunRegPath) {
        $prop = Get-ItemProperty -LiteralPath $RunRegPath -Name $TaskName -ErrorAction SilentlyContinue
        if ($null -ne $prop) {
            Remove-ItemProperty -LiteralPath $RunRegPath -Name $TaskName -ErrorAction SilentlyContinue
            $report.Done += '已尝试移除登录启动项，结果待确认。'
        }
    }
}

function Install-WorkerScheduledTask {
    param([Parameter(Mandatory = $true)][string]$InstalledBinary)
    $currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    $action = New-ScheduledTaskAction -Execute $InstalledBinary -Argument 'start'
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $currentUser
    $principal = New-ScheduledTaskPrincipal -UserId $currentUser -LogonType Interactive -RunLevel Limited
    $settings = New-ScheduledTaskSettingsSet `
        -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries `
        -RestartCount 3 `
        -RestartInterval (New-TimeSpan -Minutes 1) `
        -ExecutionTimeLimit (New-TimeSpan -Seconds 0)

    try {
        Register-ScheduledTask `
            -TaskName $TaskName `
            -Action $action `
            -Trigger $trigger `
            -Principal $principal `
            -Settings $settings `
            -Description 'ProofMesh edge verifier worker (current user, non-elevated)' `
            -Force | Out-Null
        $report.Startup = 'task'
        $report.Done += '已注册计划任务，下次登录时会尝试启动。'
    } catch {
        $report.Failure = '计划任务注册失败，登录启动项也未设置完成。请核对当前用户的自启动设置。'
        Write-Warning '计划任务注册失败，改为尝试设置当前用户的登录启动项。'
        if (-not (Test-Path -LiteralPath $RunRegPath)) {
            New-Item -Path $RunRegPath -Force | Out-Null
        }
        $cmdLine = "`"$InstalledBinary`" start"
        Set-ItemProperty -LiteralPath $RunRegPath -Name $TaskName -Value $cmdLine
        $report.Startup = 'logon'
        $report.Done += '已设置登录启动项，下次登录时会尝试启动。'
    }
}

function Set-WorkerStartup {
    param([string]$InstalledBinary, [string]$ConfigPath, [switch]$Requested)
    if (-not $Requested) {
        $report.Startup = 'manual'
        $report.Done += '本次未设置自启动，已有设置未核查。'
        return
    }
    $report.Failure = '无法核对程序和配置文件的位置。暂时不要启动，请另查已有自启动设置。'
    Assert-WorkerFileTarget -Path $InstalledBinary -Label '程序' -Required
    Assert-WorkerFileTarget -Path $ConfigPath -Label '配置文件' -Required
    $report.Failure = '准备自启动计划任务时中断。请核对任务计划程序和当前用户设置。'
    Install-WorkerScheduledTask -InstalledBinary $InstalledBinary
}

function ConvertTo-OrderedMap {
    param([Parameter(Mandatory = $true)]$InputObject)
    $map = [ordered]@{}
    foreach ($p in $InputObject.PSObject.Properties) {
        if ($null -ne $p.Value -and $p.Value -is [System.Management.Automation.PSCustomObject]) {
            $map[$p.Name] = ConvertTo-OrderedMap -InputObject $p.Value
        } else {
            $map[$p.Name] = $p.Value
        }
    }
    return $map
}

function Write-WorkerReport {
    param([switch]$Failed)
    if ($Uninstall -or $Purge) {
        if ($Failed) { Write-Host 'PMEV 卸载未完成' } else { Write-Host 'PMEV 卸载结果' }
        if ($Purge) {
            Write-Host '彻底清理的范围是整个安装目录，包括配置、令牌、状态和缓存。'
        } else {
            Write-Host '普通卸载保留已有的配置、令牌、状态和缓存。'
        }
        foreach ($item in $report.Done) { Write-Host $item }
        if ($Failed) { Write-Host $report.Failure }
        Write-Host '后台是否已停止、自启动是否有残留均待确认。卸载不会撤销中心授权。'
        return
    }

    if ($Failed) {
        Write-Host 'PMEV 安装未完成'
        Write-Host $report.Failure
    } else { Write-Host 'PMEV 安装结果' }
    foreach ($item in $report.Done) { Write-Host $item }
    if ($report.IsolationPending) {
        Write-Host '隔离条件待确认。请核对 BFE 和 MpsSvc 两项服务是否都在运行。'
    }
    if ($Failed) {
        if ($report.ProgramWritten) {
            Write-Host '新写入的程序可能仍在安装目录中。请先处理上述问题。'
            Write-Host '请核对已有的计划任务和登录启动项，它们仍可能启动程序。'
        }
        return
    }

    Write-Host '后台是否运行、中心授权和接单能力均待确认。'
    Write-Host '新配置默认关闭 P2P，旧配置请自行核对。开启共享会向其他节点公开本机的公网 IP。'
    if ($report.Startup -in @('task', 'logon')) {
        Write-Host '若曾设置自启动，请核对计划任务和登录启动项，避免重复启动。'
    }
    Write-Host '先查看本次安装的程序支持哪些命令。'
    Write-Host '  & "$env:LOCALAPPDATA\pmev-worker\bin\pmev-worker.exe" help'
    Write-Host '仅在 help 列出 diagnose 时才使用它做离线体检。benchmark 会实际运行数学工具。'
    if ($report.LeanMissing -or $report.IsolationPending) { return }
    Write-Host '仅在尚未提供令牌且需要本地登记时，用同一程序的 enroll 交互输入。不要把令牌写进命令行。'
    Write-Host '请用私密终端，输入时可能显示令牌。常规 Windows 控制台中，粘贴后回车，再按 Ctrl+Z 和回车结束输入。'
    if ($report.Startup -eq 'task') {
        Write-Host '确认配置、隔离条件和授权已就绪，且没有实例在运行后，如需立即启动，可执行'
        Write-Host '  Start-ScheduledTask -TaskName "pmev-worker"'
    } elseif ($report.Startup -eq 'manual') {
        Write-Host '确认配置、隔离条件和授权已就绪，且没有实例在运行后，如需手动启动，可执行'
        Write-Host '  & "$env:LOCALAPPDATA\pmev-worker\bin\pmev-worker.exe" start'
    }
}

# ------------------------------------------------------------------ main

# Functions update the same report without returning extra objects to the pipeline.
$report = @{
    Done = @()
    ProgramWritten = $false
    LeanMissing = $false
    IsolationPending = $false
    Startup = ''
    Failure = '无法确定本机安装位置。请核对当前用户的 LOCALAPPDATA 设置。'
}

try {

if ([string]::IsNullOrWhiteSpace($env:LOCALAPPDATA) -or -not [System.IO.Path]::IsPathRooted($env:LOCALAPPDATA)) {
    Fail 'LOCALAPPDATA 未设置为绝对路径。请核对当前用户的环境设置。'
}

$rootDir = Join-Path -Path $env:LOCALAPPDATA -ChildPath 'pmev-worker'
$binDir = Join-Path -Path $rootDir -ChildPath 'bin'
$configDir = Join-Path -Path $rootDir -ChildPath 'config'
$stateDir = Join-Path -Path $rootDir -ChildPath 'state'
$cacheDir = Join-Path -Path $rootDir -ChildPath 'cache'
$installedBinary = Join-Path -Path $binDir -ChildPath 'pmev-worker.exe'
$configPath = Join-Path -Path $configDir -ChildPath 'config.json'

if ($Uninstall -or $Purge) {
    $report.Failure = '处理自启动设置时中断。请核对计划任务和登录启动项。'
    Remove-WorkerScheduledTask
    $report.Failure = '未能完成程序目录清理。请核对后台占用和目录权限。'
    if (Test-Path -LiteralPath $rootDir) {
        if (Test-IsReparsePoint -LiteralPath $rootDir) {
            Fail '安装目录是链接或目录联接。请核对实际位置，避免误删。'
        }
    }
    if (Test-Path -LiteralPath $binDir) {
        if (Test-IsReparsePoint -LiteralPath $binDir) {
            Fail '程序目录是链接或目录联接。请核对实际位置，避免误删。'
        }
        Remove-Item -LiteralPath $binDir -Recurse -Force
        $report.Done += '已删除程序目录。'
    }
    if ($Purge) {
        $report.Failure = '清理安装目录时中断，部分数据可能已删除。请核对文件占用和目录权限。'
        foreach ($dir in @($configDir, $stateDir, $cacheDir, $rootDir)) {
            if (Test-Path -LiteralPath $dir) {
                if (Test-IsReparsePoint -LiteralPath $dir) {
                    Fail '清理时遇到链接或目录联接，部分数据可能已删除。请核对实际位置。'
                }
                Remove-Item -LiteralPath $dir -Recurse -Force
                if ($dir -eq $configDir) { $report.Done += '已删除配置目录。' }
                elseif ($dir -eq $stateDir) { $report.Done += '已删除状态目录。' }
                elseif ($dir -eq $cacheDir) { $report.Done += '已删除缓存目录。' }
                else { $report.Done += '已删除安装根目录。' }
            }
        }
    }
    Write-WorkerReport
    exit 0
}

# Validate required install parameters.
$report.Failure = '读取安装程序失败。请核对 -BinaryPath 指向的文件及其权限。'
if ([string]::IsNullOrWhiteSpace($BinaryPath)) {
    Fail '请用 -BinaryPath 指定要安装的矿机程序。'
}
if (-not (Test-Sha256Hex -Value $ExpectedSha256)) {
    Fail '请用 -ExpectedSha256 提供可信来源的 SHA-256 校验值，应为 64 位十六进制数。'
}
$expectedHash = $ExpectedSha256.ToLowerInvariant()

if (-not (Test-Path -LiteralPath $BinaryPath -PathType Leaf)) {
    Fail '未找到安装程序。请核对 -BinaryPath 是否指向文件。'
}
if (Test-IsReparsePoint -LiteralPath $BinaryPath) {
    Fail '安装程序是链接。请使用可信来源的普通文件。'
}
$binaryItem = Get-Item -LiteralPath $BinaryPath -Force
if ($binaryItem.Extension.ToLowerInvariant() -ne '.exe') {
    Fail '请用 -BinaryPath 指定扩展名为 .exe 的矿机程序。'
}
if ($binaryItem.Length -le 0 -or $binaryItem.Length -gt $MaxBinaryBytes) {
    Fail '安装程序为空或超过 128 MiB。请核对发布文件。'
}

# Verify SHA-256 BEFORE staging or executing anything.
$report.Failure = '无法计算程序的 SHA-256。请核对文件及其读取权限。'
$actualHash = Get-LowerSha256 -LiteralPath $binaryItem.FullName
if ($actualHash -ne $expectedHash) {
    Fail '程序的 SHA-256 校验不一致。请重新核对可信发布文件及对应的校验值。'
}

$report.Failure = '无法核对程序和配置文件的位置。请检查安装目录权限。'
# Check parents in order before examining child paths in an existing installation.
foreach ($parentDir in @($rootDir, $binDir, $configDir)) {
    if (Test-IsReparsePoint -LiteralPath $parentDir) {
        Fail '安装目录是链接或目录联接，无法安全设置权限。请核对安装位置。'
    }
}
Assert-WorkerFileTarget -Path $installedBinary -Label '程序'
Assert-WorkerFileTarget -Path $configPath -Label '配置文件'
$report.Failure = '无法确认原配置是否存在。请核对配置目录权限。'
$existingConfig = Test-Path -LiteralPath $configPath -PathType Leaf
$updateConfig = $false
$report.Failure = '无法验证中心地址。请核对 -ServerUrl。'
if (-not [string]::IsNullOrWhiteSpace($ServerUrl)) {
    Assert-SafeUrl -Value $ServerUrl -Label '中心地址'
    $updateConfig = $true
} elseif (-not $existingConfig) {
    Fail '没有现成配置。请用 -ServerUrl 指定中心地址。'
}

if (-not [string]::IsNullOrWhiteSpace($TrustRootBaseUrl)) {
    $report.Failure = '请核对信任根配置的更新地址。'
    Assert-SafeUrl -Value $TrustRootBaseUrl -Label '信任根更新地址'
    $updateConfig = $true
}

$resolvedLeanDir = ''
if (-not [string]::IsNullOrWhiteSpace($LeanDir)) {
    $report.Failure = '无法检查 Lean 目录。请核对目录和访问权限。'
    if ($Toolchain -notmatch '^leanprover/lean4:v[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}(-rc[0-9]{1,6})?$') {
        Fail 'Lean 工具链名称格式不符。请按 leanprover/lean4:vX.Y.Z 或带 -rcN 后缀的格式填写。'
    }
    if (-not (Test-Path -LiteralPath $LeanDir -PathType Container)) {
        Fail '找不到指定的 Lean 目录。请核对 -LeanDir。'
    }
    if (Test-IsReparsePoint -LiteralPath $LeanDir) {
        Fail 'Lean 目录是链接或目录联接。请指定专用的 Lean 工具副本目录。'
    }
    $resolvedLeanDir = (Get-Item -LiteralPath $LeanDir -Force).FullName
    $leanExe = Join-Path -Path (Join-Path -Path $resolvedLeanDir -ChildPath 'bin') -ChildPath 'lean.exe'
    if (-not (Test-Path -LiteralPath $leanExe -PathType Leaf)) {
        Fail '指定的 Lean 目录缺少 bin\lean.exe。请核对 -LeanDir 指向的目录层级。'
    }
    $updateConfig = $true
}

$trustRootObj = $null
if (-not [string]::IsNullOrWhiteSpace($TrustRootFile)) {
    $report.Failure = '无法读取或解析信任根配置。请核对文件格式和读取权限。'
    $trustRootObj = Read-TrustRootObject -Path $TrustRootFile
    $updateConfig = $true
}

$report.Failure = '未能完成预检，隔离条件待确认。请核对 Windows 服务和当前用户环境。'
Check-WindowsSandboxPrerequisites

$report.Failure = '准备安装目录时中断。请核对当前用户的目录权限。'
$userSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
Ensure-PrivateDirectory -Path $rootDir -UserSid $userSid
Ensure-PrivateDirectory -Path $binDir -UserSid $userSid
Ensure-PrivateDirectory -Path $configDir -UserSid $userSid
Ensure-PrivateDirectory -Path $stateDir -UserSid $userSid
Ensure-PrivateDirectory -Path $cacheDir -UserSid $userSid

# Stage binary into a private temporary directory, re-verify SHA-256, run self-check, then move into bin\.
$stagingDir = Join-Path -Path $rootDir -ChildPath (".staging-" + [System.Guid]::NewGuid().ToString('N'))
try {
    Ensure-PrivateDirectory -Path $stagingDir -UserSid $userSid
    $stagedBinary = Join-Path -Path $stagingDir -ChildPath 'pmev-worker.exe'
    $report.Failure = '暂存程序时中断。请核对可用磁盘空间和目录权限。'
    Copy-Item -LiteralPath $binaryItem.FullName -Destination $stagedBinary -Force
    $report.Failure = '无法计算暂存程序的 SHA-256。请核对文件及其读取权限。'
    $stagedHash = Get-LowerSha256 -LiteralPath $stagedBinary
    if ($stagedHash -ne $expectedHash) {
        Fail '复制后的 SHA-256 校验不一致。请检查安装文件来源和本机存储。'
    }

    $report.Done += '安装文件和暂存副本的 SHA-256 校验通过。'
    $report.Failure = '程序自检未完成。请核对 Windows 版本和程序运行条件。'
    $selfCheckRes = Invoke-Native -FilePath $stagedBinary -ArgumentList @('self-check')
    if ($selfCheckRes.ExitCode -ne 0) {
        Fail '程序自检失败。请核对程序是否适用于本机及所需运行环境是否完整。'
    }
    $selfCheckLine = $selfCheckRes.Output
    if ($selfCheckLine -notmatch '^pmev-worker [0-9A-Za-z.+-]+ self-check ok$') {
        Fail '程序自检返回的版本信息格式异常。请核对发布文件。'
    }

    $report.Done += '自检通过，仅确认程序能启动并报告版本。'
    $report.Failure = '程序写入未完成。请核对文件占用、可用磁盘空间和安装目录权限。'
    $placed = Move-Item -LiteralPath $stagedBinary -Destination $installedBinary -Force -PassThru
    if ($null -eq $placed -or $placed.FullName -ne $installedBinary) {
        Fail '程序位置待确认。暂时不要启动，请核对实际位置和已有自启动设置。'
    }
    $report.ProgramWritten = $true
    $report.Done += '程序已写入。'
    $report.Failure = '无法设置程序文件权限。请核对当前用户的目录权限，解决后再使用。'
    $grantArg = "*$($userSid):F"
    $aclRes = Invoke-Native -FilePath 'icacls.exe' -ArgumentList @($installedBinary, '/inheritance:r', '/grant:r', $grantArg)
    if ($aclRes.ExitCode -ne 0) {
        Fail '程序文件权限设置失败。请核对当前用户的目录权限，解决后再使用。'
    }
    $report.Failure = '处理暂存目录时中断。请核对目录权限。'
} finally {
    if (Test-Path -LiteralPath $stagingDir) {
        Remove-Item -LiteralPath $stagingDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

if ($updateConfig) {
    $report.Failure = '处理配置时中断。请检查原配置的 JSON 格式及配置目录权限。'
    if ($existingConfig) {
        if (Test-IsReparsePoint -LiteralPath $configPath) {
            Fail '原配置文件是链接。请核对实际文件位置。'
        }
        $existingRaw = [System.IO.File]::ReadAllText($configPath, [System.Text.Encoding]::UTF8)
        $existingParsed = $existingRaw | ConvertFrom-Json
        if ($null -eq $existingParsed) {
            Fail '无法读取原配置内容。请检查 JSON 格式。'
        }
        $configObj = ConvertTo-OrderedMap -InputObject $existingParsed
        if (-not [string]::IsNullOrWhiteSpace($ServerUrl)) {
            $configObj['server_url'] = $ServerUrl
        }
        if (-not [string]::IsNullOrWhiteSpace($resolvedLeanDir)) {
            if (-not $configObj.Contains('toolchains') -or $null -eq $configObj['toolchains']) {
                $configObj['toolchains'] = [ordered]@{}
            }
            $configObj['toolchains'][$Toolchain] = $resolvedLeanDir
        }
        if ($null -ne $trustRootObj) {
            $configObj['pack_trust_root'] = $trustRootObj
        }
        if (-not [string]::IsNullOrWhiteSpace($TrustRootBaseUrl)) {
            $configObj['trust_root_base_url'] = $TrustRootBaseUrl
        }
    } else {
        $toolchainsMap = [ordered]@{}
        if (-not [string]::IsNullOrWhiteSpace($resolvedLeanDir)) {
            $toolchainsMap[$Toolchain] = $resolvedLeanDir
        }
        $configObj = [ordered]@{
            server_url = $ServerUrl
            toolchains = $toolchainsMap
            slots      = 1
            yield      = [ordered]@{
                when_active         = $true
                idle_secs           = 120
                min_battery_percent = 40
                pause_on_battery    = $true
            }
        }
        if ($null -ne $trustRootObj) {
            $configObj['pack_trust_root'] = $trustRootObj
        }
        if (-not [string]::IsNullOrWhiteSpace($TrustRootBaseUrl)) {
            $configObj['trust_root_base_url'] = $TrustRootBaseUrl
        }
    }
    $report.Failure = '写入配置未完成。请核对配置格式、可用磁盘空间和配置目录权限。'
    $json = $configObj | ConvertTo-Json -Depth 10
    Write-Utf8NoBomAtomic -Path $configPath -Content ($json + "`n") -UserSid $userSid
    if (-not [string]::IsNullOrWhiteSpace($resolvedLeanDir)) {
        $report.Done += '已指定 Lean 目录，尚未核对实际版本或试运行。'
    } elseif (-not $existingConfig) {
        $report.LeanMissing = $true
        $report.Done += '未配置 Lean。请沿用原安装参数，用 -LeanDir 指定包含 bin\lean.exe 的专用工具副本目录。'
    } else {
        $report.Done += '本次未核查原有 Lean 设置。'
    }
} else {
    $report.Done += '已保留原配置，内容未核查。'
}

Set-WorkerStartup -InstalledBinary $installedBinary -ConfigPath $configPath -Requested:$InstallTask

} catch {
    Write-WorkerReport -Failed
    if ($MyInvocation.InvocationName -eq '.') { throw 'PMEV 操作未完成。' }
    exit 1
}
Write-WorkerReport
