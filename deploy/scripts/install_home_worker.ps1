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

.PARAMETER KproofExportPath
    Optional kproof-export.exe matching -Toolchain. Keep it in its own directory.
    The sandbox receives read access to that directory. The file must stay in place.

.PARAMETER KproofExportSha256
    Expected SHA-256 from a trusted release. Required with -KproofExportPath.

.PARAMETER InstallTask
    Requests a limited, per-user Scheduled Task at logon. If registration fails,
    the installer tries a current-user logon entry instead. Both files must be
    in place first. An installation failure does not remove old startup entries.

.PARAMETER AcceptImeRisk
    For this manual installation only, allow a supported older Windows client to
    pass the offline check with eight UI restrictions if only IME isolation is
    unavailable. This weakens isolation. Full protection is always preferred.
    Cannot be combined with -InstallTask, -Uninstall or -Purge. Does not save
    consent, enroll or start the worker. A reduced session requires separate consent.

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
    [switch]$AcceptImeRisk,
    [switch]$InstallTask,
    [switch]$Uninstall,
    [switch]$Purge,
    [string]$KproofExportPath = '',
    [string]$KproofExportSha256 = ''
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

function Assert-InstallMode {
    param([switch]$AcceptImeRisk, [switch]$InstallTask, [switch]$Uninstall, [switch]$Purge)
    if ($AcceptImeRisk -and ($InstallTask -or $Uninstall -or $Purge)) {
        $report['ModeConflict'] = $true
        Fail '-AcceptImeRisk 仅限本次手动安装，不能与 -InstallTask、-Uninstall 或 -Purge 同用。'
    }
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

function Read-StagedCheckResult {
    param($Process, [int]$TimeoutMs)

    $failure = '无法确认暂存程序的检查结果。'
    try {
        $timer = [Diagnostics.Stopwatch]::StartNew()
        $limit = 4096
        # One extra byte distinguishes an exact-limit EOF from truncated output.
        $pipes = foreach ($reader in @($Process.StandardOutput, $Process.StandardError)) {
            $bytes = [byte[]]::new($limit + 1)
            @{
                Stream = $reader.BaseStream
                Bytes = $bytes
                Used = 0
                Read = $reader.BaseStream.ReadAsync($bytes, 0, $bytes.Length)
            }
        }
        $pending = 2
        while ($timer.ElapsedMilliseconds -lt $TimeoutMs) {
            $progress = $false
            foreach ($pipe in $pipes) {
                if ($null -eq $pipe.Read -or -not $pipe.Read.IsCompleted) { continue }
                $count = $pipe.Read.GetAwaiter().GetResult()
                if ($count -eq 0) {
                    $pending--
                    $pipe.Read = $null
                    continue
                }
                $pipe.Used += $count
                if ($pipe.Used -gt $limit) { throw $failure }
                $pipe.Read = $pipe.Stream.ReadAsync($pipe.Bytes, $pipe.Used, $pipe.Bytes.Length - $pipe.Used)
                $progress = $true
            }
            # A process can exit before a pipe closes, or close both pipes before exiting.
            if ($pending -eq 0 -and $Process.HasExited) {
                $code = $Process.ExitCode
                if ($code -isnot [int] -or $timer.ElapsedMilliseconds -ge $TimeoutMs) { break }
                $utf8 = [Text.UTF8Encoding]::new($false, $true)
                return [pscustomobject]@{
                    ExitCode = $code
                    Stdout = $utf8.GetString($pipes[0].Bytes, 0, $pipes[0].Used)
                    Stderr = $utf8.GetString($pipes[1].Bytes, 0, $pipes[1].Used)
                }
            }
            if (-not $progress) { [Threading.Thread]::Sleep(10) }
        }
    } catch { throw $failure }
    throw $failure
}

function Invoke-StagedCheck {
    param([string]$FilePath, [string]$Command)

    $failure = '无法确认暂存程序的检查结果。'
    $child = $null
    $started = $false
    $result = $null
    try {
        # Execute exactly the absolute path already hashed by the caller.
        if ($args.Count -ne 0 -or
            -not ($Command.Equals('self-check') -or $Command.Equals('windows-job-check') -or
                $Command.Equals('windows-order-check --accept-ime-risk')) -or
            -not [IO.Path]::IsPathRooted($FilePath) -or
            -not $FilePath.Equals([IO.Path]::GetFullPath($FilePath))) {
            throw $failure
        }
        $child = [Diagnostics.Process]::new()
        $info = $child.StartInfo
        $info.FileName = $FilePath
        $info.Arguments = $Command
        $info.UseShellExecute = $false
        # These offline checks need no worker identity. Only change the child's environment.
        [void]$info.EnvironmentVariables.Remove('PMEV_WORKER_TOKEN')
        $info.CreateNoWindow = $true
        $info.RedirectStandardInput = $true
        $info.RedirectStandardOutput = $true
        $info.RedirectStandardError = $true
        $timer = [Diagnostics.Stopwatch]::StartNew()
        $started = $child.Start()
        if (-not $started) { throw $failure }
        $child.StandardInput.Close()
        $result = Read-StagedCheckResult -Process $child -TimeoutMs (15000 - [int]$timer.ElapsedMilliseconds)
    } catch {
        $result = $null
    } finally {
        if ($started) {
            try {
                if ($null -eq $result -and -not $child.HasExited) {
                    $child.Kill()
                    if (-not $child.WaitForExit(1000)) { throw $failure }
                }
            } catch { $result = $null }
            foreach ($name in 'StandardInput', 'StandardOutput', 'StandardError') {
                try { $child.$name.Dispose() } catch { $result = $null }
            }
        }
        if ($null -ne $child) {
            try { $child.Dispose() } catch { $result = $null }
        }
    }
    if ($null -eq $result) { throw $failure }
    return $result
}

function Assert-StagedWorker {
    param([Parameter(Mandatory = $true)][string]$FilePath, [switch]$AcceptImeRisk)

    $report.JobChecked = $false
    $report['OrderCheck'] = ''
    $report.Failure = '程序自检未完成。请核对 Windows 版本和程序运行条件。'
    try { $self = Invoke-StagedCheck -FilePath $FilePath -Command 'self-check' }
    catch { Fail $report.Failure }
    # SemVer permits leading zeroes in build identifiers, but not in numeric prerelease fields.
    $integer = '(?:0|[1-9][0-9]*)'
    $pre = "(?:$integer|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
    $version = "$integer\.$integer\.$integer(?:-$pre(?:\.$pre)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
    if ($null -eq $self -or $self.ExitCode -isnot [int] -or $self.ExitCode -ne 0 -or
        $self.Stderr -isnot [string] -or $self.Stderr.Length -ne 0 -or
        $self.Stdout -isnot [string] -or
        $self.Stdout -cnotmatch "\Apmev-worker $version self-check ok\r?\n\z") {
        Fail '程序自检未通过。请核对发布文件及本机运行条件。'
    }
    $report.Done += '自检通过，仅确认程序能启动并报告版本。'

    $report.Failure = '无法确认 Windows 任务隔离检查结果。请使用与安装脚本配套的程序版本。'
    try {
        if ($AcceptImeRisk) {
            $report.Failure = ('兼容安装的隔离检查未通过或结果无法确认，已停止安装。' +
                '请核对 Windows 版本、隔离条件和配套程序，详见 docs/worker/windows-orders.md。')
            $job = Invoke-StagedCheck -FilePath $FilePath -Command 'windows-order-check --accept-ime-risk'
        } else {
            $job = Invoke-StagedCheck -FilePath $FilePath -Command 'windows-job-check'
        }
    } catch { Fail $report.Failure }
    if ($null -eq $job -or $job.ExitCode -isnot [int] -or
        $job.Stdout -isnot [string] -or $job.Stderr -isnot [string]) {
        Fail $report.Failure
    }
    # Never accept either protocol's reply in place of the other.
    if ($AcceptImeRisk) {
        if ($job.ExitCode -ne 0 -or $job.Stderr.Length -ne 0) { Fail $report.Failure }
        if ($job.Stdout -cmatch '\APMEV_WINDOWS_ORDERS_FULL_V1\r?\n\z') {
            $report['OrderCheck'] = 'full'
            $report.Done += '本次空任务检查已核对全部九项界面保护，尚未验证 Lean。'
        } elseif ($job.Stdout -cmatch '\APMEV_WINDOWS_ORDERS_LEGACY_V1\r?\n\z') {
            $report['OrderCheck'] = 'legacy'
            $report.Done += ('本次空任务检查只核对了八项界面保护，尚未验证 Lean。' +
                '缺少输入法（IME）保护会降低隔离强度，任务进程可能加载输入法模块，存在额外风险。')
        } else {
            Fail $report.Failure
        }
        $report.Done += '你对风险的确认仅限本次安装。安装程序不会保存这次选择，也不会自动登记或启动矿机。'
        $report.JobChecked = $true
        return
    }
    if ($job.ExitCode -eq 0 -and $job.Stderr.Length -eq 0 -and
        $job.Stdout -cmatch '\APMEV_WINDOWS_JOB_OK_V1\r?\n\z') {
        $report.Done += '本次空任务检查已设置并核对 Windows 隔离保护，尚未验证 Lean。'
        $report.JobChecked = $true
        return
    }

    $errorLine = '\Apmev-worker: PMEV_WINDOWS_JOB_ERROR_V1 ([a-z_]+) (none|0|-?[1-9][0-9]{0,9})\r?\n\z'
    $failure = [regex]::Match($job.Stderr, $errorLine)
    if ($job.ExitCode -eq 0 -or $job.Stdout.Length -ne 0 -or -not $failure.Success) {
        Fail $report.Failure
    }
    $step = switch -CaseSensitive ($failure.Groups[1].Value) {
        'network_isolation'  { '确认网络隔离所需服务' }
        'cpu_affinity'       { '确认可用处理器' }
        'sandbox_init'       { '初始化沙箱' }
        'job_create'         { '创建任务对象' }
        'job_port_create'    { '创建通知端口' }
        'job_limits_set'     { '设置资源限制' }
        'job_ui_set'         { '设置界面隔离' }
        'job_ime_unavailable' {
            if ($job.ExitCode -ne 1 -or $failure.Groups[2].Value -cne '87') {
                Fail $report.Failure
            }
            Fail ('本次空任务检查中，Windows 拒绝了输入法（IME）隔离保护（系统错误码 87）。' +
                '缺少这项保护会降低隔离强度，已停止安装。' +
                '首次安装可能只能检查原因。若已有 PMEV 授权的可信 Lean 目录并自愿接受风险，' +
                '可按对应版本源码中的 docs/worker/windows-compat.md 手动进行一次本地离线验证。' +
                '验证仅运行内置 Lean 示例，不会接单。' +
                '旧版 Windows 客户端如需了解自愿安装和接单的条件与风险，请参阅 docs/worker/windows-orders.md。')
        }
        'job_port_associate' { '关联通知端口' }
        'job_cpu_set'        { '设置处理器限制' }
        'job_limits_query'   { '读取资源限制' }
        'job_ui_query'       { '读取界面隔离设置' }
        'job_cpu_query'      { '读取处理器限制' }
        'job_limits_verify'  { '核对资源限制' }
        'job_ui_verify'      { '核对界面隔离设置' }
        'job_cpu_verify'     { '核对处理器限制' }
        'job_probe'          { '检查空任务对象' }
        default              { Fail $report.Failure }
    }
    $detail = ''
    $number = $failure.Groups[2].Value
    if ($number -cne 'none') {
        $code = 0
        if (-not [int]::TryParse($number, [Globalization.NumberStyles]::AllowLeadingSign,
                [Globalization.CultureInfo]::InvariantCulture, [ref]$code)) {
            Fail $report.Failure
        }
        $detail = "，系统错误码 $code"
    }
    if ($failure.Groups[1].Value -ceq 'job_ui_set' -and $number -ceq '87') {
        Fail 'Windows 拒绝了任务所需的界面隔离保护（系统错误码 87）。请先核对 Windows 版本，保留安全保护。'
    }
    Fail "Windows 任务隔离检查未通过（${step}${detail}）。"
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
    if ($Requested -and $report['OrderCheck']) {
        Fail '本次手动安装不支持 -InstallTask，未设置自启动。'
    }
    if (-not [object]::Equals($true, $report['JobChecked']) -or
        -not [object]::Equals($false, $report['IsolationPending'])) {
        Fail '隔离预检未通过或无法确认。本次未设置自启动。'
    }
    if (-not $Requested) {
        $report.Startup = 'manual'
        $report.Done += '本次未设置自启动，已有设置未核查。'
        return
    }
    if ($report.LeanMissing) {
        $report.Startup = 'skipped'
        $report.Done += '未配置 Lean，本次跳过自启动设置。补配 Lean 时请重新指定 -InstallTask。已有自启动设置未核查。'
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

function Read-ExistingWorkerConfig {
    param([string]$Path)
    if (Test-IsReparsePoint -LiteralPath $Path) {
        Fail '原配置文件是链接。请核对实际文件位置。'
    }
    $parsed = [System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
    if ($null -eq $parsed -or $parsed -isnot [System.Management.Automation.PSCustomObject]) {
        Fail '无法读取原配置内容。请检查 JSON 格式。'
    }
    return ConvertTo-OrderedMap -InputObject $parsed
}

function Assert-LeanSelection {
    param([string]$Name, [System.Collections.IDictionary]$Config)
    # Match is_valid_lean_toolchain and MAX_CLAIM_TOOLCHAINS in pmev-contract.
    $format = '\Aleanprover/lean4:v[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}(-rc[0-9]{1,6})?\z'
    if ($Name -cnotmatch $format) {
        Fail 'Lean 工具链名称格式不符。请按 leanprover/lean4:vX.Y.Z 或带 -rcN 后缀的格式填写，注意大小写。'
    }
    if ($null -eq $Config -or $null -eq $Config['toolchains']) { return }
    $entries = $Config['toolchains']
    if ($entries -isnot [System.Collections.IDictionary]) {
        Fail '原配置的 toolchains 需要是工具链名称到目录的映射。'
    }
    foreach ($key in $entries.psbase.Keys) {
        if ($key -cnotmatch $format) {
            Fail '原配置含格式错误的 Lean 工具链名称。请核对大小写和版本号。'
        }
    }
    if ($entries.psbase.Count -gt 8 -or ($entries.psbase.Count -eq 8 -and -not $entries.Contains($Name))) {
        Fail '最多可配置 8 套 Lean 工具链。请先核对原配置，或使用相同版本名更新目录。'
    }
}

function Write-WorkerReport {
    param([switch]$Failed)
    if ($report['ModeConflict']) {
        Write-Host 'PMEV 参数冲突，未执行安装、卸载或清理。'
        Write-Host $report.Failure
        return
    }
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
        } elseif ($report.MoveAttempted) {
            Write-Host '已尝试替换程序，写入结果待确认。请核对安装目录中的程序。'
        } else {
            Write-Host '本次尚未替换程序，未写入配置，也未更改自启动设置。'
        }
        if ($report.RootTouched) {
            Write-Host '安装根目录可能已创建，目录权限可能已更改。'
        }
        if ($report.CleanupFailed) {
            Write-Host '暂存目录可能有残留。请核对目录权限和文件占用。'
        }
        Write-Host '请核对已有的计划任务和登录启动项，它们仍可能启动程序。'
        return
    }

    Write-Host '后台是否运行、中心授权和接单能力均待确认。'
    Write-Host '新配置默认关闭 P2P，旧配置请自行核对。开启共享会向其他节点公开本机的公网 IP。'
    $startup = $report['Startup']
    if ($startup -in @('task', 'logon')) {
        Write-Host '若曾设置自启动，请核对计划任务和登录启动项，避免重复启动。'
    }
    Write-Host '先查看本次安装的程序支持哪些命令。'
    Write-Host '  & "$env:LOCALAPPDATA\pmev-worker\bin\pmev-worker.exe" help'
    Write-Host '仅在 help 列出 diagnose 时才使用它做离线体检。'
    # Only an explicit check and a known isolation state permit the next steps.
    if (-not [object]::Equals($true, $report['JobChecked']) -or
        $report['IsolationPending'] -isnot [bool]) { return }
    if ($report['OrderCheck'] -and $startup -ne 'manual') { return }
    if ($report['LeanMissing'] -isnot [bool]) { return }

    # An empty OrderCheck records the default nine-item check. A consented
    # install can also pass all nine, but is only valid for manual startup.
    if ([object]::Equals($true, $report['ProgramWritten']) -and
        [object]::Equals($true, $report['LeanConfigured']) -and
        -not $report.LeanMissing -and -not $report.IsolationPending -and
        $startup -is [string] -and $startup -cin @('manual', 'task', 'logon') -and
        ([object]::Equals('', $report['OrderCheck']) -or
            ($startup -ceq 'manual' -and [object]::Equals('full', $report['OrderCheck'])))) {
        Write-Host '登记和启动前可先离线试算（可选）。仅在 help 列出 benchmark 时手动执行。安装程序不会自动试算。'
        Write-Host '请用运行矿机的同一普通账号，在同一桌面打开 PowerShell。核对计划任务和登录启动项，确认没有实例在运行。'
        Write-Host '试算会运行 Lean、写入缓存，并授予沙箱对 Lean 目录的读取和执行权限。权限会保留，请确认配置中的每个 Lean 目录都是可信的专用副本。'
        Write-Host '  & "$env:LOCALAPPDATA\pmev-worker\bin\pmev-worker.exe" benchmark'
        Write-Host '试算不接单。请核对目标版本的耗时和峰值内存。若试算失败或缺少该版本的结果，不要继续登记或启动。'
        Write-Host '试算失败不会撤销自启动。若已设置，请在下次登录前核对并暂停矿机的自动启动。'
    }
    if ($report.LeanMissing -or $report.IsolationPending) { return }
    Write-Host '确认站点无误且尚未提供身份时，如 help 列出 login，可运行以下命令，仅申请草稿验证权限。'
    Write-Host '  & "$env:LOCALAPPDATA\pmev-worker\bin\pmev-worker.exe" login'
    Write-Host '启动后可用 status 查看历史心跳。如有 progress 命令，可查询中心考核和接单资格。'
    Write-Host '仅在尚未提供令牌且需要本地登记时，用同一程序的 enroll 交互输入。不要把令牌写进命令行。'
    Write-Host '请用私密终端，输入时可能显示令牌。常规 Windows 控制台中，粘贴后回车，再按 Ctrl+Z 和回车结束输入。'
    if ($report['OrderCheck'] -ceq 'legacy') {
        Write-Host '默认启动仍需九项保护。请先确认配置、隔离条件和中心授权已就绪，且没有实例在运行。'
        Write-Host '如自愿接受缺少输入法保护的风险，请另行手动启动。每次都须重新同意，选择只对本次进程有效。'
        Write-Host '  & "$env:LOCALAPPDATA\pmev-worker\bin\pmev-worker.exe" start --accept-ime-risk'
    } elseif ($startup -eq 'task') {
        Write-Host '确认配置、隔离条件和授权已就绪，且没有实例在运行后，如需立即启动，可执行'
        Write-Host '  Start-ScheduledTask -TaskName "pmev-worker"'
    } elseif ($startup -eq 'manual') {
        Write-Host '确认配置、隔离条件和授权已就绪，且没有实例在运行后，如需手动启动，可执行'
        Write-Host '  & "$env:LOCALAPPDATA\pmev-worker\bin\pmev-worker.exe" start'
    }
}

# ------------------------------------------------------------------ main

# Functions update the same report without returning extra objects to the pipeline.
$report = @{
    Done = @()
    JobChecked = $false
    OrderCheck = ''
    ModeConflict = $false
    RootTouched = $false
    MoveAttempted = $false
    CleanupFailed = $false
    ProgramWritten = $false
    LeanMissing = $false
    IsolationPending = $false
    Startup = ''
    Failure = '无法确定本机安装位置。请核对当前用户的 LOCALAPPDATA 设置。'
}

try {

Assert-InstallMode -AcceptImeRisk:$AcceptImeRisk -InstallTask:$InstallTask -Uninstall:$Uninstall -Purge:$Purge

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
    # 切换站点可能把旧令牌发送给另一中心。安装程序不得替本机迁移身份。
    if ((Test-Path -LiteralPath (Join-Path $configDir 'token')) -or
        (Test-Path -LiteralPath (Join-Path $configDir 'token.site')) -or $env:PMEV_WORKER_TOKEN) {
        $report.Failure = '已有身份，无法核对原站点。请先核对原配置和令牌归属。'
        if (-not $existingConfig) { Fail $report.Failure }
        $original = [System.IO.File]::ReadAllText($configPath, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
        if ($original.server_url -cne $ServerUrl) {
            Fail '已有身份，未切换中心地址。请先核对原配置和令牌归属。'
        }
    }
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
    # Check before replacing the program. Recheck the current map at the write.
    if ($existingConfig) {
        $report.Failure = '无法核对原有 Lean 配置。请检查配置文件的 JSON 格式和权限。'
        Assert-LeanSelection -Name $Toolchain -Config (Read-ExistingWorkerConfig -Path $configPath)
        $report.Failure = '无法检查 Lean 目录。请核对目录和访问权限。'
    } else {
        Assert-LeanSelection -Name $Toolchain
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

$exportObj = $null
if ($KproofExportPath -or $KproofExportSha256) {
    $report.Failure = '无法核对导出工具。请检查专用目录、版本和可信校验值。'
    if (-not $KproofExportPath -or -not (Test-Sha256Hex -Value $KproofExportSha256)) {
        Fail '请同时提供 -KproofExportPath 和对应的 -KproofExportSha256。'
    }
    if ($Toolchain -cnotmatch '^leanprover/lean4:v([0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}(-rc[0-9]{1,6})?)$') {
        Fail '请用 -Toolchain 指定导出工具对应的 Lean 版本。'
    }
    $exportVersion = $Matches[1]
    Assert-WorkerFileTarget -Path $KproofExportPath -Label '导出工具' -Required
    $exportItem = Get-Item -LiteralPath $KproofExportPath -Force
    if ($exportItem.Extension -ne '.exe' -or $exportItem.Length -le 0 -or
        (Get-LowerSha256 -LiteralPath $exportItem.FullName) -ne $KproofExportSha256) {
        Fail '导出工具文件或 SHA-256 不符。请核对可信发布文件及其校验值。'
    }
    $exportObj = [ordered]@{
        program = $exportItem.FullName
        sha256 = $KproofExportSha256.ToLowerInvariant()
        lean_version = $exportVersion
    }
    $updateConfig = $true
}

$report.Failure = '未能完成预检，隔离条件待确认。请核对 Windows 服务和当前用户环境。'
Check-WindowsSandboxPrerequisites

$report.Failure = '准备安装目录时中断。请核对当前用户的目录权限。'
$userSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$report.RootTouched = $true
Ensure-PrivateDirectory -Path $rootDir -UserSid $userSid

# Verify and check the private staged copy before preparing the final directories.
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
    Assert-StagedWorker -FilePath $stagedBinary -AcceptImeRisk:$AcceptImeRisk
    if ($report.IsolationPending) {
        Fail '未能确认 Windows 网络隔离所需的服务正在运行。'
    }
    if (-not $report.JobChecked) {
        Fail '未能确认 Windows 任务隔离检查结果。'
    }

    $report.Failure = '准备安装目录时中断。请核对当前用户的目录权限。'
    Ensure-PrivateDirectory -Path $binDir -UserSid $userSid
    Ensure-PrivateDirectory -Path $configDir -UserSid $userSid
    Ensure-PrivateDirectory -Path $stateDir -UserSid $userSid
    Ensure-PrivateDirectory -Path $cacheDir -UserSid $userSid
    $report.Failure = '程序写入未完成。请核对文件占用、可用磁盘空间和安装目录权限。'
    $report.MoveAttempted = $true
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
} finally {
    try {
        if (Test-Path -LiteralPath $stagingDir -ErrorAction Stop) {
            Remove-Item -LiteralPath $stagingDir -Recurse -Force -ErrorAction Stop
            if (Test-Path -LiteralPath $stagingDir -ErrorAction Stop) { $report.CleanupFailed = $true }
        }
    } catch {
        $report.CleanupFailed = $true
    }
}
# A pending installation error leaves the try/finally before this check.
if ($report.CleanupFailed) {
    Fail '暂存目录清理未完成。请核对文件占用和目录权限。'
}

if ($updateConfig) {
    $report.Failure = '处理配置时中断。请检查原配置的 JSON 格式及配置目录权限。'
    if ($existingConfig) {
        $configObj = Read-ExistingWorkerConfig -Path $configPath
        if (-not [string]::IsNullOrWhiteSpace($ServerUrl)) {
            $configObj['server_url'] = $ServerUrl
        }
        if (-not [string]::IsNullOrWhiteSpace($resolvedLeanDir)) {
            Assert-LeanSelection -Name $Toolchain -Config $configObj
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
    if ($null -ne $exportObj) {
        if (-not $configObj.Contains('toolchains') -or -not $configObj['toolchains'].Contains($Toolchain)) {
            Fail '配置中缺少与导出工具匹配的 Lean。请同时指定 -LeanDir 和 -Toolchain。'
        }
        $configObj['kproof_export'] = $exportObj
    }
    $report.Failure = '写入配置未完成。请核对配置格式、可用磁盘空间和配置目录权限。'
    $json = $configObj | ConvertTo-Json -Depth 10
    Write-Utf8NoBomAtomic -Path $configPath -Content ($json + "`n") -UserSid $userSid
    if ($null -ne $exportObj) {
        $report.Done += '导出工具校验值通过，已记录专用目录中的原文件位置。实际能力需启动后核对。'
    }
    if (-not $configObj.Contains('pack_trust_root') -or $null -eq $configObj['pack_trust_root']) {
        $report.Done += '未配置依赖包信任根。若中心要求最低版本，考核和接单都会暂停。请向发布方核对信任根。'
    }
    if (-not [string]::IsNullOrWhiteSpace($resolvedLeanDir)) {
        $report['LeanConfigured'] = $true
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
