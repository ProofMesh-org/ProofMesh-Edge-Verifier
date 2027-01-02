# 在 Windows PowerShell 5.1 或 PowerShell 7 中直接运行。只取指定函数，不执行安装入口。
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$scriptPath = Join-Path $PSScriptRoot '../../../deploy/scripts/install_home_worker.ps1'
$path = (Resolve-Path -LiteralPath $scriptPath).Path
$bytes = [IO.File]::ReadAllBytes($path)
if ([BitConverter]::ToString($bytes, 0, 3) -ne 'EF-BB-BF') {
    throw 'Windows PowerShell 5.1 读取中文脚本需要 UTF-8 BOM'
}
$parseErrors = $null
$tokens = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count) { throw '无法解析 Windows 安装脚本' }
foreach ($name in 'Write-WorkerReport', 'Fail', 'Assert-WorkerFileTarget', 'Set-WorkerStartup',
        'Assert-StagedWorker', 'Read-StagedCheckResult', 'Assert-LeanSelection', 'ConvertTo-OrderedMap') {
    $definitions = @($ast.EndBlock.Statements | Where-Object {
        $_ -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -eq $name
    })
    if ($definitions.Count -ne 1) { throw "没有找到唯一的 $name 函数" }
    . ([scriptblock]::Create($definitions[0].Extent.Text))
}

function Test-LeanSelection {
    $report = @{ Failure = '' }
    $name = 'leanprover/lean4:v4.36.0'
    Assert-LeanSelection -Name $name
    Assert-LeanSelection -Name ($name + '-rc2') -Config @{}
    $config = ConvertTo-OrderedMap -InputObject ('{"toolchains":{}}' | ConvertFrom-Json)
    foreach ($n in 0..7) { $config.toolchains["leanprover/lean4:v4.36.$n"] = 'D:\example' }
    $prior = $config | ConvertTo-Json -Compress
    Assert-LeanSelection -Name $name -Config $config
    foreach ($bad in @('leanprover/lean4:V4.36.0', 'Leanprover/lean4:v4.36.0', ($name + "-RC1"),
                        ($name + [char]10), 'leanprover/lean4:v4.36.1234567', 'leanprover/lean4:v4.36.8')) {
        $report.Failure = ''
        $expected = if ($bad -ceq 'leanprover/lean4:v4.36.8') { '最多可配置 8 套' } else { '名称格式不符' }
        try {
            Assert-LeanSelection -Name $bad -Config $config
            throw '误接受无效的工具链输入'
        } catch {
            if (-not $report.Failure.Contains($expected)) { throw }
        }
        if (($config | ConvertTo-Json -Compress) -cne $prior) { throw '预检更改了原有配置' }
    }
    $config.toolchains.Remove($name)
    Assert-LeanSelection -Name 'leanprover/lean4:v4.36.8' -Config $config
}
Test-LeanSelection
Write-Output 'PASS Windows toolchain names and update limit'

function Test-Report {
    param([string]$Case, [string[]]$Required, [string[]]$Excluded,
          [hashtable]$Fields = @{}, [switch]$ExpectBenchmark)
    $Purge = $Case -eq 'purge'
    $Uninstall = $Case -eq 'uninstall'
    $beforeMove = $Case -in @('location', 'preflight', 'cleanup')
    $attempted = -not ($beforeMove -or $Uninstall -or $Purge)
    $failed = $beforeMove -or $Case -in @('move', 'partial')
    $report = @{
        Done = @()
        JobChecked = $attempted -and $Case -ne 'unchecked'
        RootTouched = -not ($Uninstall -or $Purge -or $Case -eq 'location')
        MoveAttempted = $attempted
        CleanupFailed = $Case -eq 'cleanup'
        ProgramWritten = $attempted -and $Case -ne 'move'
        Failure = '配置步骤中断'
        Startup = 'task'
        IsolationPending = $Case -eq 'isolation'
        LeanMissing = $Case -eq 'lean'
    }
    if ($Case -eq 'manual' -or $Case -eq 'logon') { $report.Startup = $Case }
    if ($Case -eq 'lean') { $report.Startup = 'skipped' }
    if ($Case -eq 'location') {
        $report.Failure = '程序位置待确认。暂时不要启动，请核对实际位置和已有自启动设置。'
    } elseif ($beforeMove) {
        $report.Failure = '隔离预检未通过。'
    } elseif ($Case -eq 'move') {
        $report.Failure = '替换程序中断。'
    } elseif ($report.ProgramWritten) { $report.Done = @('程序已写入。') }
    foreach ($key in $Fields.Keys) { $report[$key] = $Fields[$key] }
    $text = (Write-WorkerReport -Failed:$failed 6>&1) -join [Environment]::NewLine
    if ($ExpectBenchmark) {
        $Required += @('可选', '离线试算', '不会自动试算', '同一普通账号', '同一桌面', '没有实例在运行',
            '缓存', '读取和执行权限', '权限会保留', '不接单', '目标版本', '耗时', '峰值内存', '不会撤销自启动')
        $commands = @($text -split '\r?\n' | Where-Object { $_ -match '\.exe"\s+benchmark\b' })
        if ($commands.Count -ne 1 -or $commands[0].Trim() -cne $benchmark) {
            throw "$Case 应只给出一次完整的普通 benchmark 命令"
        }
        $steps = @($help, 'help 列出 benchmark', $benchmark, '不要继续登记或启动', 'enroll')
        if ($report.Startup -eq 'manual') { $steps += '.exe" start' }
        if ($report.Startup -eq 'task') { $steps += 'Start-ScheduledTask' }
        $previous = -1
        foreach ($step in $steps) {
            $index = $text.IndexOf($step, [StringComparison]::Ordinal)
            if ($index -le $previous) { throw "$Case 提示缺失或顺序错误 $step" }
            $previous = $index
        }
    } else {
        $Excluded += 'benchmark'
    }
    if ($Case -ne 'legacy') { $Excluded += '--accept-ime-risk' }
    foreach ($word in $Required) {
        if (-not $text.Contains($word)) { throw "$Case 缺少提示 $word" }
    }
    foreach ($word in $Excluded) {
        if ($text.Contains($word)) { throw "$Case 不应提示 $word" }
    }
}

$help = '& "$env:LOCALAPPDATA\pmev-worker\bin\pmev-worker.exe" help'
$benchmark = '& "$env:LOCALAPPDATA\pmev-worker\bin\pmev-worker.exe" benchmark'
$noStart = @('Start-ScheduledTask', '.exe" start')
$noRun = $noStart + @('diagnose', 'enroll', 'login', 'progress', 'benchmark')
Test-Report 'task' @($help, '列出 diagnose', 'Start-ScheduledTask', '中心授权', '待确认', '私密终端', 'Ctrl+Z') @('.exe" start')
Test-Report 'logon' @($help, '避免重复启动') $noStart
Test-Report 'manual' @($help, '.exe" start') @('Start-ScheduledTask')
Test-Report 'lean' @($help, '待确认') ($noStart + 'enroll')
Test-Report 'isolation' @($help, '隔离条件待确认') ($noStart + 'enroll')
Test-Report 'unchecked' @($help) ($noStart + 'enroll')
$before = @('安装未完成', '尚未替换程序', '已有的计划任务和登录启动项')
$noWrite = $noRun + @('程序已写入', '安装结果', '已回滚')
Test-Report 'location' ($before + '暂时不要启动') ($noWrite + @('安装根目录', '暂存目录'))
Test-Report 'preflight' ($before + @('隔离预检未通过', '安装根目录')) ($noWrite + '暂存目录')
Test-Report 'cleanup' ($before + @('隔离预检未通过', '安装根目录', '暂存目录')) $noWrite
Test-Report 'move' @('安装未完成', '写入结果待确认', '已有的计划任务和登录启动项') ($noWrite + '尚未替换程序')
Test-Report 'partial' @('安装未完成', '程序已写入', '配置步骤中断', '已有的计划任务和登录启动项') ($noRun + @('安装结果', '已回滚', '尚未替换程序'))
Test-Report 'uninstall' @('普通卸载', '保留', '中心授权', '待确认') ($noRun + '彻底清理')
Test-Report 'purge' @('彻底清理', '整个安装目录', '中心授权', '待确认') ($noRun + '普通卸载')
Write-Output 'PASS 13 Windows report cases'

# 只模拟本次已写入 Lean 的报告。九项预检有默认和显式手动两条路径。
$strict = @{ LeanConfigured = $true; OrderCheck = '' }
Test-Report 'manual' @() @('Start-ScheduledTask') -Fields $strict -ExpectBenchmark
Test-Report 'task' @() @('.exe" start') -Fields $strict -ExpectBenchmark
Test-Report 'logon' @('避免重复启动') $noStart -Fields $strict -ExpectBenchmark
Test-Report 'manual' @() @('Start-ScheduledTask') -Fields @{ LeanConfigured = $true; OrderCheck = 'full' } -ExpectBenchmark

# 每次只改变一个前提，防止其他未满足的条件掩盖错误提示。
Test-Report 'partial' @('安装未完成') $noRun -Fields $strict
Test-Report 'retained' @($help, '已保留原配置') @() -Fields @{ OrderCheck = ''; Done = @('已保留原配置，内容未核查。') }
Test-Report 'missing order' @($help) @() -Fields @{ LeanConfigured = $true }
Test-Report 'unknown manual order' @($help) @() -Fields @{ LeanConfigured = $true; OrderCheck = 'unknown'; Startup = 'manual' }
Test-Report 'startup list' @($help) @() -Fields @{ LeanConfigured = $true; OrderCheck = ''; Startup = @('task') }
Test-Report 'legacy' @('.exe" start --accept-ime-risk') @('Start-ScheduledTask') -Fields @{
    LeanConfigured = $true; OrderCheck = 'legacy'; Startup = 'manual'
}
$invalidFields = [ordered]@{
    LeanConfigured = @($false, $null, 1, 'true')
    LeanMissing = @($true, $null, 0, 'false')
    ProgramWritten = @($false, $null, 1, 'true')
    JobChecked = @($false, $null, 1, 'true')
    IsolationPending = @($true, $null, 0, 'false')
    Startup = @('', $null, 'skipped', 'unknown', 'TASK')
    OrderCheck = @($null, $false, 'unknown', 'full', 'legacy')
}
foreach ($key in $invalidFields.Keys) {
    foreach ($value in $invalidFields[$key]) {
        $fields = $strict.Clone()
        $fields[$key] = $value
        Test-Report "invalid $key ($value)" @($help) @() -Fields $fields
    }
}
Write-Output 'PASS Windows optional benchmark guidance'

function Test-Startup {
    param([string]$Program, [string]$Config, [bool]$Requested, [string]$ExpectedFailure = '',
          [object]$JobChecked = $true, [object]$IsolationPending = $false, [switch]$LeanMissing,
          [string]$OrderCheck = '')
    # 使用替身检查登记前的最后一道判断，不访问文件系统、计划任务或注册表。
    $files = @{ binary = $Program; settings = $Config }
    $report = @{
        Done = @(); Failure = ''; Startup = ''; Calls = 0
        JobChecked = $JobChecked; IsolationPending = $IsolationPending; LeanMissing = [bool]$LeanMissing
        ProgramWritten = $true; RootTouched = $true; MoveAttempted = $true; CleanupFailed = $false
    }
    if ($OrderCheck) { $report['OrderCheck'] = $OrderCheck }
    function Test-Path([string]$LiteralPath) { return $files[$LiteralPath] -ne 'missing' }
    function Get-Item([string]$LiteralPath, [switch]$Force) {
        $kind = $files[$LiteralPath]
        return @{
            PSIsContainer = $kind -eq 'directory'
            Attributes = if ($kind -eq 'link') { [IO.FileAttributes]::ReparsePoint } else { [IO.FileAttributes]::Normal }
        }
    }
    function Install-WorkerScheduledTask([string]$InstalledBinary) {
        if ($InstalledBinary -ne 'binary') { throw '登记目标错误' }
        $report.Calls++
    }
    $blocked = $false
    try {
        Set-WorkerStartup -InstalledBinary 'binary' -ConfigPath 'settings' -Requested:$Requested
    } catch {
        if (-not $ExpectedFailure -or -not $report.Failure.Contains($ExpectedFailure)) { throw }
        $blocked = $true
        $Purge = $false
        $Uninstall = $false
        $text = (Write-WorkerReport -Failed 6>&1) -join [Environment]::NewLine
        if (-not $text.Contains($ExpectedFailure) -or -not $text.Contains('安装未完成')) {
            throw '自启动拦截未明确报告安装失败'
        }
        if ($ExpectedFailure -eq '位置待确认' -and -not $text.Contains('暂时不要启动')) { throw '缺少位置异常警告' }
        foreach ($word in $noRun + @('binary', 'settings', '已注册计划任务', '已设置登录启动项', '尚未替换程序', '--accept-ime-risk')) {
            if ($text.Contains($word)) { throw "拦截后不应提示 $word" }
        }
    }
    $shouldRegister = $Requested -and -not $ExpectedFailure -and -not $LeanMissing
    if ($blocked -ne [bool]$ExpectedFailure -or $report.Calls -ne [int]$shouldRegister) {
        throw "自启动判断错误 ($Program, $Config, $Requested)"
    }
    if ($blocked) { return }
    if (-not $Requested -and $report.Startup -ne 'manual') { throw '手动启动状态错误' }
    if ($Requested -and $LeanMissing) {
        if ($report.Startup -ne 'skipped' -or ($report.Done -join ' ') -notmatch '重新指定 -InstallTask') {
            throw '缺少 Lean 时应跳过自启动并说明如何补配'
        }
    }
}

Test-Startup 'file' 'file' $true
Test-Startup 'file' 'file' $false
Test-Startup 'file' 'file' $true -LeanMissing
Test-Startup 'file' 'file' $false -LeanMissing
foreach ($badJob in $false, $null, 1, 'true') {
    Test-Startup 'file' 'file' $true '隔离预检' -JobChecked $badJob
}
foreach ($pending in $true, $null, 0, 'false') {
    Test-Startup 'file' 'file' $true '隔离预检' -IsolationPending $pending
}
Test-Startup 'file' 'file' $false '隔离预检' -JobChecked $false
Test-Startup 'file' 'file' $true '隔离预检' -IsolationPending $true -LeanMissing
foreach ($kind in 'directory', 'link', 'missing') {
    Test-Startup $kind 'file' $true '位置待确认'
    Test-Startup 'file' $kind $true '位置待确认'
}
foreach ($mode in 'full', 'legacy') {
    Test-Startup 'file' 'file' $false -OrderCheck $mode
    Test-Startup 'file' 'file' $true '-InstallTask' -OrderCheck $mode
    Test-Startup 'file' 'file' $true '-InstallTask' -OrderCheck $mode -LeanMissing
}
Write-Output 'PASS 26 Windows startup cases'


# 只调用提取的检查函数，两条命令都由内存替身回答。
$selfOK = "pmev-worker 0.4.0 self-check ok`n"
$jobOK = "PMEV_WINDOWS_JOB_OK_V1`n"
$jobError = 'pmev-worker: PMEV_WINDOWS_JOB_ERROR_V1'
function Test-StagedReply {
    param([string]$Case, [object]$Code, [object]$Stdout, [object]$Stderr,
          [switch]$Self, [switch]$Pass, [switch]$ExpectIme, [switch]$ReadFailed,
          [switch]$AcceptImeRisk, [string]$ExpectedOrder = '')
    $fixture = @{
        Path = 'C:\虚构 暂存\HIDDEN_FIXTURE\worker.invalid'
        TestSelf = [bool]$Self
        SelfOK = [pscustomobject]@{ ExitCode = 0; Stdout = $selfOK; Stderr = '' }
        Reply = [pscustomobject]@{ ExitCode = $Code; Stdout = $Stdout; Stderr = $Stderr }
    }
    # 上一次选择过兼容检查。即使本次自检失败，也不能沿用上次的结果。
    $report = @{
        Done = @(); Failure = ''; JobChecked = $true; OrderCheck = 'legacy'
        MoveAttempted = $false; ProgramWritten = $false; Startup = ''
    }
    $trace = @{ Calls = @(); Failed = $false }
    function Move-Item { $trace.Calls += 'move' }
    function Write-Utf8NoBomAtomic { $trace.Calls += 'write' }
    function Set-WorkerStartup { $trace.Calls += 'startup' }
    function Install-WorkerScheduledTask { $trace.Calls += 'register' }
    function Invoke-StagedCheck([string]$FilePath, [string]$Command) {
        if ($FilePath -cne $fixture.Path -or $report.JobChecked -or $report.OrderCheck -or $args.Count) {
            $trace.Calls += 'wrong request or premature success'
        }
        $trace.Calls += $Command
        if (-not $fixture.TestSelf -and $Command -ceq 'self-check') { return $fixture.SelfOK }
        if ($ReadFailed) { throw 'HIDDEN_FIXTURE' }
        return $fixture.Reply
    }
    $options = @{ FilePath = $fixture.Path }
    if ($PSBoundParameters.ContainsKey('AcceptImeRisk')) { $options['AcceptImeRisk'] = $AcceptImeRisk }
    $streams = & {
        try { Assert-StagedWorker @options }
        catch { $trace.Failed = $true; $_.Exception.Message }
    } *>&1
    $expected = if ($Self) { 'self-check' }
                elseif ($AcceptImeRisk) { 'self-check,windows-order-check --accept-ime-risk' }
                else { 'self-check,windows-job-check' }
    $text = (@($streams) + $report.Done + $report.Failure) -join "`n"
    if (($trace.Calls -join ',') -cne $expected -or $trace.Failed -eq [bool]$Pass -or
        -not [object]::Equals($report.JobChecked, [bool]$Pass) -or
        -not [object]::Equals($report.OrderCheck, $ExpectedOrder) -or
        $report.MoveAttempted -or $report.ProgramWritten -or $report.Startup -or
        ($trace.Failed -and -not $report.Failure) -or $text.Contains('HIDDEN_FIXTURE')) {
        throw "暂存检查顺序、结果或脱敏错误 ($Case)"
    }
    if ($trace.Failed -and ($report.Done.Count -ne [int](-not $Self) -or
            $text -match '已设置并核对 Windows 隔离保护|已兼容|可以接单|windows-compat-(check|benchmark)|--accept-ime-risk')) {
        throw "预检失败后误报成功或直接给出运行命令 ($Case)"
    }
    if (-not $ExpectIme -and -not $ExpectedOrder -and
        ($text -match '输入法|本地离线验证|windows-compat\.md' -or
         (-not $AcceptImeRisk -and $text.Contains('windows-orders.md')))) {
        throw "未确认输入法限制时不应给出兼容提示 ($Case)"
    }
    if ($trace.Failed -and $AcceptImeRisk -and -not $Self -and
        (-not $report.Failure.Contains('已停止安装') -or -not $report.Failure.Contains('docs/worker/windows-orders.md'))) {
        throw "自愿安装预检失败时缺少停止提示或核对指引 ($Case)"
    }
    if ($ExpectedOrder) {
        $done = $report.Done -join ' '
        $required = @('尚未验证 Lean', '仅限本次安装', '不会保存', '不会自动登记或启动')
        if ($ExpectedOrder -eq 'legacy') {
            $required += @('八项', '输入法（IME）', '降低隔离强度', '可能加载输入法模块', '额外风险')
        }
        else { $required += '九项' }
        foreach ($word in $required) {
            if (-not $done.Contains($word)) { throw "自愿安装预检缺少提示 $word ($Case)" }
        }
        if ($done -match '可以接单|start --accept-ime-risk' -or
            ($ExpectedOrder -eq 'full' -and $done -match '八项|降低隔离强度')) {
            throw "自愿安装预检误报隔离模式或过早给出启动命令 ($Case)"
        }
    }
    if ($trace.Failed -and -not $Self) { return $report.Failure }
}

Test-StagedReply 'release LF' 0 $jobOK '' -Pass
$selfOK = "pmev-worker 0.4.0-rc.1+test self-check ok`r`n"
Test-StagedReply 'prerelease with build CRLF' 0 "PMEV_WINDOWS_JOB_OK_V1`r`n" '' -Pass
Test-StagedReply 'self exit' 1 $selfOK '' -Self
Test-StagedReply 'self stderr' 0 $selfOK 'HIDDEN_FIXTURE' -Self
Test-StagedReply 'self extra line' 0 "$selfOK`n" '' -Self
foreach ($invalid in 'bad version', 'bad', '+', '1..2', '01.2.3', '1.2.3-01', '1.2.3+b..1') {
    Test-StagedReply 'self version' 0 "pmev-worker $invalid self-check ok`n" '' -Self
}
$unknownJob = Test-StagedReply 'old package' 1 '' "pmev-worker: unknown command HIDDEN_FIXTURE`n"
if (-not $unknownJob.Contains('无法确认 Windows 任务隔离检查结果')) { throw '旧程序应提示无法确认检查结果' }
foreach ($line in '', " $jobOK", "$jobOK`n", "${jobOK}HIDDEN_FIXTURE", "pmev_windows_job_ok_v1`n", 'PMEV_WINDOWS_JOB_OK_V1') {
    [void](Test-StagedReply 'bad stdout' 0 $line '')
}
[void](Test-StagedReply 'exit mismatch' 1 $jobOK '')
[void](Test-StagedReply 'wrong stream' 0 '' $jobOK)
[void](Test-StagedReply 'both streams' 0 $jobOK 'HIDDEN_FIXTURE')
$uiError = "$jobError job_ui_set 87`n"
if ((Test-StagedReply 'zero with error' 0 '' $uiError) -cne $unknownJob -or
    (Test-StagedReply 'mixed failure' 1 $jobOK $uiError) -cne $unknownJob) {
    throw '相互矛盾的检查结果不应报告确定的失败阶段'
}
foreach ($number in '87', '-2147483648') {
    $message = Test-StagedReply 'known failure' 1 '' "$jobError job_ui_set $number`r`n"
    if (-not $message.Contains($number)) { throw '检查失败未保留系统错误码' }
    if ($message.Contains('核对 Windows 版本') -ne ($number -eq '87')) { throw '界面隔离与系统错误码没有对应' }
}
if ((Test-StagedReply 'another stage' 1 '' "$jobError job_limits_set 87`n").Contains('核对 Windows 版本')) {
    throw '其他阶段的错误 87 不应解释成界面隔离不兼容'
}
if ((Test-StagedReply 'no code' 1 '' "$jobError job_ui_verify none`n") -ceq $unknownJob) {
    throw '未识别没有系统错误码的读回失败'
}
foreach ($item in 'unknown 87', 'JOB_UI_SET 87', 'job_ui_set 2147483648', 'job_ui_set 87 HIDDEN_FIXTURE', "job_ui_set 87`n") {
    if ((Test-StagedReply 'bad stderr' 1 '' "$jobError $item`n") -cne $unknownJob) {
        throw '异常回复被当成了已确认的失败阶段'
    }
}

# 只有新阶段、系统错误码 87 和准确的失败协议同时出现时，才给出兼容指引。
$imeLine = "$jobError job_ime_unavailable 87"
foreach ($ending in "`n", "`r`n") {
    $message = Test-StagedReply 'IME unavailable' 1 '' "$imeLine$ending" -ExpectIme
    foreach ($word in '输入法（IME）', '系统错误码 87', '降低隔离强度', '已停止安装',
            '首次安装可能只能检查原因', 'PMEV 授权', '自愿接受风险', '本地离线验证', '内置 Lean 示例',
            '不会接单', '对应版本源码', 'docs/worker/windows-compat.md', 'docs/worker/windows-orders.md') {
        if (-not $message.Contains($word)) { throw "缺少输入法隔离失败提示 $word" }
    }
}
foreach ($number in 'none', '0', '5', '88', '-87', '087', '+87') {
    if ((Test-StagedReply "IME code $number" 1 '' "$jobError job_ime_unavailable $number`n") -cne $unknownJob) {
        throw "输入法隔离阶段与系统错误码不符时应提示结果未知 ($number)"
    }
}
$imeError = "$imeLine`n"
Test-StagedReply 'IME in self-check' 1 '' $imeError -Self
if ((Test-StagedReply 'IME zero exit' 0 '' $imeError) -cne $unknownJob -or
    (Test-StagedReply 'IME system code as exit' 87 '' $imeError) -cne $unknownJob -or
    (Test-StagedReply 'IME mixed success' 1 $jobOK $imeError) -cne $unknownJob -or
    (Test-StagedReply 'IME wrong stream' 1 $imeError '') -cne $unknownJob) {
    throw '退出状态或输出流矛盾时应提示结果未知'
}
foreach ($line in $imeLine, "$imeError$uiError", "$imeLine HIDDEN_FIXTURE`n", "$jobError JOB_IME_UNAVAILABLE 87`n") {
    if ((Test-StagedReply 'bad IME line' 1 '' $line) -cne $unknownJob) {
        throw '输入法隔离回复不完整、附加内容或阶段名不符时应提示结果未知'
    }
}
Write-Output 'PASS Windows staged check replies'

# 两种预检不能互认，只接受本次显式选择的命令所对应的完整单行回复。
$full = 'PMEV_WINDOWS_ORDERS_FULL_V1'
$legacy = 'PMEV_WINDOWS_ORDERS_LEGACY_V1'
Test-StagedReply 'explicit opt-out' 0 $jobOK '' -AcceptImeRisk:$false -Pass
foreach ($ending in "`n", "`r`n") {
    Test-StagedReply 'full' 0 "$full$ending" '' -AcceptImeRisk -Pass -ExpectedOrder 'full'
    Test-StagedReply 'legacy' 0 "$legacy$ending" '' -AcceptImeRisk -Pass -ExpectedOrder 'legacy'
}
foreach ($line in "$full`n", "$legacy`n") {
    [void](Test-StagedReply 'order reply on strict check' 0 $line '')
    Test-StagedReply 'order reply on self-check' 0 $line '' -AcceptImeRisk -Self
    [void](Test-StagedReply 'order nonzero exit' 1 $line '' -AcceptImeRisk)
    [void](Test-StagedReply 'order stderr' 0 $line 'HIDDEN_FIXTURE' -AcceptImeRisk)
    [void](Test-StagedReply 'order wrong stream' 0 '' $line -AcceptImeRisk)
}
foreach ($line in $jobOK, '', $legacy, " $legacy`n", "$full `r`n", "$legacy`n`n", "$full`n$legacy`n",
        "pmev_windows_orders_legacy_v1`n", "PMEV_WINDOWS_ORDERS_FULL_V2`n", "$legacy`nHIDDEN_FIXTURE") {
    [void](Test-StagedReply 'malformed order reply' 0 $line '' -AcceptImeRisk)
}
[void](Test-StagedReply 'strict IME error on order check' 1 '' $imeError -AcceptImeRisk)
[void](Test-StagedReply 'order blank stderr line' 0 "$full`n" "`n" -AcceptImeRisk)
[void](Test-StagedReply 'order exit type' '0' "$legacy`n" '' -AcceptImeRisk)
[void](Test-StagedReply 'order stdout type' 0 @("$full`n", "$legacy`n") '' -AcceptImeRisk)
[void](Test-StagedReply 'missing order stderr' 0 "$legacy`n" $null -AcceptImeRisk)
Test-StagedReply 'self-check read failed' 0 '' '' -AcceptImeRisk -Self -ReadFailed
[void](Test-StagedReply 'order read failed' 0 '' '' -AcceptImeRisk -ReadFailed)
Write-Output 'PASS Windows single-install order checks'

function New-StagedTestReader([string]$Text, [int]$Chunk, $Gate, [bool]$HoldEof) {
    $stream = [pscustomobject]@{
        Data = [IO.MemoryStream]::new([Text.Encoding]::UTF8.GetBytes($Text))
        Chunk = $Chunk
        Gate = $Gate
        HoldEof = $HoldEof
        SawEof = $false
    }
    Add-Member -InputObject $stream -MemberType ScriptMethod -Name ReadAsync -Value {
        param([byte[]]$Buffer, [int]$Offset, [int]$Count)
        $read = $this.Data.ReadAsync($Buffer, $Offset, [Math]::Min($Count, $this.Chunk))
        if ($read.Result -eq 0) {
            $this.SawEof = $true
            if ($this.HoldEof) { return [Threading.Tasks.TaskCompletionSource[int]]::new().Task }
        }
        # The first read only completes once the other pipe has a read in flight.
        $pair = $this.Gate
        if ($null -ne $pair) {
            $this.Gate = $null
            if ($null -eq $pair.First) {
                $pair.First = [Threading.Tasks.TaskCompletionSource[int]]::new()
                $pair.Size = $read.Result
                return $pair.First.Task
            }
            $pair.First.SetResult($pair.Size)
        }
        return $read
    }
    return [pscustomobject]@{ BaseStream = $stream }
}

function Test-StagedPipeRead([string]$OutText, [string]$ErrText, [string]$Fault = '', [int]$Chunk = 4096) {
    $gate = @{ First = $null }
    $fake = [pscustomobject]@{
        StandardOutput = New-StagedTestReader $OutText $Chunk $gate ($Fault -eq 'stdout')
        StandardError = New-StagedTestReader $ErrText $Chunk $gate ($Fault -eq 'stderr')
        HasExited = $Fault -ne 'exit'
        ExitCode = 17
    }
    $timeout = if ($Fault -in 'stdout', 'stderr', 'exit') { 100 } else { 3000 }
    $events = [Collections.Generic.List[object]]::new()
    $message = ''
    $watch = [Diagnostics.Stopwatch]::StartNew()
    try {
        Read-StagedCheckResult $fake $timeout *>&1 | ForEach-Object { $events.Add($_) }
    } catch {
        $message = $_.Exception.Message
    } finally {
        $fake.StandardOutput.BaseStream.Data.Dispose()
        $fake.StandardError.BaseStream.Data.Dispose()
    }
    if ($Fault) {
        if (-not $message -or $message -match 'FAKE' -or $events.Count) { throw "Unsafe result ($Fault)" }
        if ($Fault -ne 'limit' -and $watch.ElapsedMilliseconds -lt $timeout) { throw "Early failure ($Fault)" }
    } elseif ($message -or $events.Count -ne 1 -or $events[0].ExitCode -ne 17 -or
        $events[0].Stdout -cne $OutText -or $events[0].Stderr -cne $ErrText) {
        throw 'Incorrect staged check streams or exit code'
    }
    if ($Fault -ne 'limit' -and (-not $fake.StandardOutput.BaseStream.SawEof -or
        -not $fake.StandardError.BaseStream.SawEof)) { throw 'Missing EOF read' }
}

Test-StagedPipeRead '' ''
Test-StagedPipeRead "a$([char]0x6C34)`r`n" "b`n" -Chunk 2
Test-StagedPipeRead ('x' * 4096) ('y' * 4096)
Test-StagedPipeRead ('FAKE' + 'x' * 4093) 'FAKE' 'limit'
Test-StagedPipeRead 'FAKE' ('FAKE' + 'y' * 4093) 'limit'
foreach ($blocked in 'stdout', 'stderr', 'exit') {
    Test-StagedPipeRead 'FAKE-out' 'FAKE-err' $blocked
}
Write-Output 'PASS Windows bounded stream reads'
