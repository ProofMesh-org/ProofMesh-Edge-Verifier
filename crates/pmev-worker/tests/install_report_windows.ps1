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
foreach ($name in 'Write-WorkerReport', 'Fail', 'Assert-WorkerFileTarget', 'Set-WorkerStartup') {
    $definitions = @($ast.EndBlock.Statements | Where-Object {
        $_ -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -eq $name
    })
    if ($definitions.Count -ne 1) { throw "没有找到唯一的 $name 函数" }
    . ([scriptblock]::Create($definitions[0].Extent.Text))
}

function Test-Report {
    param([string]$Case, [string[]]$Required, [string[]]$Excluded)
    $Purge = $Case -eq 'purge'
    $Uninstall = $Case -eq 'uninstall'
    $failed = $Case -in @('partial', 'location')
    $report = @{
        Done = @()
        ProgramWritten = $true
        Failure = '配置步骤中断'
        Startup = 'task'
        IsolationPending = $Case -eq 'isolation'
        LeanMissing = $Case -eq 'lean'
    }
    if ($Case -eq 'manual' -or $Case -eq 'logon') { $report.Startup = $Case }
    if ($Case -eq 'location') {
        $report.ProgramWritten = $false
        $report.Failure = '程序位置待确认。暂时不要启动，请核对实际位置和已有自启动设置。'
    } elseif (-not ($Uninstall -or $Purge)) { $report.Done = @('程序已写入。') }
    $text = (Write-WorkerReport -Failed:$failed 6>&1) -join [Environment]::NewLine
    foreach ($word in $Required) {
        if (-not $text.Contains($word)) { throw "$Case 缺少提示 $word" }
    }
    foreach ($word in $Excluded) {
        if ($text.Contains($word)) { throw "$Case 不应提示 $word" }
    }
}

$help = '& "$env:LOCALAPPDATA\pmev-worker\bin\pmev-worker.exe" help'
$noStart = @('Start-ScheduledTask', '.exe" start')
$noRun = $noStart + @('diagnose', 'enroll')
Test-Report 'task' @($help, '列出 diagnose', 'Start-ScheduledTask', '中心授权', '待确认', '私密终端', 'Ctrl+Z') @('.exe" start')
Test-Report 'logon' @($help, '避免重复启动') $noStart
Test-Report 'manual' @($help, '.exe" start') @('Start-ScheduledTask')
Test-Report 'lean' @($help, '待确认') $noStart
Test-Report 'isolation' @($help, '隔离条件待确认') $noStart
Test-Report 'location' @('安装未完成', '暂时不要启动') ($noRun + @('程序已写入', '安装结果'))
Test-Report 'partial' @('安装未完成', '程序已写入', '配置步骤中断', '已有的计划任务和登录启动项') ($noRun + @('安装结果', '已回滚'))
Test-Report 'uninstall' @('普通卸载', '保留', '中心授权', '待确认') ($noRun + '彻底清理')
Test-Report 'purge' @('彻底清理', '整个安装目录', '中心授权', '待确认') ($noRun + '普通卸载')
Write-Output 'PASS 9 Windows report cases'

function Test-Startup {
    param([string]$Program, [string]$Config, [bool]$Requested, [bool]$ShouldFail)
    # 使用替身检查登记前的最后一道判断，不访问文件系统、计划任务或注册表。
    $files = @{ binary = $Program; settings = $Config }
    $report = @{ Done = @(); Failure = ''; Startup = ''; Calls = 0 }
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
        if (-not $report.Failure.Contains('位置待确认')) { throw }
        $blocked = $true
        $Purge = $false
        $Uninstall = $false
        $report.ProgramWritten = $true
        $report.IsolationPending = $false
        $text = (Write-WorkerReport -Failed 6>&1) -join [Environment]::NewLine
        if (-not $text.Contains('暂时不要启动') -or -not $text.Contains('安装未完成')) {
            throw '位置异常未明确报告安装失败'
        }
        foreach ($word in $noRun + @('binary', 'settings', '已注册计划任务', '已设置登录启动项')) {
            if ($text.Contains($word)) { throw "拦截后不应提示 $word" }
        }
    }
    if ($blocked -ne $ShouldFail -or $report.Calls -ne [int]($Requested -and -not $ShouldFail)) {
        throw "自启动判断错误 ($Program, $Config, $Requested)"
    }
    if (-not $Requested -and $report.Startup -ne 'manual') { throw '手动启动状态错误' }
}

Test-Startup 'file' 'file' $true $false
Test-Startup 'file' 'file' $false $false
foreach ($kind in 'directory', 'link', 'missing') {
    Test-Startup $kind 'file' $true $true
    Test-Startup 'file' $kind $true $true
}
Write-Output 'PASS 8 Windows startup cases'
