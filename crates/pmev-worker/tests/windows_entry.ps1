#requires -Version 5.1
# Offline Windows checks. Parse the entry point, but never execute its main
# block, look up a candidate file, create a process or modify the environment.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$path = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../../../deploy/scripts/start_windows_worker.ps1'))
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw 'Invalid Windows entry script' }
$names = foreach ($param in $ast.ParamBlock.Parameters) { $param.Name.VariablePath.UserPath }
if (($names -join ',') -cne 'Worker,Config,Start') { throw 'Unexpected entry parameters' }
foreach ($name in 'ConvertTo-PmevFilePath', 'New-PmevStartInfo', 'Assert-PmevIdentitySource') {
    $definitions = @($ast.EndBlock.Statements | Where-Object {
        $_ -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -eq $name
    })
    if ($definitions.Count -ne 1) { throw "Missing unique function $name" }
    . ([scriptblock]::Create($definitions[0].Extent.Text))
}

Assert-PmevIdentitySource -HasToken:$true
Assert-PmevIdentitySource -Start -HasToken:$false
$blocked = $false
try { Assert-PmevIdentitySource -Start -HasToken:$true } catch { $blocked = $true }
if (!$blocked) { throw 'Refused to change identity source silently' }

foreach ($bad in @(
    'relative.json', 'C:relative.json', '\root.json', '\\example.invalid\share\cfg.json',
    '\\?\C:\cfg.json', '\\.\C:\cfg.json', 'C:\a\..\cfg.json', 'C:\a.\cfg.json',
    'C:\\cfg.json', 'C:\NUL.json', 'C:\cfg.json:stream.json', 'C:\*.json',
    'C:\file.json" --extra "x.json', "C:\x`n.json", 'C:\cfg.ps1'
)) {
    $rejected = $false
    try { [void](ConvertTo-PmevFilePath $bad '.json') } catch { $rejected = $true }
    if (!$rejected) { throw 'Unsafe path accepted' }
}

# Only the local disk inspection is stubbed. Use inert paths with spaces and
# shell metacharacters to verify argument boundaries in both PowerShell versions.
function Assert-PmevLocalFile([string]$Path) { [void]$seen.Add($Path) }
$worker = 'C:\Test folder\pmev-worker.exe'
$config = 'D:\PMEV\file & %TEMP% (1).json'
foreach ($command in 'windows-start-check', 'windows-start') {
    $seen = [Collections.Generic.List[string]]::new()
    $options = @{ Worker = $worker; Config = $config.Replace('\', '/') }
    if ($command -eq 'windows-start') { $options.Start = $true }
    $info = New-PmevStartInfo @options
    if (($seen -join '|') -cne "$worker|$config") { throw 'Missing local file checks' }
    if ($info.FileName -cne $worker -or $info.Arguments -cne ($command + ' --config "' + $config + '"')) {
        throw 'Unexpected worker command'
    }
    if ($info.UseShellExecute -or $info.CreateNoWindow -or $info.RedirectStandardOutput -or
        $info.RedirectStandardError -or $info.EnvironmentVariables.ContainsKey('PMEV_WORKER_TOKEN')) {
        throw 'Unexpected foreground process settings'
    }
}
Write-Output 'PASS Windows entry path syntax and command construction only'
