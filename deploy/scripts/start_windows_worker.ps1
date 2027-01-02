#requires -Version 5.1
<#
.SYNOPSIS
    Run the offline Windows preflight in an ordinary, non-elevated terminal.
.DESCRIPTION
    Use a trusted worker and an existing local configuration for Lean 4.36.0.
    PMEV_WINDOWS_READY_V1 confirms the local check only. With -Start the
    worker repeats the check before connecting and stays in the foreground.
    Use the same Windows account that enrolled the worker. Keep the terminal
    open while working. Press Ctrl+C to stop.
.EXAMPLE
    .\start_windows_worker.ps1 -Worker 'D:\PMEV\pmev-worker.exe' -Config 'D:\PMEV\config.json'
.EXAMPLE
    .\start_windows_worker.ps1 -Worker 'D:\PMEV\pmev-worker.exe' -Config 'D:\PMEV\config.json' -Start
#>
[CmdletBinding(PositionalBinding = $false)]
param(
    [Parameter(Mandatory = $true)][string]$Worker,
    [Parameter(Mandatory = $true)][string]$Config,
    [switch]$Start
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function ConvertTo-PmevFilePath {
    param([string]$Path, [string]$Extension)

    # Reject UNC, device paths, streams and ambiguous segments before lookup.
    $Path = $Path.Replace('/', '\')
    if ($Path -cnotmatch '^[A-Za-z]:\\[^\p{Cc}:"<>|*?]+\z' -or
        [IO.Path]::GetExtension($Path) -ine $Extension) {
        throw 'Invalid path'
    }
    foreach ($part in $Path.Substring(3).Split('\')) {
        if (!$part -or $part -match '[. ]\z' -or
            $part -match '^(CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[0-9\u00b9\u00b2\u00b3]) *(?:\.|\z)') {
            throw 'Invalid component'
        }
    }
    return $Path
}

function Assert-PmevLocalFile {
    param([string]$Path)
    $root = $Path.Substring(0, 3)
    $drive = [IO.DriveInfo]::new($root)
    if ($drive.DriveType -notin @([IO.DriveType]::Fixed, [IO.DriveType]::Removable)) {
        throw 'Local drive required'
    }
    # Walk from the root so a junction cannot redirect a later lookup.
    $current = $root
    foreach ($part in $Path.Substring(3).Split('\')) {
        $current = [IO.Path]::Combine($current, $part)
        $attributes = [IO.File]::GetAttributes($current)
        if ($attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Link' }
    }
    if ($attributes -band [IO.FileAttributes]::Directory) { throw 'File required' }
}

function Assert-PmevIdentitySource {
    param([switch]$Start, [bool]$HasToken)
    if ($Start -and $HasToken) {
        throw 'This launcher requires an enrolled identity without PMEV_WORKER_TOKEN.'
    }
}

function New-PmevStartInfo {
    param([string]$Worker, [string]$Config, [switch]$Start)

    $exe = ConvertTo-PmevFilePath $Worker '.exe'
    $json = ConvertTo-PmevFilePath $Config '.json'
    Assert-PmevLocalFile $exe
    Assert-PmevLocalFile $json
    $command = if ($Start) { 'windows-start' } else { 'windows-start-check' }
    $info = [Diagnostics.ProcessStartInfo]::new()
    $info.UseShellExecute = $false
    $info.FileName = $exe
    $info.WorkingDirectory = [IO.Path]::GetDirectoryName($exe)
    # .NET Framework lacks ArgumentList. Quotes and trailing slashes were rejected.
    $info.Arguments = $command + ' --config "' + $json + '"'
    [void]$info.EnvironmentVariables.Remove('PMEV_WORKER_TOKEN')
    return $info
}

$child = $null
try {
    $failure = 'Use an ordinary, non-elevated Windows PowerShell or PowerShell 7 terminal.'
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw $failure }
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $principal = [Security.Principal.WindowsPrincipal]::new($identity)
        if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw $failure }
    } finally {
        $identity.Dispose()
    }
    $failure = 'For -Start use an enrolled identity in a shell without PMEV_WORKER_TOKEN.'
    Assert-PmevIdentitySource -Start:$Start -HasToken:(Test-Path -LiteralPath Env:PMEV_WORKER_TOKEN)
    $failure = 'Specify absolute local file paths with -Worker (.exe) and -Config (.json). Avoid links and mapped drives.'
    $info = New-PmevStartInfo -Worker $Worker -Config $Config -Start:$Start
    $failure = 'Could not run the worker in this terminal. Check the executable and account.'
    $child = [Diagnostics.Process]::Start($info)
    $child.WaitForExit()
    $code = $child.ExitCode
} catch {
    # Do not echo exceptions, arguments, environment values or configuration.
    [Console]::Error.WriteLine($failure)
    $code = 2
} finally {
    if ($null -ne $child) { $child.Dispose() }
}
exit $code
