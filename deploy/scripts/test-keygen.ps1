#requires -Version 7.4
$ErrorActionPreference = 'Stop'
$dir = [IO.Directory]::CreateTempSubdirectory()
try {
    $key = Join-Path $dir.FullName 'test key'
    $tool = Join-Path $PSScriptRoot 'pmev-keygen.ps1'
    $pub = & $tool $key
    $lines = [IO.File]::ReadAllLines($key)
    if ($pub -cnotmatch '^[0-9a-f]{64}$' -or $lines.Count -ne 2 -or
        $lines[0] -cne 'pmev-release-key-v1' -or $lines[1] -cnotmatch '^[0-9a-f]{64}$') {
        throw 'Invalid output'
    }
    if ($IsWindows -and !(Get-Acl -LiteralPath $key).AreAccessRulesProtected) {
        throw 'Unexpected ACL inheritance'
    }
    $failed = $false
    try { & $tool $key } catch { $failed = $true }
    if (!$failed -or [IO.File]::ReadAllLines($key)[1] -cne $lines[1]) { throw 'Overwrite' }
    if (Get-Command pmev-pack -ErrorAction SilentlyContinue) {
        if ((pmev-pack public $key) -cne $pub) { throw 'Public key mismatch' }
    }
    'OK'
} finally {
    $dir.Delete($true)
}
