#requires -Version 7.4
[CmdletBinding()]
param([Parameter(Mandatory, Position=0)][string]$OutFile)
$ErrorActionPreference = 'Stop'
if (!$IsWindows) {
    & bash "$PSScriptRoot/pmev-keygen.sh" $OutFile
    if ($LASTEXITCODE) { throw 'Bash key generation failed' }
    return
}
$path = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutFile)
$file = [IO.FileInfo]::new($path)
for ($dir = $file.Directory; $null -ne $dir; $dir = $dir.Parent) {
    if (!$dir.Exists -or ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        (Test-Path -LiteralPath (Join-Path $dir.FullName '.git'))) {
        throw 'Use an existing directory outside Git without junctions or links'
    }
}
if ($file.Exists -or $path.Substring(2).Contains(':')) { throw 'Invalid or existing output' }
$openssl = (Get-Command openssl.exe -CommandType Application | Select-Object -First 1).Source
$pem = (& $openssl genpkey -algorithm ED25519) -join [Environment]::NewLine
if ($LASTEXITCODE) { throw 'OpenSSL key generation failed' }
$public = ($pem | & $openssl pkey -pubout) -join [Environment]::NewLine
if ($LASTEXITCODE) { throw 'OpenSSL public key export failed' }

function Get-DerHex([string]$Text) {
    $data = $Text -replace '(?m)^-----[^\r\n]+-----', ''
    [Convert]::ToHexString([Convert]::FromBase64String($data)).ToLowerInvariant()
}
$priv = Get-DerHex $pem
$pub = Get-DerHex $public
if ($priv -notmatch '^302e020100300506032b657004220420[0-9a-f]{64}$' -or
    $pub -notmatch '^302a300506032b6570032100[0-9a-f]{64}$') {
    throw 'Unexpected Ed25519 DER encoding'
}

# Create with an owner-only DACL before writing any private bytes.
$acl = [Security.AccessControl.FileSecurity]::new()
$acl.SetAccessRuleProtection($true, $false)
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid, 'FullControl', 'Allow'))
$stream = [IO.FileSystemAclExtensions]::Create(
    $file, [IO.FileMode]::CreateNew, [Security.AccessControl.FileSystemRights]::Write,
    [IO.FileShare]::None, 4096, [IO.FileOptions]::None, $acl)
try {
    $bytes = [Text.Encoding]::ASCII.GetBytes(("pmev-release-key-v1" + [char]10 + $priv.Substring(32) + [char]10))
    $stream.Write($bytes, 0, $bytes.Length)
} finally {
    $stream.Dispose()
}
$pub.Substring(24)
