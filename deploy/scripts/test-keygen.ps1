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
    if ($IsWindows) {
        $acl = Get-Acl -LiteralPath $key
        $rules = $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
        $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
        if (!$acl.AreAccessRulesProtected -or $rules.Count -ne 1 -or
            $rules[0].IdentityReference.Value -ne $sid.Value -or
            $rules[0].AccessControlType -ne 'Allow') { throw 'Unexpected key permissions' }
    }

    # Reconstruct PKCS#8 from the saved seed, without putting it in argv.
    $der = [Convert]::FromHexString('302e020100300506032b657004220420' + $lines[1])
    $pem = @('-----BEGIN PRIVATE KEY-----', [Convert]::ToBase64String($der), '-----END PRIVATE KEY-----')
    $spki = @($pem | openssl pkey -pubout)
    if ($LASTEXITCODE -ne 0 -or $spki.Count -ne 3) { throw 'Public key export failed' }
    $actual = [Convert]::ToHexString([Convert]::FromBase64String($spki[1]))
    if ($actual -ne ('302a300506032b6570032100' + $pub)) { throw 'Key pair mismatch' }

    $repo = $dir.CreateSubdirectory('repo')
    $null = $repo.CreateSubdirectory('.git')
    $inside = Join-Path $repo.FullName 'forbidden.key'
    $failed = $false
    try { & $tool $inside } catch { $failed = $true }
    if (!$failed -or (Test-Path -LiteralPath $inside)) { throw 'Wrote inside a Git checkout' }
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
