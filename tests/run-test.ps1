$ErrorActionPreference = 'Continue'
$repoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $PSScriptRoot
try {
    & (Join-Path $repoRoot 'collectors\windows-collector.ps1') -OutputDir $PSScriptRoot 2>&1 | Out-File '.\collector-test.log' -Encoding utf8
} catch {
    $_ | Out-File '.\collector-test.log' -Encoding utf8 -Append
}
