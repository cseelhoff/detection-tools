$ErrorActionPreference = 'Continue'
Set-Location $PSScriptRoot
try {
    & '.\windows-collector.ps1' -OutputDir $PSScriptRoot 2>&1 | Out-File '.\collector-test.log' -Encoding utf8
} catch {
    $_ | Out-File '.\collector-test.log' -Encoding utf8 -Append
}
