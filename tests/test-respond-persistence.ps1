# test-respond-persistence.ps1 -- Safe isolated unit tests for response/respond.ps1
# Tests -WhatIf dry-run against examples/playbook-sample.yml and exercises Autoruns-parity
# persistence disable/removal functions ONLY against temporary HKCU keys and temp files.
# Never modifies live host persistence state.
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$respondScript = Join-Path $repoRoot 'response\respond.ps1'
$samplePlaybook = Join-Path $repoRoot 'examples\playbook-sample.yml'

$passed = 0
$failed = 0

function Assert-True {
    param([bool]$Condition, [string]$Message)
    if ($Condition) {
        Write-Host "  [PASS] $Message" -ForegroundColor Green
        $script:passed++
    } else {
        Write-Host "  [FAIL] $Message" -ForegroundColor Red
        $script:failed++
    }
}

$runId = [guid]::NewGuid().ToString('N').Substring(0, 8)
$tempRoot = Join-Path $env:TEMP "dt-respond-test-$runId"
$regRoot = "HKCU:\Software\DetectionToolsUnitTest-$runId"
$auditPath = Join-Path $tempRoot 'dryrun-audit.jsonl'

try {
    $null = New-Item -ItemType Directory -Path $tempRoot -Force

    Write-Host "`n=== 1. Playbook -WhatIf Dry-Run & Audit Log ===" -ForegroundColor Cyan
    & $respondScript -PlaybookPath $samplePlaybook -WhatIf -AuditLog $auditPath | Out-Null
    Assert-True (Test-Path -LiteralPath $auditPath) "Dry-run created JSONL audit log"
    $auditLines = @(Get-Content -LiteralPath $auditPath | ForEach-Object { $_ | ConvertFrom-Json })
    Assert-True ($auditLines.Count -ge 25) "Dry-run logged all sample playbook actions ($($auditLines.Count) entries)"
    $nonDry = @($auditLines | Where-Object { $_.status -ne 'dry-run' })
    Assert-True ($nonDry.Count -eq 0) "All audit entries have status=dry-run"
    $hasDisablePersist = @($auditLines | Where-Object { $_.action -eq 'disable-persistence' -and $_.detail -like '*type=registry-value*' }).Count -gt 0
    Assert-True $hasDisablePersist "WhatIf resolved disable-persistence type=registry-value"

    Write-Host "`n=== 2. Isolated Autoruns-Parity Persistence Unit Tests ===" -ForegroundColor Cyan
    . $respondScript

    # 2a. Registry value disable (moves to sibling \AutorunsDisabled)
    $runKey = Join-Path $regRoot 'Run'
    $null = New-Item -Path $runKey -Force
    Set-ItemProperty -LiteralPath $runKey -Name 'EvilEntry' -Value 'C:\temp\evil.exe' -Type String
    $res = Invoke-ActionDisablePersistence -Session $null -Target $runKey -Params @{ type = 'registry-value'; value_name = 'EvilEntry' }
    $origGone = $null -eq (Get-ItemProperty -LiteralPath $runKey -Name 'EvilEntry' -ErrorAction SilentlyContinue)
    $disabledVal = (Get-ItemProperty -LiteralPath (Join-Path $runKey 'AutorunsDisabled') -Name 'EvilEntry' -ErrorAction SilentlyContinue).EvilEntry
    Assert-True ($origGone -and $disabledVal -eq 'C:\temp\evil.exe' -and $res.preState.Data -eq 'C:\temp\evil.exe') "disable-persistence (registry-value) moved value to \AutorunsDisabled with preState"

    # 2b. Registry key disable & removal
    $bhoKey = Join-Path $regRoot 'BHO\{11111111-2222-3333-4444-555555555555}'
    $null = New-Item -Path $bhoKey -Force
    Set-ItemProperty -LiteralPath $bhoKey -Name '(Default)' -Value 'EvilBHO'
    $res = Invoke-ActionDisablePersistence -Session $null -Target $bhoKey -Params @{ type = 'registry-key' }
    $disabledBho = Join-Path $regRoot 'BHO\AutorunsDisabled\{11111111-2222-3333-4444-555555555555}'
    Assert-True ((-not (Test-Path -LiteralPath $bhoKey)) -and (Test-Path -LiteralPath $disabledBho)) "disable-persistence (registry-key) moved subkey to sibling \AutorunsDisabled"

    $resDel = Invoke-ActionRemovePersistence -Session $null -Target $disabledBho -Params @{ type = 'registry-key' }
    Assert-True ((-not (Test-Path -LiteralPath $disabledBho)) -and $resDel.type -eq 'key-deleted') "remove-persistence (registry-key) deleted subkey"

    # 2c. Delimited & MultiString registry token removal (Winlogon/LSA/AppInit parity)
    $wlKey = Join-Path $regRoot 'Winlogon'
    $null = New-Item -Path $wlKey -Force
    Set-ItemProperty -LiteralPath $wlKey -Name 'Userinit' -Value 'C:\Windows\system32\userinit.exe,C:\Temp\evil.exe' -Type String
    $resTok = Invoke-ActionRemovePersistence -Session $null -Target $wlKey -Params @{ type = 'registry-token'; value_name = 'Userinit'; token = 'C:\Temp\evil.exe'; delimiter = ',' }
    $newUserinit = (Get-ItemProperty -LiteralPath $wlKey -Name 'Userinit').Userinit
    Assert-True ($newUserinit -eq 'C:\Windows\system32\userinit.exe' -and $resTok.type -eq 'delimited-token-removed') "remove-persistence (registry-token) stripped evil token while preserving legitimate default"

    Set-ItemProperty -LiteralPath $wlKey -Name 'SecurityPackages' -Value ([string[]]@('kerberos', 'evilpkg', 'msv1_0')) -Type MultiString
    $resMulti = Invoke-ActionRemoveRegistryToken -Session $null -Target $wlKey -Params @{ value_name = 'SecurityPackages'; token = 'evilpkg' }
    $newPkgs = @((Get-ItemProperty -LiteralPath $wlKey -Name 'SecurityPackages').SecurityPackages)
    Assert-True (($newPkgs -join ',') -eq 'kerberos,msv1_0' -and $resMulti.type -eq 'multi-sz-token-removed') "remove-registry-token stripped entry from REG_MULTI_SZ"

    # 2d. Startup folder file disable (moves to AutorunsDisabled\) and removal
    $startupDir = Join-Path $tempRoot 'StartUp'
    $null = New-Item -ItemType Directory -Path $startupDir -Force
    $evilLnk = Join-Path $startupDir 'evil.lnk'
    Set-Content -LiteralPath $evilLnk -Value 'dummy shortcut content' -Encoding Ascii
    $resStart = Invoke-ActionDisablePersistence -Session $null -Target $evilLnk -Params @{ type = 'startup-file' }
    $disabledLnk = Join-Path $startupDir 'AutorunsDisabled\evil.lnk'
    Assert-True ((-not (Test-Path -LiteralPath $evilLnk)) -and (Test-Path -LiteralPath $disabledLnk) -and $resStart.preState.SHA256) "disable-persistence (startup-file) moved file to AutorunsDisabled\ with SHA256 preState"

    $resStartDel = Invoke-ActionRemovePersistence -Session $null -Target $disabledLnk -Params @{ type = 'startup-file' }
    Assert-True ((-not (Test-Path -LiteralPath $disabledLnk)) -and $resStartDel.type -eq 'startup-deleted') "remove-persistence (startup-file) deleted startup file"

    # 2e. Type inference
    Assert-True ((Resolve-PersistenceType -Target 'HKLM:\SOFTWARE\Run' -Params @{ value_name = 'X' }) -eq 'registry-value') "Resolve-PersistenceType infers registry-value"
    Assert-True ((Resolve-PersistenceType -Target '\Microsoft\EvilTask' -Params @{}) -eq 'scheduled-task') "Resolve-PersistenceType infers scheduled-task"
    Assert-True ((Resolve-PersistenceType -Target 'C:\Startup\a.lnk' -Params @{}) -eq 'startup-file') "Resolve-PersistenceType infers startup-file"

} finally {
    if (Test-Path -LiteralPath $regRoot) {
        Remove-Item -LiteralPath $regRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $tempRoot) {
        Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Write-Host "`n=== Results: $passed passed, $failed failed ===" -ForegroundColor $(if ($failed -eq 0) { 'Green' } else { 'Red' })
if ($failed -gt 0) { exit 1 }
exit 0
