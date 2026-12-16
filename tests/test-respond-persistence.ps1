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
    Assert-True ($auditLines.Count -ge 35) "Dry-run logged all sample playbook actions ($($auditLines.Count) entries)"
    $nonDry = @($auditLines | Where-Object { $_.status -ne 'dry-run' })
    Assert-True ($nonDry.Count -eq 0) "All audit entries have status=dry-run"
    $validationErrors = @($auditLines | Where-Object { $_.detail -like 'WhatIf validation error*' })
    Assert-True ($validationErrors.Count -eq 0) "No WhatIf validation errors in sample playbook"
    $hasDisablePersist = @($auditLines | Where-Object { $_.action -eq 'disable-persistence' -and $_.detail -like '*type=registry-value*' }).Count -gt 0
    Assert-True $hasDisablePersist "WhatIf resolved disable-persistence type=registry-value"
    $hasEnablePersist = @($auditLines | Where-Object { $_.action -eq 'enable-persistence' -and $_.detail -like '*type=startup-approved*' }).Count -gt 0
    Assert-True $hasEnablePersist "WhatIf resolved enable-persistence type=startup-approved"
    $hasPackagedDry = @($auditLines | Where-Object { $_.action -eq 'disable-persistence' -and $_.detail -like '*type=packaged-app*' }).Count -gt 0
    Assert-True $hasPackagedDry "WhatIf resolved disable-persistence type=packaged-app"
    $hasWmiDry = @($auditLines | Where-Object { $_.action -eq 'disable-persistence' -and $_.detail -like '*type=wmi-subscription*' }).Count -gt 0
    Assert-True $hasWmiDry "WhatIf resolved disable-persistence type=wmi-subscription"
    $hasNtuserDry = @($auditLines | Where-Object { $_.action -eq 'disable-persistence' -and $_.detail -like '*ntuser=C:\Users\bob\NTUSER.DAT*' }).Count -gt 0
    Assert-True $hasNtuserDry "WhatIf validated NTUSER.DAT hive targeting without loading hive"

    Write-Host "`n=== 2. Isolated Autoruns-Parity Persistence Unit Tests ===" -ForegroundColor Cyan
    . $respondScript
    $ErrorActionPreference = 'Stop'

    # 2a. Registry value disable -> enable round-trip (including REG_EXPAND_SZ)
    $runKey = Join-Path $regRoot 'Run'
    $null = New-Item -Path $runKey -Force
    Set-ItemProperty -LiteralPath $runKey -Name 'EvilEntry' -Value '%TEMP%\evil.exe' -Type ExpandString
    $res = Invoke-ActionDisablePersistence -Session $null -Target $runKey -Params @{ type = 'registry-value'; value_name = 'EvilEntry' }
    $origGone = $null -eq (Get-ItemProperty -LiteralPath $runKey -Name 'EvilEntry' -ErrorAction SilentlyContinue)
    $disKeyObj = Get-Item -LiteralPath (Join-Path $runKey 'AutorunsDisabled') -ErrorAction SilentlyContinue
    $disabledVal = if ($disKeyObj) { $disKeyObj.GetValue('EvilEntry', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) } else { $null }
    Assert-True ($origGone -and $disabledVal -eq '%TEMP%\evil.exe' -and $res.preState.Data -eq '%TEMP%\evil.exe') "disable-persistence (registry-value) moved ExpandString to \AutorunsDisabled without expanding"

    $resEn = Invoke-ActionEnablePersistence -Session $null -Target $runKey -Params @{ type = 'registry-value'; value_name = 'EvilEntry' }
    $restKeyObj = Get-Item -LiteralPath $runKey -ErrorAction Stop
    $restoredVal = $restKeyObj.GetValue('EvilEntry', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    $restoredKind = $restKeyObj.GetValueKind('EvilEntry').ToString()
    $disCleaned = -not (Test-Path -LiteralPath (Join-Path $runKey 'AutorunsDisabled'))
    Assert-True ($restoredVal -eq '%TEMP%\evil.exe' -and $restoredKind -eq 'ExpandString' -and $disCleaned -and $resEn.type -eq 'value-enabled') "enable-persistence (registry-value) restored ExpandString and cleaned empty \AutorunsDisabled"

    # 2b. IFEO Debugger disable -> enable round-trip (isolated HKCU test key)
    $ifeoKey = Join-Path $regRoot 'IFEO\sethc.exe'
    $null = New-Item -Path $ifeoKey -Force
    Set-ItemProperty -LiteralPath $ifeoKey -Name 'Debugger' -Value 'C:\Windows\System32\cmd.exe' -Type String
    $null = Invoke-ActionDisablePersistence -Session $null -Target $ifeoKey -Params @{ type = 'ifeo-debugger' }
    $ifeoDisabled = ($null -eq (Get-ItemProperty -LiteralPath $ifeoKey -Name 'Debugger' -ErrorAction SilentlyContinue)) -and
                    ((Get-ItemProperty -LiteralPath (Join-Path $ifeoKey 'AutorunsDisabled') -Name 'Debugger').Debugger -eq 'C:\Windows\System32\cmd.exe')
    $null = Invoke-ActionEnablePersistence -Session $null -Target $ifeoKey -Params @{ type = 'ifeo-debugger' }
    $ifeoRestored = (Get-ItemProperty -LiteralPath $ifeoKey -Name 'Debugger').Debugger -eq 'C:\Windows\System32\cmd.exe'
    Assert-True ($ifeoDisabled -and $ifeoRestored) "disable-persistence -> enable-persistence (ifeo-debugger) round-tripped Debugger value"

    # 2c. Registry key disable -> enable round-trip & removal
    $bhoKey = Join-Path $regRoot 'BHO\{11111111-2222-3333-4444-555555555555}'
    $null = New-Item -Path $bhoKey -Force
    Set-ItemProperty -LiteralPath $bhoKey -Name '(Default)' -Value 'EvilBHO'
    $res = Invoke-ActionDisablePersistence -Session $null -Target $bhoKey -Params @{ type = 'registry-key' }
    $disabledBho = Join-Path $regRoot 'BHO\AutorunsDisabled\{11111111-2222-3333-4444-555555555555}'
    Assert-True ((-not (Test-Path -LiteralPath $bhoKey)) -and (Test-Path -LiteralPath $disabledBho)) "disable-persistence (registry-key) moved subkey to sibling \AutorunsDisabled"

    $resKeyEn = Invoke-ActionEnablePersistence -Session $null -Target $bhoKey -Params @{ type = 'registry-key' }
    $bhoBack = (Test-Path -LiteralPath $bhoKey) -and (-not (Test-Path -LiteralPath (Join-Path $regRoot 'BHO\AutorunsDisabled')))
    Assert-True ($bhoBack -and $resKeyEn.type -eq 'key-enabled') "enable-persistence (registry-key) restored subkey and cleaned empty \AutorunsDisabled"

    $resDel = Invoke-ActionRemovePersistence -Session $null -Target $bhoKey -Params @{ type = 'registry-key' }
    Assert-True ((-not (Test-Path -LiteralPath $bhoKey)) -and $resDel.type -eq 'key-deleted') "remove-persistence (registry-key) deleted subkey"

    # 2d. Delimited & MultiString registry token reversible disable -> enable round-trip & permanent removal
    $wlKey = Join-Path $regRoot 'Winlogon'
    $null = New-Item -Path $wlKey -Force
    Set-ItemProperty -LiteralPath $wlKey -Name 'Userinit' -Value 'C:\Windows\system32\userinit.exe,C:\Temp\evil.exe' -Type String
    $resTokDis = Invoke-ActionDisablePersistence -Session $null -Target $wlKey -Params @{ type = 'registry-token'; value_name = 'Userinit'; token = 'C:\Temp\evil.exe'; delimiter = ',' }
    $afterTokDis = (Get-ItemProperty -LiteralPath $wlKey -Name 'Userinit').Userinit
    $savedTok = @((Get-ItemProperty -LiteralPath (Join-Path $wlKey 'AutorunsDisabled') -Name 'Userinit').Userinit)
    Assert-True ($afterTokDis -eq 'C:\Windows\system32\userinit.exe' -and ($savedTok -contains 'C:\Temp\evil.exe') -and $resTokDis.type -eq 'delimited-token-disabled') "disable-persistence (registry-token) stripped delimited token and saved metadata in \AutorunsDisabled"

    $resTokEn = Invoke-ActionEnablePersistence -Session $null -Target $wlKey -Params @{ type = 'registry-token'; value_name = 'Userinit'; token = 'C:\Temp\evil.exe'; delimiter = ',' }
    $afterTokEn = (Get-ItemProperty -LiteralPath $wlKey -Name 'Userinit').Userinit
    Assert-True ($afterTokEn -eq 'C:\Windows\system32\userinit.exe,C:\Temp\evil.exe' -and $resTokEn.type -eq 'delimited-token-enabled') "enable-persistence (registry-token) restored delimited token without duplication"

    # Verify non-duplication when token already exists in active value
    $null = New-Item -Path (Join-Path $wlKey 'AutorunsDisabled') -Force
    Set-ItemProperty -LiteralPath (Join-Path $wlKey 'AutorunsDisabled') -Name 'Userinit' -Value ([string[]]@('C:\Temp\evil.exe')) -Type MultiString
    $null = Invoke-ActionEnablePersistence -Session $null -Target $wlKey -Params @{ type = 'registry-token'; value_name = 'Userinit'; token = 'C:\Temp\evil.exe'; delimiter = ',' }
    $afterNoDup = (Get-ItemProperty -LiteralPath $wlKey -Name 'Userinit').Userinit
    Assert-True ($afterNoDup -eq 'C:\Windows\system32\userinit.exe,C:\Temp\evil.exe') "enable-persistence (registry-token) did not duplicate existing token"

    $resTok = Invoke-ActionRemovePersistence -Session $null -Target $wlKey -Params @{ type = 'registry-token'; value_name = 'Userinit'; token = 'C:\Temp\evil.exe'; delimiter = ',' }
    $newUserinit = (Get-ItemProperty -LiteralPath $wlKey -Name 'Userinit').Userinit
    Assert-True ($newUserinit -eq 'C:\Windows\system32\userinit.exe' -and $resTok.type -eq 'delimited-token-removed') "remove-persistence (registry-token) permanently stripped evil token"

    Set-ItemProperty -LiteralPath $wlKey -Name 'SecurityPackages' -Value ([string[]]@('kerberos', 'evilpkg', 'msv1_0')) -Type MultiString
    $resMultiDis = Invoke-ActionDisablePersistence -Session $null -Target $wlKey -Params @{ type = 'registry-token'; value_name = 'SecurityPackages'; token = 'evilpkg' }
    $pkgsAfterDis = @((Get-ItemProperty -LiteralPath $wlKey -Name 'SecurityPackages').SecurityPackages)
    $resMultiEn = Invoke-ActionEnablePersistence -Session $null -Target $wlKey -Params @{ type = 'registry-token'; value_name = 'SecurityPackages'; token = 'evilpkg' }
    $pkgsAfterEn = @((Get-ItemProperty -LiteralPath $wlKey -Name 'SecurityPackages').SecurityPackages)
    Assert-True (($pkgsAfterDis -join ',') -eq 'kerberos,msv1_0' -and ($pkgsAfterEn -contains 'evilpkg') -and $pkgsAfterEn.Count -eq 3 -and $resMultiDis.type -eq 'multi-sz-token-disabled' -and $resMultiEn.type -eq 'multi-sz-token-enabled') "disable-persistence -> enable-persistence (registry-token) round-tripped REG_MULTI_SZ"

    $resMulti = Invoke-ActionRemoveRegistryToken -Session $null -Target $wlKey -Params @{ value_name = 'SecurityPackages'; token = 'evilpkg' }
    $newPkgs = @((Get-ItemProperty -LiteralPath $wlKey -Name 'SecurityPackages').SecurityPackages)
    Assert-True (($newPkgs -join ',') -eq 'kerberos,msv1_0' -and $resMulti.type -eq 'multi-sz-token-removed') "remove-registry-token stripped entry from REG_MULTI_SZ"

    # 2e. Startup folder file disable -> enable round-trip & removal
    $startupDir = Join-Path $tempRoot 'StartUp'
    $null = New-Item -ItemType Directory -Path $startupDir -Force
    $evilLnk = Join-Path $startupDir 'evil.lnk'
    Set-Content -LiteralPath $evilLnk -Value 'dummy shortcut content' -Encoding Ascii
    $resStart = Invoke-ActionDisablePersistence -Session $null -Target $evilLnk -Params @{ type = 'startup-file' }
    $disabledLnk = Join-Path $startupDir 'AutorunsDisabled\evil.lnk'
    Assert-True ((-not (Test-Path -LiteralPath $evilLnk)) -and (Test-Path -LiteralPath $disabledLnk) -and $resStart.preState.SHA256) "disable-persistence (startup-file) moved file to AutorunsDisabled\ with SHA256 preState"

    $resStartEn = Invoke-ActionEnablePersistence -Session $null -Target $evilLnk -Params @{ type = 'startup-file' }
    Assert-True ((Test-Path -LiteralPath $evilLnk) -and (-not (Test-Path -LiteralPath (Join-Path $startupDir 'AutorunsDisabled'))) -and $resStartEn.type -eq 'startup-enabled') "enable-persistence (startup-file) restored file and cleaned empty AutorunsDisabled\"

    $resStartDel = Invoke-ActionRemovePersistence -Session $null -Target $evilLnk -Params @{ type = 'startup-file' }
    Assert-True ((-not (Test-Path -LiteralPath $evilLnk)) -and $resStartDel.type -eq 'startup-deleted') "remove-persistence (startup-file) deleted startup file"

    # 2f. StartupApproved 12-byte binary disable -> enable -> remove round-trip
    $saKey = Join-Path $regRoot 'Explorer\StartupApproved\Run'
    $resSaDis = Invoke-ActionDisablePersistence -Session $null -Target $saKey -Params @{ type = 'startup-approved'; value_name = 'EvilApp' }
    $saDisBytes = [byte[]](Get-ItemProperty -LiteralPath $saKey -Name 'EvilApp').EvilApp
    $saFt = [BitConverter]::ToInt64($saDisBytes, 4)
    Assert-True ($saDisBytes.Length -eq 12 -and $saDisBytes[0] -eq 0x03 -and $saDisBytes[1] -eq 0x00 -and $saDisBytes[2] -eq 0x00 -and $saDisBytes[3] -eq 0x00 -and $saFt -gt 0 -and $resSaDis.type -eq 'startup-approved-disabled') "disable-persistence (startup-approved) wrote 12-byte 03 00 00 00 + UTC FILETIME"

    $resSaEn = Invoke-ActionEnablePersistence -Session $null -Target $saKey -Params @{ type = 'startup-approved'; value_name = 'EvilApp' }
    $saEnBytes = [byte[]](Get-ItemProperty -LiteralPath $saKey -Name 'EvilApp').EvilApp
    $saEnFt = [BitConverter]::ToInt64($saEnBytes, 4)
    Assert-True ($saEnBytes.Length -eq 12 -and $saEnBytes[0] -eq 0x02 -and $saEnFt -eq 0 -and $resSaEn.type -eq 'startup-approved-enabled') "enable-persistence (startup-approved) wrote 12-byte 02 00 00 00 + zeroed FILETIME"

    $resSaRem = Invoke-ActionRemovePersistence -Session $null -Target $saKey -Params @{ type = 'startup-approved'; value_name = 'EvilApp' }
    $saGone = $null -eq (Get-ItemProperty -LiteralPath $saKey -Name 'EvilApp' -ErrorAction SilentlyContinue)
    Assert-True ($saGone -and $resSaRem.type -eq 'startup-approved-removed') "remove-persistence (startup-approved) removed binary value"

    # 2g. Packaged App StartupTask (State DWORD) disable -> enable -> remove round-trip
    $pkgKey = Join-Path $regRoot 'AppModel\SystemAppData\Contoso.App_8wekyb3d8bbwe\ContosoTask'
    $null = New-Item -Path $pkgKey -Force
    Set-ItemProperty -LiteralPath $pkgKey -Name 'State' -Value 2 -Type DWord
    $resPkgDis = Invoke-ActionDisablePersistence -Session $null -Target $pkgKey -Params @{ type = 'packaged-app' }
    $pkgStateDis = (Get-ItemProperty -LiteralPath $pkgKey -Name 'State').State
    Assert-True ($pkgStateDis -eq 1 -and $resPkgDis.preState.State -eq 2 -and $resPkgDis.type -eq 'packaged-app-disabled') "disable-persistence (packaged-app) set StartupTask State=1 (DisabledByUser)"

    $resPkgEn = Invoke-ActionEnablePersistence -Session $null -Target $pkgKey -Params @{ type = 'packaged-app' }
    $pkgStateEn = (Get-ItemProperty -LiteralPath $pkgKey -Name 'State').State
    Assert-True ($pkgStateEn -eq 2 -and $resPkgEn.preState.State -eq 1 -and $resPkgEn.type -eq 'packaged-app-enabled') "enable-persistence (packaged-app) set StartupTask State=2 (Enabled)"

    $resPkgRem = Invoke-ActionRemovePersistence -Session $null -Target $pkgKey -Params @{ type = 'packaged-app' }
    $pkgGone = $null -eq (Get-ItemProperty -LiteralPath $pkgKey -Name 'State' -ErrorAction SilentlyContinue)
    Assert-True ($pkgGone -and $resPkgRem.type -eq 'packaged-app-state-removed') "remove-persistence (packaged-app) removed State DWORD"

    $expandedPkg = Resolve-PackagedAppTarget -Target 'Contoso.App_8wekyb3d8bbwe\ContosoTask' -Params @{}
    Assert-True ($expandedPkg -eq 'HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData\Contoso.App_8wekyb3d8bbwe\ContosoTask') "Resolve-PackagedAppTarget expanded <PFN>\<TaskId> shorthand"

    # 2h. Service Start-type preservation round-trip (isolated HKCU services root)
    $svcRoot = Join-Path $regRoot 'Services'
    $testSvcKey = Join-Path $svcRoot 'FakeEvilSvc'
    $null = New-Item -Path $testSvcKey -Force
    Set-ItemProperty -LiteralPath $testSvcKey -Name 'Start' -Value 2 -Type DWord
    Set-ItemProperty -LiteralPath $testSvcKey -Name 'ImagePath' -Value 'C:\Temp\fakesvc.exe' -Type String
    $resSvcDis = Invoke-ActionDisablePersistence -Session $null -Target 'FakeEvilSvc' -Params @{ type = 'service'; services_reg_root = $svcRoot }
    $svcDisProps = Get-ItemProperty -LiteralPath $testSvcKey
    Assert-True ($svcDisProps.Start -eq 4 -and $svcDisProps.AutorunsDisabled -eq 2 -and $resSvcDis.savedStart -eq 2) "disable-persistence (service) set Start=4 and saved original Start=2 in AutorunsDisabled"

    $resSvcEn = Invoke-ActionEnablePersistence -Session $null -Target 'FakeEvilSvc' -Params @{ type = 'service'; services_reg_root = $svcRoot }
    $svcEnProps = Get-ItemProperty -LiteralPath $testSvcKey
    $savedCleared = -not ($svcEnProps.PSObject.Properties.Name -contains 'AutorunsDisabled')
    Assert-True ($svcEnProps.Start -eq 2 -and $savedCleared -and $resSvcEn.restoredStart -eq 2) "enable-persistence (service) restored Start=2 from AutorunsDisabled and cleaned saved DWORD"

    $resSvcOverride = Invoke-ActionEnablePersistence -Session $null -Target 'FakeEvilSvc' -Params @{ type = 'service'; services_reg_root = $svcRoot; start_type = 'Manual' }
    $svcOvProps = Get-ItemProperty -LiteralPath $testSvcKey
    Assert-True ($svcOvProps.Start -eq 3 -and $resSvcOverride.restoredStart -eq 3) "enable-persistence (service) honored params.start_type=Manual override (Start=3)"

    # 2i. WMI binding serialization helper
    $mockBinding = [PSCustomObject]@{
        Filter                  = '__EventFilter.Name="EvilFilter"'
        Consumer                = 'CommandLineEventConsumer.Name="EvilConsumer"'
        DeliveryQoS             = 0
        MaintainSecurityContext = $false
        SlowDownProviders       = $false
    }
    $wmiRec = ConvertTo-WmiBindingRecord -Binding $mockBinding
    $wmiJson = ConvertTo-Json -InputObject @($wmiRec) -Depth 5
    $wmiParsed = @($wmiJson | ConvertFrom-Json)
    Assert-True ($wmiParsed.Count -eq 1 -and $wmiParsed[0].FilterClass -eq '__EventFilter' -and $wmiParsed[0].FilterName -eq 'EvilFilter' -and $wmiParsed[0].ConsumerClass -eq 'CommandLineEventConsumer' -and $wmiParsed[0].ConsumerName -eq 'EvilConsumer') "ConvertTo-WmiBindingRecord serialized and round-tripped WMI binding JSON"

    # 2j. NTUSER.DAT path resolution & HKCU -> HKU mount translation
    Assert-True ((Resolve-NtuserPath -Params @{ ntuser_path = 'C:\Users\alice\NTUSER.DAT' }) -eq 'C:\Users\alice\NTUSER.DAT') "Resolve-NtuserPath honored explicit ntuser_path"
    Assert-True ((Resolve-NtuserPath -Params @{ user_profile = 'C:\Users\bob' }) -eq 'C:\Users\bob\NTUSER.DAT') "Resolve-NtuserPath appended NTUSER.DAT to profile dir"
    Assert-True ((Resolve-NtuserPath -Params @{ user_profile = 'charlie' }) -eq 'C:\Users\charlie\NTUSER.DAT') "Resolve-NtuserPath resolved bare username to C:\Users\<name>\NTUSER.DAT"
    $translated = Resolve-NtuserRegistryPath -RegPath 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -MountName 'IR_Temp_1234'
    Assert-True ($translated -eq 'Registry::HKEY_USERS\IR_Temp_1234\SOFTWARE\Microsoft\Windows\CurrentVersion\Run') "Resolve-NtuserRegistryPath translated HKCU path to mounted HKU path"
    $rejectedHklm = $false
    try { $null = Resolve-NtuserRegistryPath -RegPath 'HKLM:\SOFTWARE\Run' -MountName 'IR_Temp_1234' } catch { $rejectedHklm = $true }
    Assert-True $rejectedHklm "Resolve-NtuserRegistryPath rejected non-HKCU path"

    # 2k. Type inference
    Assert-True ((Resolve-PersistenceType -Target 'HKLM:\SOFTWARE\Run' -Params @{ value_name = 'X' }) -eq 'registry-value') "Resolve-PersistenceType infers registry-value"
    Assert-True ((Resolve-PersistenceType -Target 'HKLM:\SOFTWARE\Run' -Params @{ value_name = 'X'; token = 'Y' }) -eq 'registry-token') "Resolve-PersistenceType infers registry-token"
    Assert-True ((Resolve-PersistenceType -Target 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run' -Params @{ value_name = 'App' }) -eq 'startup-approved') "Resolve-PersistenceType infers startup-approved"
    Assert-True ((Resolve-PersistenceType -Target 'HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData\Pkg\Task' -Params @{}) -eq 'packaged-app') "Resolve-PersistenceType infers packaged-app"
    Assert-True ((Resolve-PersistenceType -Target 'Pkg\Task' -Params @{ type = 'startup-task' }) -eq 'packaged-app') "Resolve-PersistenceType normalizes startup-task alias to packaged-app"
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
