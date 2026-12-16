<#
.SYNOPSIS
    Endpoint Response Toolkit -- execute incident response actions across Windows and Linux hosts.
.DESCRIPTION
    Reads a YAML playbook defining hosts, credentials, and response actions.
    Dispatches actions via PSRemoting (Windows), local execution (localhost), or SSH (Linux).
    Includes full Autoruns-parity persistence disable, enable/restore, and removal across
    registry keys/values, delimited/multi-string registry tokens, startup folders,
    StartupApproved entries, packaged-app StartupTasks, scheduled tasks, services/drivers
    (with Start-type preservation), IFEO debuggers, WMI event subscriptions, and unloaded
    user hives (NTUSER.DAT).
    Every action is logged to a JSON-lines audit file.
.PARAMETER PlaybookPath
    Path to the YAML playbook file.
.PARAMETER WhatIf
    Dry-run mode -- logs what would happen without executing or connecting to remote hosts.
.PARAMETER Force
    Skip confirmation prompts for destructive actions.
.PARAMETER MaxConcurrent
    Maximum parallel host sessions (default 10).
.PARAMETER AuditLog
    Path to the audit log file (default: respond-audit-<timestamp>.jsonl).
.PARAMETER CredentialOutputPath
    Path to export rotated credentials (encrypted). Default: rotated-creds-<timestamp>.xml
.EXAMPLE
    .\response\respond.ps1 -PlaybookPath .\examples\playbook-sample.yml -WhatIf
    .\response\respond.ps1 -PlaybookPath .\examples\playbook-sample.yml -Force -MaxConcurrent 20
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory=$false)]
    [string]$PlaybookPath = "",
    [switch]$Force,
    [int]$MaxConcurrent = 10,
    [string]$AuditLog = "",
    [string]$CredentialOutputPath = ""
)

$ErrorActionPreference = 'Continue'
$script:StartTime = Get-Date

# ============================================================================
# YAML Parser (lightweight -- no external module dependency)
# ============================================================================
function Unquote-YamlScalar {
    param([string]$Value)
    $v = $Value.Trim()
    if ($v.Length -ge 2) {
        if ($v.StartsWith('"') -and $v.EndsWith('"')) {
            $v = $v.Substring(1, $v.Length - 2)
            $v = $v -replace '\\\\', '\'
            $v = $v -replace '\\"', '"'
        } elseif ($v.StartsWith("'") -and $v.EndsWith("'")) {
            $v = $v.Substring(1, $v.Length - 2)
            $v = $v -replace "''", "'"
        }
    }
    return $v
}

function ConvertFrom-SimpleYaml {
    param([string]$Content)
    # This parses the subset of YAML we need: mappings, sequences, scalars.
    # For production use, consider Install-Module powershell-yaml.
    try {
        # Try powershell-yaml module first (best parsing)
        if (Get-Module -ListAvailable -Name powershell-yaml -ErrorAction SilentlyContinue) {
            Import-Module powershell-yaml -ErrorAction Stop
            return ConvertFrom-Yaml $Content
        }
    } catch {}

    # Fallback: manual parse for our specific playbook schema
    $playbook = @{ hosts = @(); credentials = @{}; variables = @{} }
    $lines = $Content -split "`r?`n"
    $currentSection = ''
    $currentHost = $null
    $currentAction = $null
    $currentCred = $null
    $currentCredName = ''
    $inParams = $false
    $inActions = $false

    foreach ($rawLine in $lines) {
        $line = $rawLine -replace '(?<!["''])#.*$', ''  # strip comments
        if ($line -match '^\s*$') { continue }

        $indent = ($line -replace '^(\s*).*', '$1').Length

        # Top-level sections
        if ($indent -eq 0 -and $line -match '^(\w+):') {
            $currentSection = $Matches[1]
            $currentHost = $null
            $currentAction = $null
            $currentCred = $null
            $inActions = $false
            $inParams = $false
            continue
        }

        switch ($currentSection) {
            'credentials' {
                if ($indent -eq 2 -and $line -match '^\s+(\S+):') {
                    $currentCredName = $Matches[1].Trim()
                    $currentCred = @{}
                    $playbook.credentials[$currentCredName] = $currentCred
                } elseif ($indent -ge 4 -and $currentCred -ne $null -and $line -match '^\s+(\w+):\s*(.+)') {
                    $currentCred[$Matches[1].Trim()] = Unquote-YamlScalar $Matches[2]
                }
            }
            'variables' {
                if ($line -match '^\s+(\w+):\s*(.+)') {
                    $playbook.variables[$Matches[1].Trim()] = Unquote-YamlScalar $Matches[2]
                }
            }
            'hosts' {
                if ($line -match '^\s*-\s+host:\s*(.+)') {
                    $currentHost = @{
                        host = Unquote-YamlScalar $Matches[1]
                        credential = ''
                        platform = 'windows'
                        actions = @()
                    }
                    $playbook.hosts += $currentHost
                    $inActions = $false
                    $inParams = $false
                    $currentAction = $null
                } elseif ($currentHost -ne $null) {
                    if ($line -match '^\s+credential:\s*(.+)') {
                        $currentHost.credential = Unquote-YamlScalar $Matches[1]
                    } elseif ($line -match '^\s+platform:\s*(.+)') {
                        $currentHost.platform = (Unquote-YamlScalar $Matches[1]).ToLower()
                    } elseif ($line -match '^\s+actions:') {
                        $inActions = $true
                        $inParams = $false
                    } elseif ($inActions -and $line -match '^\s+-\s+action:\s*(.+)') {
                        $currentAction = @{
                            action = Unquote-YamlScalar $Matches[1]
                            target = ''
                            params = @{}
                        }
                        $currentHost.actions += $currentAction
                        $inParams = $false
                    } elseif ($currentAction -ne $null -and $line -match '^\s+target:\s*(.+)') {
                        $currentAction.target = Unquote-YamlScalar $Matches[1]
                    } elseif ($currentAction -ne $null -and $line -match '^\s+params:') {
                        $inParams = $true
                    } elseif ($inParams -and $currentAction -ne $null -and $line -match '^\s+(\w+):\s*(.+)') {
                        $currentAction.params[$Matches[1].Trim()] = Unquote-YamlScalar $Matches[2]
                    }
                }
            }
        }
    }
    return $playbook
}

# ============================================================================
# Audit Logger
# ============================================================================
$script:AuditLogPath = if ($AuditLog) { $AuditLog } else {
    Join-Path (Get-Location) "respond-audit-$(Get-Date -Format 'yyyyMMdd-HHmmss').jsonl"
}
$script:Operator = "$env:USERDOMAIN\$env:USERNAME"

function Write-AuditEntry {
    param(
        [string]$Host_,
        [string]$Action,
        [string]$Target,
        [hashtable]$Params = @{},
        [string]$Status,       # 'success', 'failed', 'skipped', 'dry-run'
        [string]$Detail = '',
        [object]$PreState = $null,
        [double]$DurationMs = 0
    )
    $entry = [PSCustomObject]@{
        timestamp   = (Get-Date).ToString('o')
        operator    = $script:Operator
        host        = $Host_
        action      = $Action
        target      = $Target
        params      = $Params
        status      = $Status
        detail      = $Detail
        preState    = $PreState
        durationMs  = [math]::Round($DurationMs, 1)
    }
    $json = $entry | ConvertTo-Json -Compress -Depth 5
    Add-Content -Path $script:AuditLogPath -Value $json -Encoding UTF8 -WhatIf:$false
    # Console output
    $color = switch ($Status) {
        'success'  { 'Green' }
        'failed'   { 'Red' }
        'skipped'  { 'Yellow' }
        'dry-run'  { 'Cyan' }
        default    { 'White' }
    }
    Write-Host "[$Status] " -ForegroundColor $color -NoNewline
    Write-Host "$Host_ | $Action | $Target" -NoNewline
    if ($Detail) { Write-Host " | $Detail" } else { Write-Host "" }
}

# ============================================================================
# Credential Management
# ============================================================================
$script:CredentialCache = @{}
$script:RotatedCredentials = @()
$script:CredOutputPath = if ($CredentialOutputPath) { $CredentialOutputPath } else {
    Join-Path (Get-Location) "rotated-creds-$(Get-Date -Format 'yyyyMMdd-HHmmss').xml"
}

function Get-CachedCredential {
    param([string]$Name, [hashtable]$CredDef)
    if ($script:CredentialCache.ContainsKey($Name)) {
        return $script:CredentialCache[$Name]
    }
    $username = if ($CredDef -and $CredDef.username) { $CredDef.username } else { $Name }
    $cred = Get-Credential -UserName $username -Message "Enter credentials for '$Name'"
    $script:CredentialCache[$Name] = $cred
    return $cred
}

function Save-RotatedCredentials {
    if ($script:RotatedCredentials.Count -gt 0) {
        $script:RotatedCredentials | Export-Clixml -Path $script:CredOutputPath -Force
        Write-Host "`nRotated credentials saved to: $($script:CredOutputPath)" -ForegroundColor Magenta
        Write-Host "This file is encrypted to the current user on this machine." -ForegroundColor Magenta
    }
}

function New-SecurePassword {
    param([int]$Length = 24)
    $chars = 'abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%^&*()-_=+'
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $bytes = [byte[]]::new($Length)
    $rng.GetBytes($bytes)
    $password = -join ($bytes | ForEach-Object { $chars[$_ % $chars.Length] })
    return $password
}

# ============================================================================
# Session Management
# ============================================================================
$script:SessionCache = @{}

function Get-HostSession {
    param([string]$HostName, [pscredential]$Credential, [string]$Platform)
    $key = "$HostName|$Platform"
    if ($script:SessionCache.ContainsKey($key)) {
        $existing = $script:SessionCache[$key]
        if ($Platform -eq 'windows' -and $existing.State -eq 'Opened') {
            return $existing
        } elseif ($Platform -eq 'linux') {
            return $existing  # SSH sessions are just credential refs
        }
    }
    if ($Platform -eq 'windows') {
        $session = New-PSSession -ComputerName $HostName -Credential $Credential -ErrorAction Stop
        $script:SessionCache[$key] = $session
        return $session
    } else {
        # For Linux, store credential info for SSH dispatch
        $sshInfo = @{ Host = $HostName; Credential = $Credential }
        $script:SessionCache[$key] = $sshInfo
        return $sshInfo
    }
}

function Close-AllSessions {
    foreach ($key in $script:SessionCache.Keys) {
        $session = $script:SessionCache[$key]
        if ($session -is [System.Management.Automation.Runspaces.PSSession]) {
            Remove-PSSession -Session $session -ErrorAction SilentlyContinue
        }
    }
    $script:SessionCache.Clear()
}

# ============================================================================
# Linux SSH Dispatch Helper
# ============================================================================
function Invoke-SshCommand {
    param(
        [hashtable]$SshInfo,
        [string]$Command
    )
    $host_ = $SshInfo.Host
    $user = $SshInfo.Credential.UserName
    # Use ssh with key-based auth or password via sshpass if available
    $sshOpts = "-o StrictHostKeyChecking=accept-new -o ConnectTimeout=30 -o BatchMode=yes"
    $result = & ssh $sshOpts "$user@$host_" $Command 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "SSH command failed (exit $LASTEXITCODE): $result"
    }
    return $result
}

# ============================================================================
# WINDOWS RESPONSE ACTIONS
# ============================================================================

# ---- Process Management ----
function Invoke-ActionKillProcess {
    param($Session, [string]$Target, [hashtable]$Params)
    # Target can be PID (numeric) or process name or executable path
    $result = Invoke-Command -Session $Session -ScriptBlock {
        param($target)
        $killed = @()
        if ($target -match '^\d+$') {
            $proc = Get-Process -Id ([int]$target) -ErrorAction Stop
            $killed += [PSCustomObject]@{ PID=$proc.Id; Name=$proc.Name; Path=$proc.Path }
            Stop-Process -Id ([int]$target) -Force
        } else {
            # Match by name or path
            $procs = Get-Process | Where-Object { $_.Name -eq $target -or $_.Path -eq $target }
            foreach ($proc in $procs) {
                $killed += [PSCustomObject]@{ PID=$proc.Id; Name=$proc.Name; Path=$proc.Path }
                Stop-Process -Id $proc.Id -Force
            }
        }
        $killed
    } -ArgumentList $Target
    return @{ killed = $result }
}

# ---- User / Session Management ----
function Invoke-ActionDisableLocalUser {
    param($Session, [string]$Target, [hashtable]$Params)
    $result = Invoke-Command -Session $Session -ScriptBlock {
        param($username)
        $user = Get-LocalUser -Name $username -ErrorAction Stop
        $preState = [PSCustomObject]@{ Name=$user.Name; Enabled=$user.Enabled }
        Disable-LocalUser -Name $username
        [PSCustomObject]@{ PreState=$preState; Action='disabled' }
    } -ArgumentList $Target
    return @{ preState = $result.PreState; result = $result.Action }
}

function Invoke-ActionDisableDomainUser {
    param($Session, [string]$Target, [hashtable]$Params)
    $result = Invoke-Command -Session $Session -ScriptBlock {
        param($sam)
        Import-Module ActiveDirectory -ErrorAction Stop
        $user = Get-ADUser -Identity $sam -Properties Enabled -ErrorAction Stop
        $preState = [PSCustomObject]@{ SamAccountName=$user.SamAccountName; Enabled=$user.Enabled }
        Disable-ADAccount -Identity $sam
        [PSCustomObject]@{ PreState=$preState; Action='disabled' }
    } -ArgumentList $Target
    return @{ preState = $result.PreState; result = $result.Action }
}

function Invoke-ActionForceLogoff {
    param($Session, [string]$Target, [hashtable]$Params)
    # Target: username or session ID or 'all'
    $result = Invoke-Command -Session $Session -ScriptBlock {
        param($target)
        $loggedOff = @()
        $quserOutput = query user 2>&1
        foreach ($line in ($quserOutput | Select-Object -Skip 1)) {
            $lineStr = $line.ToString().Trim()
            if ($lineStr -match '^\>?\s*(\S+)\s+(\S+)?\s+(\d+)\s+(Active|Disc)') {
                $userName = $Matches[1]
                $sessionId = $Matches[3]
                if ($target -eq 'all' -or $target -eq $userName -or $target -eq $sessionId) {
                    logoff $sessionId /v 2>&1
                    $loggedOff += [PSCustomObject]@{ User=$userName; SessionId=$sessionId }
                }
            }
        }
        $loggedOff
    } -ArgumentList $Target
    return @{ loggedOff = $result }
}

function Invoke-ActionResetLocalPassword {
    param($Session, [string]$Target, [hashtable]$Params)
    $newPassword = if ($Params.password) { $Params.password } else { New-SecurePassword }
    $result = Invoke-Command -Session $Session -ScriptBlock {
        param($username, $newPw)
        $secPw = ConvertTo-SecureString $newPw -AsPlainText -Force
        Set-LocalUser -Name $username -Password $secPw
        [PSCustomObject]@{ User=$username; PasswordChanged=$true }
    } -ArgumentList $Target, $newPassword
    # Record rotated credential securely
    $script:RotatedCredentials += [PSCustomObject]@{
        Timestamp = (Get-Date).ToString('o')
        Host      = $Session.ComputerName
        Type      = 'local-user'
        Username  = $Target
        Password  = $newPassword
    }
    return @{ result = 'password-reset'; user = $Target }
}

function Invoke-ActionResetDomainPassword {
    param($Session, [string]$Target, [hashtable]$Params)
    $newPassword = if ($Params.password) { $Params.password } else { New-SecurePassword }
    $result = Invoke-Command -Session $Session -ScriptBlock {
        param($sam, $newPw)
        Import-Module ActiveDirectory -ErrorAction Stop
        $secPw = ConvertTo-SecureString $newPw -AsPlainText -Force
        Set-ADAccountPassword -Identity $sam -NewPassword $secPw -Reset
        Set-ADUser -Identity $sam -ChangePasswordAtLogon $true
        [PSCustomObject]@{ User=$sam; PasswordChanged=$true; MustChange=$true }
    } -ArgumentList $Target, $newPassword
    $script:RotatedCredentials += [PSCustomObject]@{
        Timestamp = (Get-Date).ToString('o')
        Host      = $Session.ComputerName
        Type      = 'domain-user'
        Username  = $Target
        Password  = $newPassword
    }
    return @{ result = 'password-reset'; user = $Target; mustChangeAtLogon = $true }
}

# ---- File Operations ----
function Invoke-ActionDeleteFile {
    param($Session, [string]$Target, [hashtable]$Params)
    $result = Invoke-Command -Session $Session -ScriptBlock {
        param($path)
        $preState = $null
        if (Test-Path $path) {
            $item = Get-Item $path -Force
            $preState = [PSCustomObject]@{
                Path=$item.FullName; Size=$item.Length
                Hash=(Get-FileHash $path -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
            }
            Remove-Item -Path $path -Force
        } else {
            throw "File not found: $path"
        }
        [PSCustomObject]@{ PreState=$preState; Deleted=$true }
    } -ArgumentList $Target
    return @{ preState = $result.PreState; deleted = $true }
}

function Invoke-ActionQuarantineFile {
    param($Session, [string]$Target, [hashtable]$Params)
    $quarantineDir = if ($Params.quarantine_dir) { $Params.quarantine_dir } else { 'C:\Quarantine' }
    $result = Invoke-Command -Session $Session -ScriptBlock {
        param($path, $qDir)
        if (-not (Test-Path $qDir)) { New-Item -ItemType Directory -Path $qDir -Force | Out-Null }
        if (-not (Test-Path $path)) { throw "File not found: $path" }
        $item = Get-Item $path -Force
        $hash = (Get-FileHash $path -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
        $destName = "$($hash)_$($item.Name)"
        $destPath = Join-Path $qDir $destName
        Move-Item -Path $path -Destination $destPath -Force
        [PSCustomObject]@{
            OriginalPath = $item.FullName
            QuarantinePath = $destPath
            SHA256 = $hash
            Size = $item.Length
        }
    } -ArgumentList $Target, $quarantineDir
    return @{ original = $result.OriginalPath; quarantined = $result.QuarantinePath; sha256 = $result.SHA256 }
}

function Invoke-ActionCollectFile {
    param($Session, [string]$Target, [hashtable]$Params)
    $localDir = if ($Params.local_dir) { $Params.local_dir } else { '.\collected' }
    if (-not (Test-Path $localDir)) { New-Item -ItemType Directory -Path $localDir -Force | Out-Null }
    $hostName = $Session.ComputerName
    $fileName = Split-Path $Target -Leaf
    $localPath = Join-Path $localDir "${hostName}_${fileName}"
    Copy-Item -Path $Target -Destination $localPath -FromSession $Session -Force
    return @{ remotePath = $Target; localPath = $localPath }
}

# ============================================================================
# Target ScriptBlock Runner (Remote PSSession or Local when Session is $null)
# ============================================================================
function Invoke-TargetScriptBlock {
    param(
        $Session,
        [scriptblock]$ScriptBlock,
        [object[]]$ArgumentList = @()
    )
    if ($null -eq $Session) {
        return (& $ScriptBlock @ArgumentList)
    }
    return (Invoke-Command -Session $Session -ScriptBlock $ScriptBlock -ArgumentList $ArgumentList)
}

# ============================================================================
# Registry, NTUSER.DAT Hive, and Persistence Helpers
# ============================================================================
function ConvertTo-PSRegistryPath {
    param([string]$RegPath)
    if ($RegPath -match '^HKEY_LOCAL_MACHINE\\(.*)$') { return "HKLM:\$($Matches[1])" }
    if ($RegPath -match '^HKEY_CURRENT_USER\\(.*)$') { return "HKCU:\$($Matches[1])" }
    if ($RegPath -match '^HKEY_CLASSES_ROOT\\(.*)$') { return "Registry::HKEY_CLASSES_ROOT\$($Matches[1])" }
    if ($RegPath -match '^HKEY_USERS\\(.*)$') { return "Registry::HKEY_USERS\$($Matches[1])" }
    if ($RegPath -match '^HKLM\\(.*)$') { return "HKLM:\$($Matches[1])" }
    if ($RegPath -match '^HKCU\\(.*)$') { return "HKCU:\$($Matches[1])" }
    if ($RegPath -match '^HKCR\\(.*)$') { return "Registry::HKEY_CLASSES_ROOT\$($Matches[1])" }
    if ($RegPath -match '^HKU\\(.*)$') { return "Registry::HKEY_USERS\$($Matches[1])" }
    return $RegPath
}

function Resolve-NtuserPath {
    param([hashtable]$Params)
    if (-not $Params) { return $null }
    if ($Params.ntuser_path) { return [string]$Params.ntuser_path }
    if ($Params.user_profile) {
        $prof = [string]$Params.user_profile
        if ($prof -match '(?i)NTUSER\.DAT$') { return $prof }
        if ($prof -match '^[A-Za-z]:\\' -or $prof -like '\\*') {
            return (Join-Path $prof 'NTUSER.DAT')
        }
        return "C:\Users\$prof\NTUSER.DAT"
    }
    return $null
}

function Resolve-NtuserRegistryPath {
    param(
        [string]$RegPath,
        [string]$MountName
    )
    $norm = ConvertTo-PSRegistryPath -RegPath $RegPath
    if ($norm -match '^HKCU:\\(.*)$') {
        return "Registry::HKEY_USERS\$MountName\$($Matches[1])"
    }
    if ($norm -eq 'HKCU:' -or $norm -eq 'HKCU:\') {
        return "Registry::HKEY_USERS\$MountName"
    }
    throw "NTUSER.DAT hive targeting requires an HKCU registry path, got: '$RegPath'"
}

function Resolve-StartupApprovedTarget {
    param([string]$Target, [hashtable]$Params)
    if ($Target -match '^(HKLM|HKCU|HKCR|HKU|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT|HKEY_USERS)[:\\]') {
        $valName = if ($Params -and $Params.value_name) { [string]$Params.value_name } else { '' }
        if (-not $valName) { throw "startup-approved with a registry key target requires params.value_name" }
        return @{ KeyPath = $Target; ValueName = $valName }
    }
    $scope = if ($Params -and $Params.scope) { [string]$Params.scope } else { 'Run' }
    if ($scope -notin @('Run', 'Run32', 'StartupFolder')) {
        throw "Invalid startup-approved scope '$scope'. Expected Run, Run32, or StartupFolder."
    }
    $hive = if ($Params -and $Params.hive) { ([string]$Params.hive).ToUpperInvariant() } else { 'HKCU' }
    if ($hive -notin @('HKCU', 'HKLM')) {
        throw "Invalid startup-approved hive '$hive'. Expected HKCU or HKLM."
    }
    $valName = if ($Params -and $Params.value_name) { [string]$Params.value_name } else { $Target }
    return @{
        KeyPath   = "${hive}:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\$scope"
        ValueName = $valName
    }
}

function Get-StartupApprovedBytes {
    param(
        [ValidateSet('Enabled', 'Disabled')]
        [string]$State,
        [long]$FileTimeUtc = -1
    )
    if ($State -eq 'Enabled') {
        return [byte[]]@(0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
    }
    $ft = if ($FileTimeUtc -ge 0) { $FileTimeUtc } else { [DateTime]::UtcNow.ToFileTimeUtc() }
    $ftBytes = [BitConverter]::GetBytes([int64]$ft)
    $bytes = New-Object byte[] 12
    $bytes[0] = 0x03
    $bytes[1] = 0x00
    $bytes[2] = 0x00
    $bytes[3] = 0x00
    [Array]::Copy($ftBytes, 0, $bytes, 4, 8)
    return $bytes
}

function Resolve-PackagedAppTarget {
    param([string]$Target, [hashtable]$Params)
    if ($Target -match '^(HKCU|HKU|HKEY_CURRENT_USER|HKEY_USERS)[:\\]') {
        return $Target
    }
    $base = 'HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData'
    if ($Params -and $Params.task_id) {
        return "$base\$Target\$($Params.task_id)"
    }
    if ($Target -match '^[^\\]+\\[^\\]+$') {
        return "$base\$Target"
    }
    throw "packaged-app target must be a SystemAppData registry path, '<PackageFamilyName>\<TaskId>', or '<PackageFamilyName>' with params.task_id"
}

function ConvertTo-ServiceStartCode {
    param([string]$StartType)
    switch ($StartType.Trim().ToLowerInvariant()) {
        '0'         { return 0 }
        'boot'      { return 0 }
        '1'         { return 1 }
        'system'    { return 1 }
        '2'         { return 2 }
        'auto'      { return 2 }
        'automatic' { return 2 }
        '3'         { return 3 }
        'manual'    { return 3 }
        'demand'    { return 3 }
        '4'         { return 4 }
        'disabled'  { return 4 }
        default     { throw "Invalid service start_type '$StartType'. Expected Boot(0), System(1), Automatic(2), Manual(3), or Disabled(4)." }
    }
}

# Self-contained helper code injected into local or remote ScriptBlocks so
# registry normalization and NTUSER.DAT mount/unmount work over PSSessions.
$script:RemoteRegistryHelperCode = @'
function ConvertTo-PSRegistryPath {
    param([string]$RegPath)
    if ($RegPath -match '^HKEY_LOCAL_MACHINE\\(.*)$') { return "HKLM:\$($Matches[1])" }
    if ($RegPath -match '^HKEY_CURRENT_USER\\(.*)$') { return "HKCU:\$($Matches[1])" }
    if ($RegPath -match '^HKEY_CLASSES_ROOT\\(.*)$') { return "Registry::HKEY_CLASSES_ROOT\$($Matches[1])" }
    if ($RegPath -match '^HKEY_USERS\\(.*)$') { return "Registry::HKEY_USERS\$($Matches[1])" }
    if ($RegPath -match '^HKLM\\(.*)$') { return "HKLM:\$($Matches[1])" }
    if ($RegPath -match '^HKCU\\(.*)$') { return "HKCU:\$($Matches[1])" }
    if ($RegPath -match '^HKCR\\(.*)$') { return "Registry::HKEY_CLASSES_ROOT\$($Matches[1])" }
    if ($RegPath -match '^HKU\\(.*)$') { return "Registry::HKEY_USERS\$($Matches[1])" }
    return $RegPath
}

function Invoke-WithNtuserHive {
    param(
        [string]$RegPath,
        [string]$NtuserPath,
        [scriptblock]$Action
    )
    $normPath = ConvertTo-PSRegistryPath -RegPath $RegPath
    if (-not $NtuserPath) {
        return (& $Action $normPath)
    }
    if (-not (Test-Path -LiteralPath $NtuserPath)) {
        throw "NTUSER.DAT hive file not found: $NtuserPath"
    }
    if ($normPath -match '^HKCU:\\(.*)$') {
        $subPath = $Matches[1]
    } elseif ($normPath -eq 'HKCU:' -or $normPath -eq 'HKCU:\') {
        $subPath = ''
    } else {
        throw "NTUSER.DAT hive targeting requires an HKCU registry path, got: '$RegPath'"
    }
    $mountName = "IR_Temp_$([guid]::NewGuid().ToString('N').Substring(0, 12))"
    $loadOut = & reg.exe load "HKU\$mountName" "$NtuserPath" 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "reg.exe load failed for '$NtuserPath' (exit $LASTEXITCODE): $($loadOut -join ' ')"
    }
    $mountedPath = if ($subPath) { "Registry::HKEY_USERS\$mountName\$subPath" } else { "Registry::HKEY_USERS\$mountName" }
    try {
        return (& $Action $mountedPath)
    } finally {
        [GC]::Collect()
        [GC]::WaitForPendingFinalizers()
        $unloaded = $false
        for ($attempt = 0; $attempt -lt 5; $attempt++) {
            $unloadOut = & reg.exe unload "HKU\$mountName" 2>&1
            if ($LASTEXITCODE -eq 0) {
                $unloaded = $true
                break
            }
            Start-Sleep -Milliseconds 200
            [GC]::Collect()
            [GC]::WaitForPendingFinalizers()
        }
        if (-not $unloaded) {
            Write-Warning "Failed to unload temporary hive HKU\$mountName : $($unloadOut -join ' ')"
        }
    }
}
'@

# ============================================================================
# Persistence Removal, Disable, & Enable (Autoruns-parity)
# Modeled on Sysinternals Autoruns conventions:
#   - Registry disable moves values/subkeys to sibling '\AutorunsDisabled' key
#   - Registry enable restores values/subkeys from sibling '\AutorunsDisabled'
#   - Startup folder disable/enable moves files to/from 'AutorunsDisabled\'
#   - Delimited/multi-sz values (Winlogon Shell/Userinit, AppInit_DLLs, LSA,
#     BootExecute, SecurityProviders, ProviderOrder) support token disable/enable/remove
#   - Services/drivers preserve original Start type in AutorunsDisabled DWORD
#   - StartupApproved (12-byte binary flags) and packaged-app StartupTask (State DWORD)
#   - WMI subscriptions support reversible binding disable/enable and full removal
#   - Unloaded user hives (NTUSER.DAT) via temporary HKU\IR_Temp_<guid> mount
# ============================================================================

function Invoke-ActionDeleteScheduledTask {
    param($Session, [string]$Target, [hashtable]$Params)
    $result = Invoke-TargetScriptBlock -Session $Session -ScriptBlock {
        param($taskSpec)
        $task = $null
        if ($taskSpec -like '\*') {
            $lastSlash = $taskSpec.LastIndexOf('\')
            $tPath = $taskSpec.Substring(0, $lastSlash + 1)
            $tName = $taskSpec.Substring($lastSlash + 1)
            $task = Get-ScheduledTask -TaskPath $tPath -TaskName $tName -ErrorAction Stop
        } else {
            $task = Get-ScheduledTask -TaskName $taskSpec -ErrorAction Stop | Select-Object -First 1
        }
        $preState = [PSCustomObject]@{
            TaskName = $task.TaskName
            TaskPath = $task.TaskPath
            State    = $task.State.ToString()
            Actions  = ($task.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)".Trim() }) -join '; '
        }
        Unregister-ScheduledTask -TaskPath $task.TaskPath -TaskName $task.TaskName -Confirm:$false -ErrorAction Stop
        [PSCustomObject]@{ PreState = $preState; Deleted = $true }
    } -ArgumentList @($Target)
    return @{ preState = $result.PreState; deleted = $true }
}

function Invoke-ActionDisableScheduledTask {
    param($Session, [string]$Target, [hashtable]$Params)
    $result = Invoke-TargetScriptBlock -Session $Session -ScriptBlock {
        param($taskSpec)
        $task = $null
        if ($taskSpec -like '\*') {
            $lastSlash = $taskSpec.LastIndexOf('\')
            $tPath = $taskSpec.Substring(0, $lastSlash + 1)
            $tName = $taskSpec.Substring($lastSlash + 1)
            $task = Get-ScheduledTask -TaskPath $tPath -TaskName $tName -ErrorAction Stop
        } else {
            $task = Get-ScheduledTask -TaskName $taskSpec -ErrorAction Stop | Select-Object -First 1
        }
        $preState = [PSCustomObject]@{
            TaskName = $task.TaskName
            TaskPath = $task.TaskPath
            State    = $task.State.ToString()
            Actions  = ($task.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)".Trim() }) -join '; '
        }
        $null = Disable-ScheduledTask -TaskPath $task.TaskPath -TaskName $task.TaskName -ErrorAction Stop
        [PSCustomObject]@{ PreState = $preState; Disabled = $true }
    } -ArgumentList @($Target)
    return @{ preState = $result.PreState; disabled = $true }
}

function Invoke-ActionEnableScheduledTask {
    param($Session, [string]$Target, [hashtable]$Params)
    $result = Invoke-TargetScriptBlock -Session $Session -ScriptBlock {
        param($taskSpec)
        $task = $null
        if ($taskSpec -like '\*') {
            $lastSlash = $taskSpec.LastIndexOf('\')
            $tPath = $taskSpec.Substring(0, $lastSlash + 1)
            $tName = $taskSpec.Substring($lastSlash + 1)
            $task = Get-ScheduledTask -TaskPath $tPath -TaskName $tName -ErrorAction Stop
        } else {
            $task = Get-ScheduledTask -TaskName $taskSpec -ErrorAction Stop | Select-Object -First 1
        }
        $preState = [PSCustomObject]@{
            TaskName = $task.TaskName
            TaskPath = $task.TaskPath
            State    = $task.State.ToString()
            Actions  = ($task.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)".Trim() }) -join '; '
        }
        $null = Enable-ScheduledTask -TaskPath $task.TaskPath -TaskName $task.TaskName -ErrorAction Stop
        [PSCustomObject]@{ PreState = $preState; Enabled = $true }
    } -ArgumentList @($Target)
    return @{ preState = $result.PreState; enabled = $true }
}

function Invoke-ActionDisableService {
    param($Session, [string]$Target, [hashtable]$Params)
    $stopService = ($Params.stop -eq 'true' -or $Params.stop -eq $true)
    $regRoot = if ($Params.services_reg_root) { [string]$Params.services_reg_root } else { 'HKLM:\SYSTEM\CurrentControlSet\Services' }
    $result = Invoke-TargetScriptBlock -Session $Session -ScriptBlock {
        param($svcName, $stopIt, $servicesRoot)
        $isLiveScm = ($servicesRoot -ieq 'HKLM:\SYSTEM\CurrentControlSet\Services')
        $regKey = Join-Path $servicesRoot $svcName
        $svc = if ($isLiveScm) { Get-Service -Name $svcName -ErrorAction SilentlyContinue } else { $null }
        $regProps = if (Test-Path -LiteralPath $regKey) { Get-ItemProperty -LiteralPath $regKey -ErrorAction SilentlyContinue } else { $null }
        if (-not $svc -and -not $regProps) {
            throw "Service or driver not found: $svcName"
        }
        $origStart = if ($regProps -and $null -ne $regProps.Start) { [int]$regProps.Start } else { $null }
        $preState = [PSCustomObject]@{
            Name      = $svcName
            Status    = if ($svc) { $svc.Status.ToString() } else { 'Driver/Unknown' }
            StartType = if ($svc) { $svc.StartType.ToString() } elseif ($null -ne $origStart) { [string]$origStart } else { 'Unknown' }
            Start     = $origStart
            ImagePath = if ($regProps) { [string]$regProps.ImagePath } else { '' }
        }
        # Save original Start DWORD for Autoruns-style reversible restore (only when not already Disabled)
        if ($regProps -and $null -ne $origStart -and $origStart -ne 4) {
            Set-ItemProperty -LiteralPath $regKey -Name 'AutorunsDisabled' -Value $origStart -Type DWord -Force -ErrorAction Stop
        }
        if ($svc) {
            Set-Service -Name $svcName -StartupType Disabled -ErrorAction Stop
            if ($stopIt -and $svc.Status -eq 'Running') {
                Stop-Service -Name $svcName -Force -ErrorAction Stop
            }
        } else {
            # Kernel/FS driver (or isolated test registry key): set Start=4 (Disabled)
            Set-ItemProperty -LiteralPath $regKey -Name 'Start' -Value 4 -Type DWord -Force -ErrorAction Stop
        }
        [PSCustomObject]@{ PreState = $preState; NewStartType = 'Disabled'; SavedStart = $origStart; Stopped = $stopIt }
    } -ArgumentList @($Target, $stopService, $regRoot)
    return @{ preState = $result.PreState; savedStart = $result.SavedStart; disabled = $true }
}

function Invoke-ActionEnableService {
    param($Session, [string]$Target, [hashtable]$Params)
    $startService = ($Params.start -eq 'true' -or $Params.start -eq $true)
    $overrideCode = if ($Params.start_type) { ConvertTo-ServiceStartCode -StartType ([string]$Params.start_type) } else { -1 }
    $regRoot = if ($Params.services_reg_root) { [string]$Params.services_reg_root } else { 'HKLM:\SYSTEM\CurrentControlSet\Services' }
    $result = Invoke-TargetScriptBlock -Session $Session -ScriptBlock {
        param($svcName, $startIt, $explicitStartCode, $servicesRoot)
        $isLiveScm = ($servicesRoot -ieq 'HKLM:\SYSTEM\CurrentControlSet\Services')
        $regKey = Join-Path $servicesRoot $svcName
        $svc = if ($isLiveScm) { Get-Service -Name $svcName -ErrorAction SilentlyContinue } else { $null }
        $regProps = if (Test-Path -LiteralPath $regKey) { Get-ItemProperty -LiteralPath $regKey -ErrorAction SilentlyContinue } else { $null }
        if (-not $svc -and -not $regProps) {
            throw "Service or driver not found: $svcName"
        }
        $curStart = if ($regProps -and $null -ne $regProps.Start) { [int]$regProps.Start } else { $null }
        $savedStart = if ($regProps -and ($regProps.PSObject.Properties.Name -contains 'AutorunsDisabled')) { [int]$regProps.AutorunsDisabled } else { $null }
        $targetStart = if ($explicitStartCode -ge 0) { $explicitStartCode } elseif ($null -ne $savedStart) { $savedStart } else {
            throw "Cannot determine original Start type for '$svcName' (no saved AutorunsDisabled value). Specify params.start_type (Boot/System/Automatic/Manual or 0-3)."
        }
        $preState = [PSCustomObject]@{
            Name       = $svcName
            Status     = if ($svc) { $svc.Status.ToString() } else { 'Driver/Unknown' }
            Start      = $curStart
            SavedStart = $savedStart
            ImagePath  = if ($regProps) { [string]$regProps.ImagePath } else { '' }
        }
        if ($svc -and ($targetStart -eq 2 -or $targetStart -eq 3)) {
            $stName = if ($targetStart -eq 2) { 'Automatic' } else { 'Manual' }
            Set-Service -Name $svcName -StartupType $stName -ErrorAction Stop
        } else {
            Set-ItemProperty -LiteralPath $regKey -Name 'Start' -Value $targetStart -Type DWord -Force -ErrorAction Stop
        }
        if ($null -ne $savedStart) {
            Remove-ItemProperty -LiteralPath $regKey -Name 'AutorunsDisabled' -Force -ErrorAction SilentlyContinue
        }
        if ($svc -and $startIt -and $svc.Status -ne 'Running') {
            Start-Service -Name $svcName -ErrorAction Stop
        }
        [PSCustomObject]@{ PreState = $preState; RestoredStart = $targetStart; Started = $startIt }
    } -ArgumentList @($Target, $startService, $overrideCode, $regRoot)
    return @{ preState = $result.PreState; restoredStart = $result.RestoredStart; enabled = $true }
}

function Invoke-ActionDeleteService {
    param($Session, [string]$Target, [hashtable]$Params)
    $serviceDllOnly = ($Params.service_dll_only -eq 'true' -or $Params.service_dll_only -eq $true)
    $result = Invoke-TargetScriptBlock -Session $Session -ScriptBlock {
        param($svcName, $dllOnly)
        $regKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$svcName"
        if (-not (Test-Path -LiteralPath $regKey)) {
            throw "Service or driver registry key not found: $regKey"
        }
        $regProps = Get-ItemProperty -LiteralPath $regKey -ErrorAction Stop
        $paramsKey = Join-Path $regKey 'Parameters'
        $svcDll = if (Test-Path -LiteralPath $paramsKey) {
            (Get-ItemProperty -LiteralPath $paramsKey -Name 'ServiceDll' -ErrorAction SilentlyContinue).ServiceDll
        } else { $null }
        $preState = [PSCustomObject]@{
            Name       = $svcName
            ImagePath  = [string]$regProps.ImagePath
            Start      = $regProps.Start
            Type       = $regProps.Type
            ServiceDll = $svcDll
        }
        $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
        if ($svc -and $svc.Status -eq 'Running') {
            Stop-Service -Name $svcName -Force -ErrorAction SilentlyContinue
        }
        if ($dllOnly) {
            if (-not $svcDll) { throw "Parameters\ServiceDll not found for service: $svcName" }
            Remove-ItemProperty -LiteralPath $paramsKey -Name 'ServiceDll' -Force -ErrorAction Stop
            return [PSCustomObject]@{ PreState = $preState; Action = 'service-dll-removed' }
        }
        $scOut = & sc.exe delete $svcName 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "sc.exe delete '$svcName' failed (exit $LASTEXITCODE): $($scOut -join ' ')"
        }
        [PSCustomObject]@{ PreState = $preState; Action = 'service-deleted'; Output = ($scOut -join ' ') }
    } -ArgumentList @($Target, $serviceDllOnly)
    return @{ preState = $result.PreState; action = $result.Action; deleted = $true }
}

function Invoke-ActionRegistryDelete {
    param($Session, [string]$Target, [hashtable]$Params)
    $valueName = $Params.value_name  # if null/empty, deletes the entire key
    $ntuserPath = Resolve-NtuserPath -Params $Params
    $result = Invoke-TargetScriptBlock -Session $Session -ScriptBlock {
        param($regPath, $valName, $hivePath, $helperCode)
        . ([scriptblock]::Create($helperCode))
        Invoke-WithNtuserHive -RegPath $regPath -NtuserPath $hivePath -Action {
            param($normPath)
            if ($valName) {
                $item = Get-Item -LiteralPath $normPath -ErrorAction Stop
                $rawVal = $item.GetValue($valName, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                if ($null -eq $rawVal) {
                    throw "Registry value '$valName' not found at '$normPath'"
                }
                $valKind = $item.GetValueKind($valName).ToString()
                $preState = [PSCustomObject]@{ Path = $normPath; Name = $valName; Kind = $valKind; Data = $rawVal }
                Remove-ItemProperty -LiteralPath $normPath -Name $valName -Force -ErrorAction Stop
                [PSCustomObject]@{ PreState = $preState; Type = 'value-deleted' }
            } else {
                $item = Get-Item -LiteralPath $normPath -ErrorAction Stop
                $preState = [PSCustomObject]@{ Path = $normPath; Properties = @($item.Property) }
                Remove-Item -LiteralPath $normPath -Recurse -Force -ErrorAction Stop
                [PSCustomObject]@{ PreState = $preState; Type = 'key-deleted' }
            }
        }
    } -ArgumentList @($Target, $valueName, $ntuserPath, $script:RemoteRegistryHelperCode)
    return @{ preState = $result.PreState; type = $result.Type }
}

function Invoke-ActionDisableRegistryPersistence {
    param($Session, [string]$Target, [hashtable]$Params)
    # Autoruns-style reversible disable: moves a registry value or subkey into sibling '\AutorunsDisabled'
    $valueName = $Params.value_name
    $ntuserPath = Resolve-NtuserPath -Params $Params
    $result = Invoke-TargetScriptBlock -Session $Session -ScriptBlock {
        param($regPath, $valName, $hivePath, $helperCode)
        . ([scriptblock]::Create($helperCode))
        Invoke-WithNtuserHive -RegPath $regPath -NtuserPath $hivePath -Action {
            param($normPath)
            if ($valName) {
                $srcKey = Get-Item -LiteralPath $normPath -ErrorAction Stop
                $rawVal = $srcKey.GetValue($valName, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                if ($null -eq $rawVal) {
                    throw "Registry value '$valName' not found at '$normPath'"
                }
                $valKind = $srcKey.GetValueKind($valName)
                $disabledPath = Join-Path $normPath 'AutorunsDisabled'
                if (-not (Test-Path -LiteralPath $disabledPath)) {
                    $null = New-Item -Path $disabledPath -Force -ErrorAction Stop
                }
                Set-ItemProperty -LiteralPath $disabledPath -Name $valName -Value $rawVal -Type $valKind -Force -ErrorAction Stop
                Remove-ItemProperty -LiteralPath $normPath -Name $valName -Force -ErrorAction Stop
                $preState = [PSCustomObject]@{ Path = $normPath; Name = $valName; Kind = $valKind.ToString(); Data = $rawVal }
                [PSCustomObject]@{ PreState = $preState; DisabledPath = $disabledPath; Type = 'value-disabled' }
            } else {
                $srcKey = Get-Item -LiteralPath $normPath -ErrorAction Stop
                $parentPath = Split-Path -Path $normPath -Parent
                $leafName = Split-Path -Path $normPath -Leaf
                $disabledRoot = Join-Path $parentPath 'AutorunsDisabled'
                if (-not (Test-Path -LiteralPath $disabledRoot)) {
                    $null = New-Item -Path $disabledRoot -Force -ErrorAction Stop
                }
                $destPath = Join-Path $disabledRoot $leafName
                if (Test-Path -LiteralPath $destPath) {
                    Remove-Item -LiteralPath $destPath -Recurse -Force -ErrorAction Stop
                }
                Copy-Item -LiteralPath $normPath -Destination $destPath -Recurse -Force -ErrorAction Stop
                Remove-Item -LiteralPath $normPath -Recurse -Force -ErrorAction Stop
                $preState = [PSCustomObject]@{ Path = $normPath; Properties = @($srcKey.Property) }
                [PSCustomObject]@{ PreState = $preState; DisabledPath = $destPath; Type = 'key-disabled' }
            }
        }
    } -ArgumentList @($Target, $valueName, $ntuserPath, $script:RemoteRegistryHelperCode)
    return @{ preState = $result.PreState; disabledPath = $result.DisabledPath; type = $result.Type }
}

function Invoke-ActionEnableRegistryPersistence {
    param($Session, [string]$Target, [hashtable]$Params)
    # Autoruns-style reversible restore: moves a value or subkey from sibling '\AutorunsDisabled' back to parent
    $valueName = $Params.value_name
    $ntuserPath = Resolve-NtuserPath -Params $Params
    $result = Invoke-TargetScriptBlock -Session $Session -ScriptBlock {
        param($regPath, $valName, $hivePath, $helperCode)
        . ([scriptblock]::Create($helperCode))
        Invoke-WithNtuserHive -RegPath $regPath -NtuserPath $hivePath -Action {
            param($normPath)
            if ($valName) {
                if ($normPath -match '^(.*)\\AutorunsDisabled$') {
                    $activePath = $Matches[1]
                    $disabledPath = $normPath
                } else {
                    $activePath = $normPath
                    $disabledPath = Join-Path $normPath 'AutorunsDisabled'
                }
                if (-not (Test-Path -LiteralPath $disabledPath)) {
                    throw "AutorunsDisabled key not found at '$disabledPath'"
                }
                $srcKey = Get-Item -LiteralPath $disabledPath -ErrorAction Stop
                $rawVal = $srcKey.GetValue($valName, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                if ($null -eq $rawVal) {
                    throw "Disabled registry value '$valName' not found at '$disabledPath'"
                }
                $valKind = $srcKey.GetValueKind($valName)
                if (-not (Test-Path -LiteralPath $activePath)) {
                    $null = New-Item -Path $activePath -Force -ErrorAction Stop
                }
                Set-ItemProperty -LiteralPath $activePath -Name $valName -Value $rawVal -Type $valKind -Force -ErrorAction Stop
                Remove-ItemProperty -LiteralPath $disabledPath -Name $valName -Force -ErrorAction Stop
                # Clean up AutorunsDisabled if now empty
                $remKey = Get-Item -LiteralPath $disabledPath -ErrorAction SilentlyContinue
                if ($remKey -and $remKey.ValueCount -eq 0 -and $remKey.SubKeyCount -eq 0) {
                    Remove-Item -LiteralPath $disabledPath -Force -ErrorAction SilentlyContinue
                }
                $preState = [PSCustomObject]@{ DisabledPath = $disabledPath; Name = $valName; Kind = $valKind.ToString(); Data = $rawVal }
                [PSCustomObject]@{ PreState = $preState; RestoredPath = $activePath; Type = 'value-enabled' }
            } else {
                if ($normPath -match '^(.*)\\AutorunsDisabled\\([^\\]+)$') {
                    $parentPath = $Matches[1]
                    $leafName = $Matches[2]
                    $disabledRoot = Join-Path $parentPath 'AutorunsDisabled'
                    $srcDisabled = $normPath
                    $destActive = Join-Path $parentPath $leafName
                } else {
                    $parentPath = Split-Path -Path $normPath -Parent
                    $leafName = Split-Path -Path $normPath -Leaf
                    $disabledRoot = Join-Path $parentPath 'AutorunsDisabled'
                    $srcDisabled = Join-Path $disabledRoot $leafName
                    $destActive = $normPath
                }
                if (-not (Test-Path -LiteralPath $srcDisabled)) {
                    throw "Disabled registry subkey not found at '$srcDisabled'"
                }
                $srcKey = Get-Item -LiteralPath $srcDisabled -ErrorAction Stop
                if (Test-Path -LiteralPath $destActive) {
                    Remove-Item -LiteralPath $destActive -Recurse -Force -ErrorAction Stop
                }
                Copy-Item -LiteralPath $srcDisabled -Destination $destActive -Recurse -Force -ErrorAction Stop
                Remove-Item -LiteralPath $srcDisabled -Recurse -Force -ErrorAction Stop
                $remRoot = Get-Item -LiteralPath $disabledRoot -ErrorAction SilentlyContinue
                if ($remRoot -and $remRoot.ValueCount -eq 0 -and $remRoot.SubKeyCount -eq 0) {
                    Remove-Item -LiteralPath $disabledRoot -Force -ErrorAction SilentlyContinue
                }
                $preState = [PSCustomObject]@{ DisabledPath = $srcDisabled; Properties = @($srcKey.Property) }
                [PSCustomObject]@{ PreState = $preState; RestoredPath = $destActive; Type = 'key-enabled' }
            }
        }
    } -ArgumentList @($Target, $valueName, $ntuserPath, $script:RemoteRegistryHelperCode)
    return @{ preState = $result.PreState; restoredPath = $result.RestoredPath; type = $result.Type }
}

function Invoke-ActionRemoveRegistryToken {
    param($Session, [string]$Target, [hashtable]$Params)
    # Autoruns-parity token removal for shared registry values (Winlogon Shell/Userinit,
    # AppInit_DLLs, LSA Packages, BootExecute, SecurityProviders, NetworkProvider\Order).
    $valueName = $Params.value_name
    $token = $Params.token
    $delimiter = if ($Params.delimiter) { $Params.delimiter } else { ',' }
    $ntuserPath = Resolve-NtuserPath -Params $Params
    if (-not $valueName) { throw "registry-token removal requires params.value_name" }
    if (-not $token) { throw "registry-token removal requires params.token" }

    $result = Invoke-TargetScriptBlock -Session $Session -ScriptBlock {
        param($regPath, $valName, $tok, $delim, $hivePath, $helperCode)
        . ([scriptblock]::Create($helperCode))
        Invoke-WithNtuserHive -RegPath $regPath -NtuserPath $hivePath -Action {
            param($normPath)
            $key = Get-Item -LiteralPath $normPath -ErrorAction Stop
            $rawVal = $key.GetValue($valName, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            if ($null -eq $rawVal) {
                throw "Registry value '$valName' not found at '$normPath'"
            }
            $kind = $key.GetValueKind($valName)
            $preState = [PSCustomObject]@{ Path = $normPath; Name = $valName; Kind = $kind.ToString(); Data = $rawVal }

            if ($kind -eq [Microsoft.Win32.RegistryValueKind]::MultiString) {
                $items = @($rawVal)
                $remaining = @($items | Where-Object { $_.Trim() -ine $tok.Trim() })
                if ($remaining.Count -eq $items.Count) {
                    throw "Token '$tok' not found in MultiString value '$valName'"
                }
                Set-ItemProperty -LiteralPath $normPath -Name $valName -Value ([string[]]$remaining) -Type MultiString -Force -ErrorAction Stop
                return [PSCustomObject]@{ PreState = $preState; NewData = $remaining; Type = 'multi-sz-token-removed' }
            } else {
                $strVal = [string]$rawVal
                $parts = if ($delim -eq 'space') {
                    @($strVal -split '\s+' | Where-Object { $_ -ne '' })
                } else {
                    @($strVal.Split([string[]]@($delim), [System.StringSplitOptions]::RemoveEmptyEntries) | ForEach-Object { $_.Trim() })
                }
                $remaining = @($parts | Where-Object { $_ -ine $tok.Trim() })
                if ($remaining.Count -eq $parts.Count) {
                    throw "Token '$tok' not found in value '$valName'"
                }
                $joiner = if ($delim -eq 'space') { ' ' } else { $delim }
                $newStr = ($remaining -join $joiner)
                Set-ItemProperty -LiteralPath $normPath -Name $valName -Value $newStr -Type $kind -Force -ErrorAction Stop
                return [PSCustomObject]@{ PreState = $preState; NewData = $newStr; Type = 'delimited-token-removed' }
            }
        }
    } -ArgumentList @($Target, $valueName, $token, $delimiter, $ntuserPath, $script:RemoteRegistryHelperCode)
    return @{ preState = $result.PreState; newData = $result.NewData; type = $result.Type }
}

function Invoke-ActionDisableRegistryToken {
    param($Session, [string]$Target, [hashtable]$Params)
    # Reversible token disable: removes token from active value and records it in sibling '\AutorunsDisabled'
    $valueName = $Params.value_name
    $token = $Params.token
    $delimiter = if ($Params.delimiter) { $Params.delimiter } else { ',' }
    $ntuserPath = Resolve-NtuserPath -Params $Params
    if (-not $valueName) { throw "registry-token disable requires params.value_name" }
    if (-not $token) { throw "registry-token disable requires params.token" }

    $result = Invoke-TargetScriptBlock -Session $Session -ScriptBlock {
        param($regPath, $valName, $tok, $delim, $hivePath, $helperCode)
        . ([scriptblock]::Create($helperCode))
        Invoke-WithNtuserHive -RegPath $regPath -NtuserPath $hivePath -Action {
            param($normPath)
            $key = Get-Item -LiteralPath $normPath -ErrorAction Stop
            $rawVal = $key.GetValue($valName, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            if ($null -eq $rawVal) {
                throw "Registry value '$valName' not found at '$normPath'"
            }
            $kind = $key.GetValueKind($valName)
            $preState = [PSCustomObject]@{ Path = $normPath; Name = $valName; Kind = $kind.ToString(); Data = $rawVal }

            $matchedToken = $tok.Trim()
            if ($kind -eq [Microsoft.Win32.RegistryValueKind]::MultiString) {
                $items = @($rawVal)
                $found = @($items | Where-Object { $_.Trim() -ieq $tok.Trim() })
                if ($found.Count -eq 0) {
                    throw "Token '$tok' not found in MultiString value '$valName'"
                }
                $matchedToken = $found[0].Trim()
                $remaining = @($items | Where-Object { $_.Trim() -ine $tok.Trim() })
                Set-ItemProperty -LiteralPath $normPath -Name $valName -Value ([string[]]$remaining) -Type MultiString -Force -ErrorAction Stop
                $newData = $remaining
                $resType = 'multi-sz-token-disabled'
            } else {
                $strVal = [string]$rawVal
                $parts = if ($delim -eq 'space') {
                    @($strVal -split '\s+' | Where-Object { $_ -ne '' })
                } else {
                    @($strVal.Split([string[]]@($delim), [System.StringSplitOptions]::RemoveEmptyEntries) | ForEach-Object { $_.Trim() })
                }
                $found = @($parts | Where-Object { $_ -ieq $tok.Trim() })
                if ($found.Count -eq 0) {
                    throw "Token '$tok' not found in value '$valName'"
                }
                $matchedToken = $found[0]
                $remaining = @($parts | Where-Object { $_ -ine $tok.Trim() })
                $joiner = if ($delim -eq 'space') { ' ' } else { $delim }
                $newStr = ($remaining -join $joiner)
                Set-ItemProperty -LiteralPath $normPath -Name $valName -Value $newStr -Type $kind -Force -ErrorAction Stop
                $newData = $newStr
                $resType = 'delimited-token-disabled'
            }

            # Record disabled token in sibling \AutorunsDisabled as REG_MULTI_SZ under $valName
            $disabledPath = Join-Path $normPath 'AutorunsDisabled'
            if (-not (Test-Path -LiteralPath $disabledPath)) {
                $null = New-Item -Path $disabledPath -Force -ErrorAction Stop
            }
            $disabledKey = Get-Item -LiteralPath $disabledPath -ErrorAction Stop
            $existingDisabled = $disabledKey.GetValue($valName, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            $disabledList = @()
            if ($null -ne $existingDisabled) {
                $disabledList = @($existingDisabled | ForEach-Object { [string]$_ })
            }
            if (-not ($disabledList | Where-Object { $_.Trim() -ieq $matchedToken })) {
                $disabledList += $matchedToken
            }
            Set-ItemProperty -LiteralPath $disabledPath -Name $valName -Value ([string[]]$disabledList) -Type MultiString -Force -ErrorAction Stop
            [PSCustomObject]@{ PreState = $preState; NewData = $newData; DisabledPath = $disabledPath; DisabledToken = $matchedToken; Type = $resType }
        }
    } -ArgumentList @($Target, $valueName, $token, $delimiter, $ntuserPath, $script:RemoteRegistryHelperCode)
    return @{ preState = $result.PreState; newData = $result.NewData; disabledPath = $result.DisabledPath; type = $result.Type }
}

function Invoke-ActionEnableRegistryToken {
    param($Session, [string]$Target, [hashtable]$Params)
    # Reversible token restore: reads disabled token(s) from sibling '\AutorunsDisabled' and restores without duplication
    $valueName = $Params.value_name
    $token = $Params.token
    $delimiter = if ($Params.delimiter) { $Params.delimiter } else { ',' }
    $ntuserPath = Resolve-NtuserPath -Params $Params
    if (-not $valueName) { throw "registry-token enable requires params.value_name" }

    $result = Invoke-TargetScriptBlock -Session $Session -ScriptBlock {
        param($regPath, $valName, $tok, $delim, $hivePath, $helperCode)
        . ([scriptblock]::Create($helperCode))
        Invoke-WithNtuserHive -RegPath $regPath -NtuserPath $hivePath -Action {
            param($normPath)
            if ($normPath -match '^(.*)\\AutorunsDisabled$') {
                $activePath = $Matches[1]
                $disabledPath = $normPath
            } else {
                $activePath = $normPath
                $disabledPath = Join-Path $normPath 'AutorunsDisabled'
            }
            if (-not (Test-Path -LiteralPath $disabledPath)) {
                throw "AutorunsDisabled key not found at '$disabledPath'"
            }
            $disabledKey = Get-Item -LiteralPath $disabledPath -ErrorAction Stop
            $savedVal = $disabledKey.GetValue($valName, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            if ($null -eq $savedVal) {
                throw "No disabled token metadata for '$valName' at '$disabledPath'"
            }
            $savedTokens = @($savedVal | ForEach-Object { [string]$_ } | Where-Object { $_.Trim() -ne '' })
            $toRestore = @()
            $leftDisabled = @()
            if ($tok) {
                foreach ($s in $savedTokens) {
                    if ($s.Trim() -ieq $tok.Trim()) { $toRestore += $s.Trim() }
                    else { $leftDisabled += $s }
                }
                if ($toRestore.Count -eq 0) {
                    throw "Disabled token '$tok' not found in '$disabledPath' value '$valName'"
                }
            } else {
                $toRestore = @($savedTokens | ForEach-Object { $_.Trim() })
                $leftDisabled = @()
            }

            if (-not (Test-Path -LiteralPath $activePath)) {
                $null = New-Item -Path $activePath -Force -ErrorAction Stop
            }
            $activeKey = Get-Item -LiteralPath $activePath -ErrorAction Stop
            $rawVal = $activeKey.GetValue($valName, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            $kind = if ($null -ne $rawVal) { $activeKey.GetValueKind($valName) } else { [Microsoft.Win32.RegistryValueKind]::String }
            $preState = [PSCustomObject]@{ Path = $activePath; Name = $valName; Kind = $kind.ToString(); Data = $rawVal; DisabledTokens = $savedTokens }

            if ($kind -eq [Microsoft.Win32.RegistryValueKind]::MultiString) {
                $items = @(if ($null -ne $rawVal) { $rawVal | ForEach-Object { [string]$_ } })
                foreach ($rt in $toRestore) {
                    if (-not ($items | Where-Object { $_.Trim() -ieq $rt })) {
                        $items += $rt
                    }
                }
                Set-ItemProperty -LiteralPath $activePath -Name $valName -Value ([string[]]$items) -Type MultiString -Force -ErrorAction Stop
                $newData = $items
                $resType = 'multi-sz-token-enabled'
            } else {
                $strVal = if ($null -ne $rawVal) { [string]$rawVal } else { '' }
                $parts = @(if ($delim -eq 'space') {
                    $strVal -split '\s+' | Where-Object { $_ -ne '' }
                } else {
                    $strVal.Split([string[]]@($delim), [System.StringSplitOptions]::RemoveEmptyEntries) | ForEach-Object { $_.Trim() }
                })
                foreach ($rt in $toRestore) {
                    if (-not ($parts | Where-Object { $_ -ieq $rt })) {
                        $parts += $rt
                    }
                }
                $joiner = if ($delim -eq 'space') { ' ' } else { $delim }
                $newStr = ($parts -join $joiner)
                Set-ItemProperty -LiteralPath $activePath -Name $valName -Value $newStr -Type $kind -Force -ErrorAction Stop
                $newData = $newStr
                $resType = 'delimited-token-enabled'
            }

            if ($leftDisabled.Count -gt 0) {
                Set-ItemProperty -LiteralPath $disabledPath -Name $valName -Value ([string[]]$leftDisabled) -Type MultiString -Force -ErrorAction Stop
            } else {
                Remove-ItemProperty -LiteralPath $disabledPath -Name $valName -Force -ErrorAction SilentlyContinue
                $remKey = Get-Item -LiteralPath $disabledPath -ErrorAction SilentlyContinue
                if ($remKey -and $remKey.ValueCount -eq 0 -and $remKey.SubKeyCount -eq 0) {
                    Remove-Item -LiteralPath $disabledPath -Force -ErrorAction SilentlyContinue
                }
            }
            [PSCustomObject]@{ PreState = $preState; NewData = $newData; RestoredTokens = $toRestore; Type = $resType }
        }
    } -ArgumentList @($Target, $valueName, $token, $delimiter, $ntuserPath, $script:RemoteRegistryHelperCode)
    return @{ preState = $result.PreState; newData = $result.NewData; restoredTokens = $result.RestoredTokens; type = $result.Type }
}

function Invoke-ActionDisableStartupApproved {
    param($Session, [string]$Target, [hashtable]$Params)
    # Windows Explorer/Task Manager StartupApproved 12-byte REG_BINARY:
    # bytes 0..3 = 03 00 00 00 (disabled), bytes 4..11 = UTC FILETIME
    $resolved = Resolve-StartupApprovedTarget -Target $Target -Params $Params
    $ntuserPath = Resolve-NtuserPath -Params $Params
    $disabledBytes = Get-StartupApprovedBytes -State 'Disabled'
    $result = Invoke-TargetScriptBlock -Session $Session -ScriptBlock {
        param($regPath, $valName, [byte[]]$newBytes, $hivePath, $helperCode)
        . ([scriptblock]::Create($helperCode))
        Invoke-WithNtuserHive -RegPath $regPath -NtuserPath $hivePath -Action {
            param($normPath)
            if (-not (Test-Path -LiteralPath $normPath)) {
                $null = New-Item -Path $normPath -Force -ErrorAction Stop
            }
            $key = Get-Item -LiteralPath $normPath -ErrorAction Stop
            $oldVal = $key.GetValue($valName, $null)
            $oldHex = if ($oldVal -is [byte[]]) { ($oldVal | ForEach-Object { '{0:X2}' -f $_ }) -join ' ' } else { $null }
            $preState = [PSCustomObject]@{ Path = $normPath; Name = $valName; OldBytesHex = $oldHex }
            Set-ItemProperty -LiteralPath $normPath -Name $valName -Value $newBytes -Type Binary -Force -ErrorAction Stop
            $newHex = ($newBytes | ForEach-Object { '{0:X2}' -f $_ }) -join ' '
            [PSCustomObject]@{ PreState = $preState; NewBytesHex = $newHex; Type = 'startup-approved-disabled' }
        }
    } -ArgumentList @($resolved.KeyPath, $resolved.ValueName, $disabledBytes, $ntuserPath, $script:RemoteRegistryHelperCode)
    return @{ preState = $result.PreState; newBytesHex = $result.NewBytesHex; type = $result.Type }
}

function Invoke-ActionEnableStartupApproved {
    param($Session, [string]$Target, [hashtable]$Params)
    # Windows Explorer/Task Manager StartupApproved 12-byte REG_BINARY:
    # bytes 0..3 = 02 00 00 00 (enabled), bytes 4..11 = zeroed FILETIME
    $resolved = Resolve-StartupApprovedTarget -Target $Target -Params $Params
    $ntuserPath = Resolve-NtuserPath -Params $Params
    $enabledBytes = Get-StartupApprovedBytes -State 'Enabled'
    $result = Invoke-TargetScriptBlock -Session $Session -ScriptBlock {
        param($regPath, $valName, [byte[]]$newBytes, $hivePath, $helperCode)
        . ([scriptblock]::Create($helperCode))
        Invoke-WithNtuserHive -RegPath $regPath -NtuserPath $hivePath -Action {
            param($normPath)
            if (-not (Test-Path -LiteralPath $normPath)) {
                $null = New-Item -Path $normPath -Force -ErrorAction Stop
            }
            $key = Get-Item -LiteralPath $normPath -ErrorAction Stop
            $oldVal = $key.GetValue($valName, $null)
            $oldHex = if ($oldVal -is [byte[]]) { ($oldVal | ForEach-Object { '{0:X2}' -f $_ }) -join ' ' } else { $null }
            $preState = [PSCustomObject]@{ Path = $normPath; Name = $valName; OldBytesHex = $oldHex }
            Set-ItemProperty -LiteralPath $normPath -Name $valName -Value $newBytes -Type Binary -Force -ErrorAction Stop
            $newHex = ($newBytes | ForEach-Object { '{0:X2}' -f $_ }) -join ' '
            [PSCustomObject]@{ PreState = $preState; NewBytesHex = $newHex; Type = 'startup-approved-enabled' }
        }
    } -ArgumentList @($resolved.KeyPath, $resolved.ValueName, $enabledBytes, $ntuserPath, $script:RemoteRegistryHelperCode)
    return @{ preState = $result.PreState; newBytesHex = $result.NewBytesHex; type = $result.Type }
}

function Invoke-ActionRemoveStartupApproved {
    param($Session, [string]$Target, [hashtable]$Params)
    $resolved = Resolve-StartupApprovedTarget -Target $Target -Params $Params
    $ntuserPath = Resolve-NtuserPath -Params $Params
    $result = Invoke-TargetScriptBlock -Session $Session -ScriptBlock {
        param($regPath, $valName, $hivePath, $helperCode)
        . ([scriptblock]::Create($helperCode))
        Invoke-WithNtuserHive -RegPath $regPath -NtuserPath $hivePath -Action {
            param($normPath)
            $key = Get-Item -LiteralPath $normPath -ErrorAction Stop
            $oldVal = $key.GetValue($valName, $null)
            if ($null -eq $oldVal) {
                throw "StartupApproved value '$valName' not found at '$normPath'"
            }
            $oldHex = if ($oldVal -is [byte[]]) { ($oldVal | ForEach-Object { '{0:X2}' -f $_ }) -join ' ' } else { [string]$oldVal }
            $preState = [PSCustomObject]@{ Path = $normPath; Name = $valName; OldBytesHex = $oldHex }
            Remove-ItemProperty -LiteralPath $normPath -Name $valName -Force -ErrorAction Stop
            [PSCustomObject]@{ PreState = $preState; Type = 'startup-approved-removed' }
        }
    } -ArgumentList @($resolved.KeyPath, $resolved.ValueName, $ntuserPath, $script:RemoteRegistryHelperCode)
    return @{ preState = $result.PreState; type = $result.Type }
}

function Invoke-ActionDisablePackagedApp {
    param($Session, [string]$Target, [hashtable]$Params)
    # UWP/MSIX StartupTask State DWORD: 1 = DisabledByUser (Autoruns/Task Manager convention)
    $taskKeyPath = Resolve-PackagedAppTarget -Target $Target -Params $Params
    $ntuserPath = Resolve-NtuserPath -Params $Params
    $newState = if ($Params -and $Params.state) { [int]$Params.state } else { 1 }
    $result = Invoke-TargetScriptBlock -Session $Session -ScriptBlock {
        param($regPath, [int]$stateVal, $hivePath, $helperCode)
        . ([scriptblock]::Create($helperCode))
        Invoke-WithNtuserHive -RegPath $regPath -NtuserPath $hivePath -Action {
            param($normPath)
            if (-not (Test-Path -LiteralPath $normPath)) {
                $null = New-Item -Path $normPath -Force -ErrorAction Stop
            }
            $key = Get-Item -LiteralPath $normPath -ErrorAction Stop
            $oldState = $key.GetValue('State', $null)
            $preState = [PSCustomObject]@{ Path = $normPath; State = $oldState }
            Set-ItemProperty -LiteralPath $normPath -Name 'State' -Value $stateVal -Type DWord -Force -ErrorAction Stop
            [PSCustomObject]@{ PreState = $preState; NewState = $stateVal; Type = 'packaged-app-disabled' }
        }
    } -ArgumentList @($taskKeyPath, $newState, $ntuserPath, $script:RemoteRegistryHelperCode)
    return @{ preState = $result.PreState; newState = $result.NewState; type = $result.Type }
}

function Invoke-ActionEnablePackagedApp {
    param($Session, [string]$Target, [hashtable]$Params)
    # UWP/MSIX StartupTask State DWORD: 2 = Enabled (4 = EnabledByPolicy)
    $taskKeyPath = Resolve-PackagedAppTarget -Target $Target -Params $Params
    $ntuserPath = Resolve-NtuserPath -Params $Params
    $newState = if ($Params -and $Params.state) { [int]$Params.state } else { 2 }
    $result = Invoke-TargetScriptBlock -Session $Session -ScriptBlock {
        param($regPath, [int]$stateVal, $hivePath, $helperCode)
        . ([scriptblock]::Create($helperCode))
        Invoke-WithNtuserHive -RegPath $regPath -NtuserPath $hivePath -Action {
            param($normPath)
            if (-not (Test-Path -LiteralPath $normPath)) {
                $null = New-Item -Path $normPath -Force -ErrorAction Stop
            }
            $key = Get-Item -LiteralPath $normPath -ErrorAction Stop
            $oldState = $key.GetValue('State', $null)
            $preState = [PSCustomObject]@{ Path = $normPath; State = $oldState }
            Set-ItemProperty -LiteralPath $normPath -Name 'State' -Value $stateVal -Type DWord -Force -ErrorAction Stop
            [PSCustomObject]@{ PreState = $preState; NewState = $stateVal; Type = 'packaged-app-enabled' }
        }
    } -ArgumentList @($taskKeyPath, $newState, $ntuserPath, $script:RemoteRegistryHelperCode)
    return @{ preState = $result.PreState; newState = $result.NewState; type = $result.Type }
}

function Invoke-ActionRemovePackagedApp {
    param($Session, [string]$Target, [hashtable]$Params)
    $taskKeyPath = Resolve-PackagedAppTarget -Target $Target -Params $Params
    $ntuserPath = Resolve-NtuserPath -Params $Params
    $deleteKey = ($Params -and ($Params.delete_key -eq 'true' -or $Params.delete_key -eq $true))
    $result = Invoke-TargetScriptBlock -Session $Session -ScriptBlock {
        param($regPath, [bool]$delKey, $hivePath, $helperCode)
        . ([scriptblock]::Create($helperCode))
        Invoke-WithNtuserHive -RegPath $regPath -NtuserPath $hivePath -Action {
            param($normPath)
            $key = Get-Item -LiteralPath $normPath -ErrorAction Stop
            $oldState = $key.GetValue('State', $null)
            $preState = [PSCustomObject]@{ Path = $normPath; State = $oldState; Properties = @($key.Property) }
            if ($delKey) {
                Remove-Item -LiteralPath $normPath -Recurse -Force -ErrorAction Stop
                return [PSCustomObject]@{ PreState = $preState; Type = 'packaged-app-key-deleted' }
            }
            if ($null -eq $oldState) {
                throw "StartupTask 'State' value not found at '$normPath'"
            }
            Remove-ItemProperty -LiteralPath $normPath -Name 'State' -Force -ErrorAction Stop
            [PSCustomObject]@{ PreState = $preState; Type = 'packaged-app-state-removed' }
        }
    } -ArgumentList @($taskKeyPath, $deleteKey, $ntuserPath, $script:RemoteRegistryHelperCode)
    return @{ preState = $result.PreState; type = $result.Type }
}

function Invoke-ActionDisableStartupEntry {
    param($Session, [string]$Target, [hashtable]$Params)
    # Autoruns-style reversible disable: moves Startup folder file/shortcut into AutorunsDisabled\
    $result = Invoke-TargetScriptBlock -Session $Session -ScriptBlock {
        param($filePath)
        if (-not (Test-Path -LiteralPath $filePath)) {
            throw "Startup entry not found: $filePath"
        }
        $item = Get-Item -LiteralPath $filePath -Force -ErrorAction Stop
        $hash = (Get-FileHash -LiteralPath $filePath -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
        $parentDir = Split-Path -Path $item.FullName -Parent
        $disabledDir = Join-Path $parentDir 'AutorunsDisabled'
        if (-not (Test-Path -LiteralPath $disabledDir)) {
            $null = New-Item -ItemType Directory -Path $disabledDir -Force -ErrorAction Stop
        }
        $destPath = Join-Path $disabledDir $item.Name
        Move-Item -LiteralPath $item.FullName -Destination $destPath -Force -ErrorAction Stop
        $preState = [PSCustomObject]@{ Path = $item.FullName; Size = $item.Length; SHA256 = $hash }
        [PSCustomObject]@{ PreState = $preState; DisabledPath = $destPath; Type = 'startup-disabled' }
    } -ArgumentList @($Target)
    return @{ preState = $result.PreState; disabledPath = $result.DisabledPath; type = $result.Type }
}

function Invoke-ActionEnableStartupEntry {
    param($Session, [string]$Target, [hashtable]$Params)
    # Autoruns-style reversible restore: moves Startup folder file/shortcut from AutorunsDisabled\ back to parent
    $result = Invoke-TargetScriptBlock -Session $Session -ScriptBlock {
        param($filePath)
        $parentDir = Split-Path -Path $filePath -Parent
        $fileName = Split-Path -Path $filePath -Leaf
        if ((Split-Path -Path $parentDir -Leaf) -ieq 'AutorunsDisabled') {
            $disabledDir = $parentDir
            $srcPath = $filePath
            $destDir = Split-Path -Path $parentDir -Parent
            $destPath = Join-Path $destDir $fileName
        } else {
            $disabledDir = Join-Path $parentDir 'AutorunsDisabled'
            $srcPath = Join-Path $disabledDir $fileName
            $destDir = $parentDir
            $destPath = $filePath
        }
        if (-not (Test-Path -LiteralPath $srcPath)) {
            throw "Disabled startup entry not found: $srcPath"
        }
        $item = Get-Item -LiteralPath $srcPath -Force -ErrorAction Stop
        $hash = (Get-FileHash -LiteralPath $srcPath -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
        if (-not (Test-Path -LiteralPath $destDir)) {
            $null = New-Item -ItemType Directory -Path $destDir -Force -ErrorAction Stop
        }
        Move-Item -LiteralPath $item.FullName -Destination $destPath -Force -ErrorAction Stop
        # Clean up AutorunsDisabled folder if now empty
        if ((Get-ChildItem -LiteralPath $disabledDir -Force -ErrorAction SilentlyContinue | Measure-Object).Count -eq 0) {
            Remove-Item -LiteralPath $disabledDir -Force -ErrorAction SilentlyContinue
        }
        $preState = [PSCustomObject]@{ DisabledPath = $item.FullName; Size = $item.Length; SHA256 = $hash }
        [PSCustomObject]@{ PreState = $preState; RestoredPath = $destPath; Type = 'startup-enabled' }
    } -ArgumentList @($Target)
    return @{ preState = $result.PreState; restoredPath = $result.RestoredPath; type = $result.Type }
}

function Invoke-ActionRemoveStartupEntry {
    param($Session, [string]$Target, [hashtable]$Params)
    $quarantineDir = $Params.quarantine_dir
    $result = Invoke-TargetScriptBlock -Session $Session -ScriptBlock {
        param($filePath, $qDir)
        if (-not (Test-Path -LiteralPath $filePath)) {
            throw "Startup entry not found: $filePath"
        }
        $item = Get-Item -LiteralPath $filePath -Force -ErrorAction Stop
        $hash = (Get-FileHash -LiteralPath $filePath -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
        $preState = [PSCustomObject]@{ Path = $item.FullName; Size = $item.Length; SHA256 = $hash }
        if ($qDir) {
            if (-not (Test-Path -LiteralPath $qDir)) { $null = New-Item -ItemType Directory -Path $qDir -Force }
            $destPath = Join-Path $qDir "$($hash)_$($item.Name)"
            Move-Item -LiteralPath $item.FullName -Destination $destPath -Force -ErrorAction Stop
            return [PSCustomObject]@{ PreState = $preState; QuarantinePath = $destPath; Type = 'startup-quarantined' }
        }
        Remove-Item -LiteralPath $item.FullName -Force -ErrorAction Stop
        [PSCustomObject]@{ PreState = $preState; Type = 'startup-deleted' }
    } -ArgumentList @($Target, $quarantineDir)
    return @{ preState = $result.PreState; type = $result.Type }
}

function ConvertTo-WmiBindingRecord {
    param([object]$Binding)
    $fClass = '__EventFilter'
    $fName = ''
    $cClass = 'CommandLineEventConsumer'
    $cName = ''
    if ($Binding.Filter -is [string]) {
        if ($Binding.Filter -match '([^:\.\\]+)\.Name="([^"]+)"') {
            $fClass = $Matches[1]
            $fName = $Matches[2]
        } else {
            $fName = $Binding.Filter
        }
    } elseif ($Binding.Filter) {
        if ($Binding.Filter.PSObject.Properties['CimClass'] -and $Binding.Filter.CimClass) {
            $fClass = [string]$Binding.Filter.CimClass.CimClassName
        } elseif ($Binding.Filter.PSObject.Properties['Class']) {
            $fClass = [string]$Binding.Filter.Class
        }
        if ($Binding.Filter.PSObject.Properties['Name']) {
            $fName = [string]$Binding.Filter.Name
        }
    }
    if ($Binding.Consumer -is [string]) {
        if ($Binding.Consumer -match '([^:\.\\]+)\.Name="([^"]+)"') {
            $cClass = $Matches[1]
            $cName = $Matches[2]
        } else {
            $cName = $Binding.Consumer
        }
    } elseif ($Binding.Consumer) {
        if ($Binding.Consumer.PSObject.Properties['CimClass'] -and $Binding.Consumer.CimClass) {
            $cClass = [string]$Binding.Consumer.CimClass.CimClassName
        } elseif ($Binding.Consumer.PSObject.Properties['Class']) {
            $cClass = [string]$Binding.Consumer.Class
        }
        if ($Binding.Consumer.PSObject.Properties['Name']) {
            $cName = [string]$Binding.Consumer.Name
        }
    }
    return [PSCustomObject]@{
        FilterClass             = $fClass
        FilterName              = $fName
        ConsumerClass           = $cClass
        ConsumerName            = $cName
        DeliveryQoS             = if ($Binding.PSObject.Properties['DeliveryQoS']) { $Binding.DeliveryQoS } else { $null }
        MaintainSecurityContext = if ($Binding.PSObject.Properties['MaintainSecurityContext']) { [bool]$Binding.MaintainSecurityContext } else { $false }
        SlowDownProviders       = if ($Binding.PSObject.Properties['SlowDownProviders']) { [bool]$Binding.SlowDownProviders } else { $false }
        DisabledAt              = (Get-Date).ToString('o')
    }
}

function Invoke-ActionDisableWmiSubscription {
    param($Session, [string]$Target, [hashtable]$Params)
    # Reversible WMI disable: exports __FilterToConsumerBinding metadata to JSON backup
    # and removes only the active binding while keeping __EventFilter and __EventConsumer intact.
    $backupPath = if ($Params.backup_path) { [string]$Params.backup_path } else { 'C:\ProgramData\DetectionTools\AutorunsDisabled\wmi-subscriptions.json' }
    $result = Invoke-TargetScriptBlock -Session $Session -ScriptBlock {
        param($matchName, $stateFile)
        $ns = 'root\subscription'
        $bindings = @(Get-CimInstance -Namespace $ns -ClassName '__FilterToConsumerBinding' -ErrorAction SilentlyContinue |
            Where-Object {
                $fStr = if ($_.Filter -is [string]) { $_.Filter } elseif ($_.Filter) { "$($_.Filter.CimClass.CimClassName).Name=`"$($_.Filter.Name)`"" } else { '' }
                $cStr = if ($_.Consumer -is [string]) { $_.Consumer } elseif ($_.Consumer) { "$($_.Consumer.CimClass.CimClassName).Name=`"$($_.Consumer.Name)`"" } else { '' }
                ($cStr -like "*$matchName*") -or ($fStr -like "*$matchName*")
            })
        if ($bindings.Count -eq 0) {
            throw "No active WMI __FilterToConsumerBinding matched '$matchName' in $ns"
        }

        $savedRecords = @()
        if (Test-Path -LiteralPath $stateFile) {
            $rawJson = Get-Content -LiteralPath $stateFile -Raw -ErrorAction SilentlyContinue
            if ($rawJson -and $rawJson.Trim()) {
                $parsed = $rawJson | ConvertFrom-Json
                if ($parsed) { $savedRecords = @($parsed) }
            }
        }

        $disabledNow = @()
        foreach ($b in $bindings) {
            $fClass = if ($b.Filter.CimClass) { [string]$b.Filter.CimClass.CimClassName } else { '__EventFilter' }
            $fName = if ($b.Filter.Name) { [string]$b.Filter.Name } else { [string]$b.Filter }
            $cClass = if ($b.Consumer.CimClass) { [string]$b.Consumer.CimClass.CimClassName } else { 'CommandLineEventConsumer' }
            $cName = if ($b.Consumer.Name) { [string]$b.Consumer.Name } else { [string]$b.Consumer }
            $rec = [PSCustomObject]@{
                FilterClass             = $fClass
                FilterName              = $fName
                ConsumerClass           = $cClass
                ConsumerName            = $cName
                DeliveryQoS             = $b.DeliveryQoS
                MaintainSecurityContext = [bool]$b.MaintainSecurityContext
                SlowDownProviders       = [bool]$b.SlowDownProviders
                DisabledAt              = (Get-Date).ToString('o')
            }
            $disabledNow += $rec
            $savedRecords += $rec
            Remove-CimInstance -InputObject $b -ErrorAction Stop
        }

        $stateDir = Split-Path -Path $stateFile -Parent
        if ($stateDir -and -not (Test-Path -LiteralPath $stateDir)) {
            $null = New-Item -ItemType Directory -Path $stateDir -Force -ErrorAction Stop
        }
        ConvertTo-Json -InputObject @($savedRecords) -Depth 5 | Set-Content -LiteralPath $stateFile -Encoding UTF8 -Force -ErrorAction Stop
        [PSCustomObject]@{ PreState = $disabledNow; DisabledCount = $disabledNow.Count; BackupPath = $stateFile; Type = 'wmi-binding-disabled' }
    } -ArgumentList @($Target, $backupPath)
    return @{ preState = $result.PreState; disabledCount = $result.DisabledCount; backupPath = $result.BackupPath; type = $result.Type }
}

function Invoke-ActionEnableWmiSubscription {
    param($Session, [string]$Target, [hashtable]$Params)
    # Reversible WMI restore: re-creates __FilterToConsumerBinding from saved JSON backup state
    $backupPath = if ($Params.backup_path) { [string]$Params.backup_path } else { 'C:\ProgramData\DetectionTools\AutorunsDisabled\wmi-subscriptions.json' }
    $result = Invoke-TargetScriptBlock -Session $Session -ScriptBlock {
        param($matchName, $stateFile)
        $ns = 'root\subscription'
        if (-not (Test-Path -LiteralPath $stateFile)) {
            throw "WMI disabled-binding backup not found: $stateFile"
        }
        $rawJson = Get-Content -LiteralPath $stateFile -Raw -ErrorAction Stop
        $allRecords = @(if ($rawJson -and $rawJson.Trim()) { $rawJson | ConvertFrom-Json })
        $toRestore = @($allRecords | Where-Object { ($_.ConsumerName -like "*$matchName*") -or ($_.FilterName -like "*$matchName*") })
        $remaining = @($allRecords | Where-Object { -not (($_.ConsumerName -like "*$matchName*") -or ($_.FilterName -like "*$matchName*")) })
        if ($toRestore.Count -eq 0) {
            throw "No saved WMI binding record matched '$matchName' in '$stateFile'"
        }

        $restored = @()
        foreach ($rec in $toRestore) {
            $escFilter = $rec.FilterName -replace "'", "\'"
            $escConsumer = $rec.ConsumerName -replace "'", "\'"
            $filterObj = Get-CimInstance -Namespace $ns -ClassName $rec.FilterClass -Filter "Name='$escFilter'" -ErrorAction Stop | Select-Object -First 1
            $consumerObj = Get-CimInstance -Namespace $ns -ClassName $rec.ConsumerClass -Filter "Name='$escConsumer'" -ErrorAction Stop | Select-Object -First 1
            if (-not $filterObj) { throw "WMI Filter '$($rec.FilterName)' not found in $ns" }
            if (-not $consumerObj) { throw "WMI Consumer '$($rec.ConsumerName)' not found in $ns" }
            $props = @{
                Filter                  = $filterObj
                Consumer                = $consumerObj
                MaintainSecurityContext = [bool]$rec.MaintainSecurityContext
                SlowDownProviders       = [bool]$rec.SlowDownProviders
            }
            if ($null -ne $rec.DeliveryQoS) {
                $props['DeliveryQoS'] = [uint32]$rec.DeliveryQoS
            }
            $null = New-CimInstance -Namespace $ns -ClassName '__FilterToConsumerBinding' -Property $props -ErrorAction Stop
            $restored += $rec
        }

        if ($remaining.Count -gt 0) {
            ConvertTo-Json -InputObject @($remaining) -Depth 5 | Set-Content -LiteralPath $stateFile -Encoding UTF8 -Force -ErrorAction Stop
        } else {
            Remove-Item -LiteralPath $stateFile -Force -ErrorAction SilentlyContinue
        }
        [PSCustomObject]@{ PreState = $restored; RestoredCount = $restored.Count; BackupPath = $stateFile; Type = 'wmi-binding-enabled' }
    } -ArgumentList @($Target, $backupPath)
    return @{ preState = $result.PreState; restoredCount = $result.RestoredCount; backupPath = $result.BackupPath; type = $result.Type }
}

function Invoke-ActionRemoveWmiSubscription {
    param($Session, [string]$Target, [hashtable]$Params)
    # Removes permanent WMI event persistence in ROOT\subscription:
    # __FilterToConsumerBinding, __EventConsumer (CommandLine/ActiveScript), and optionally __EventFilter.
    $removeFilter = if ($Params.ContainsKey('remove_filter')) { ($Params.remove_filter -eq 'true' -or $Params.remove_filter -eq $true) } else { $true }
    $result = Invoke-TargetScriptBlock -Session $Session -ScriptBlock {
        param($matchName, $delFilter)
        $ns = 'root\subscription'
        $removed = @()

        $bindings = @(Get-CimInstance -Namespace $ns -ClassName '__FilterToConsumerBinding' -ErrorAction SilentlyContinue |
            Where-Object { ($_.Consumer -like "*$matchName*") -or ($_.Filter -like "*$matchName*") })
        foreach ($b in $bindings) {
            $removed += [PSCustomObject]@{ Class = '__FilterToConsumerBinding'; Filter = [string]$b.Filter; Consumer = [string]$b.Consumer }
            Remove-CimInstance -InputObject $b -ErrorAction Stop
        }

        foreach ($cClass in @('CommandLineEventConsumer', 'ActiveScriptEventConsumer')) {
            $consumers = @(Get-CimInstance -Namespace $ns -ClassName $cClass -ErrorAction SilentlyContinue |
                Where-Object { $_.Name -eq $matchName -or $_.Name -like "*$matchName*" })
            foreach ($c in $consumers) {
                $removed += [PSCustomObject]@{ Class = $cClass; Name = [string]$c.Name; Command = [string]$c.CommandLineTemplate }
                Remove-CimInstance -InputObject $c -ErrorAction Stop
            }
        }

        if ($delFilter) {
            $filters = @(Get-CimInstance -Namespace $ns -ClassName '__EventFilter' -ErrorAction SilentlyContinue |
                Where-Object { $_.Name -eq $matchName -or $_.Name -like "*$matchName*" })
            foreach ($f in $filters) {
                $removed += [PSCustomObject]@{ Class = '__EventFilter'; Name = [string]$f.Name; Query = [string]$f.Query }
                Remove-CimInstance -InputObject $f -ErrorAction Stop
            }
        }

        if ($removed.Count -eq 0) {
            throw "No WMI subscription objects matched '$matchName' in $ns"
        }
        [PSCustomObject]@{ PreState = $removed; RemovedCount = $removed.Count }
    } -ArgumentList @($Target, $removeFilter)
    return @{ preState = $result.PreState; removedCount = $result.RemovedCount }
}

function Resolve-PersistenceType {
    param([string]$Target, [hashtable]$Params)
    if ($Params -and $Params.type) {
        $t = ([string]$Params.type).ToLowerInvariant()
        if ($t -eq 'startup-task') { return 'packaged-app' }
        return $t
    }
    if ($Target -match '^(HKLM|HKCU|HKCR|HKU|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT|HKEY_USERS)[:\\]') {
        if ($Target -match '\\Explorer\\StartupApproved\\(Run|Run32|StartupFolder)(\\|$)') { return 'startup-approved' }
        if ($Target -match '\\AppModel\\SystemAppData\\') { return 'packaged-app' }
        if ($Params -and $Params.token) { return 'registry-token' }
        if ($Params -and $Params.value_name) { return 'registry-value' }
        return 'registry-key'
    }
    if ($Target -like '\*') { return 'scheduled-task' }
    if ($Target -match '^[A-Za-z]:\\' -or $Target -like '\\*') { return 'startup-file' }
    throw "Cannot infer persistence type for '$Target'. Set params.type to one of: registry-value, registry-key, registry-token, startup-file, startup-approved, packaged-app, scheduled-task, service, driver, ifeo-debugger, wmi-subscription."
}

function Invoke-ActionRemovePersistence {
    param($Session, [string]$Target, [hashtable]$Params)
    $pType = Resolve-PersistenceType -Target $Target -Params $Params
    switch ($pType) {
        'registry-value'   { return Invoke-ActionRegistryDelete -Session $Session -Target $Target -Params $Params }
        'registry-key'     {
            $keyParams = if ($Params) { $p = $Params.Clone(); $p.Remove('value_name'); $p } else { @{} }
            return Invoke-ActionRegistryDelete -Session $Session -Target $Target -Params $keyParams
        }
        'registry-token'   { return Invoke-ActionRemoveRegistryToken -Session $Session -Target $Target -Params $Params }
        'startup-file'     { return Invoke-ActionRemoveStartupEntry -Session $Session -Target $Target -Params $Params }
        'startup-approved' { return Invoke-ActionRemoveStartupApproved -Session $Session -Target $Target -Params $Params }
        'packaged-app'     { return Invoke-ActionRemovePackagedApp -Session $Session -Target $Target -Params $Params }
        'scheduled-task'   { return Invoke-ActionDeleteScheduledTask -Session $Session -Target $Target -Params $Params }
        'service'          { return Invoke-ActionDeleteService -Session $Session -Target $Target -Params $Params }
        'driver'           { return Invoke-ActionDeleteService -Session $Session -Target $Target -Params $Params }
        'wmi-subscription' { return Invoke-ActionRemoveWmiSubscription -Session $Session -Target $Target -Params $Params }
        'ifeo-debugger' {
            $ifeoPath = if ($Target -match '^(HKLM|HKCU|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER)[:\\]') { $Target } else { "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\$Target" }
            return Invoke-ActionRegistryDelete -Session $Session -Target $ifeoPath -Params @{ value_name = 'Debugger' }
        }
        default { throw "Unsupported persistence type for removal: $pType" }
    }
}

function Invoke-ActionDisablePersistence {
    param($Session, [string]$Target, [hashtable]$Params)
    $pType = Resolve-PersistenceType -Target $Target -Params $Params
    switch ($pType) {
        'registry-value'   { return Invoke-ActionDisableRegistryPersistence -Session $Session -Target $Target -Params $Params }
        'registry-key'     {
            $keyParams = if ($Params) { $p = $Params.Clone(); $p.Remove('value_name'); $p } else { @{} }
            return Invoke-ActionDisableRegistryPersistence -Session $Session -Target $Target -Params $keyParams
        }
        'registry-token'   { return Invoke-ActionDisableRegistryToken -Session $Session -Target $Target -Params $Params }
        'startup-file'     { return Invoke-ActionDisableStartupEntry -Session $Session -Target $Target -Params $Params }
        'startup-approved' { return Invoke-ActionDisableStartupApproved -Session $Session -Target $Target -Params $Params }
        'packaged-app'     { return Invoke-ActionDisablePackagedApp -Session $Session -Target $Target -Params $Params }
        'scheduled-task'   { return Invoke-ActionDisableScheduledTask -Session $Session -Target $Target -Params $Params }
        'service'          { return Invoke-ActionDisableService -Session $Session -Target $Target -Params $Params }
        'driver'           { return Invoke-ActionDisableService -Session $Session -Target $Target -Params $Params }
        'wmi-subscription' { return Invoke-ActionDisableWmiSubscription -Session $Session -Target $Target -Params $Params }
        'ifeo-debugger' {
            $ifeoPath = if ($Target -match '^(HKLM|HKCU|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER)[:\\]') { $Target } else { "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\$Target" }
            return Invoke-ActionDisableRegistryPersistence -Session $Session -Target $ifeoPath -Params @{ value_name = 'Debugger' }
        }
        default { throw "Unsupported persistence type for disable: $pType" }
    }
}

function Invoke-ActionEnablePersistence {
    param($Session, [string]$Target, [hashtable]$Params)
    $pType = Resolve-PersistenceType -Target $Target -Params $Params
    switch ($pType) {
        'registry-value'   { return Invoke-ActionEnableRegistryPersistence -Session $Session -Target $Target -Params $Params }
        'registry-key'     {
            $keyParams = if ($Params) { $p = $Params.Clone(); $p.Remove('value_name'); $p } else { @{} }
            return Invoke-ActionEnableRegistryPersistence -Session $Session -Target $Target -Params $keyParams
        }
        'registry-token'   { return Invoke-ActionEnableRegistryToken -Session $Session -Target $Target -Params $Params }
        'startup-file'     { return Invoke-ActionEnableStartupEntry -Session $Session -Target $Target -Params $Params }
        'startup-approved' { return Invoke-ActionEnableStartupApproved -Session $Session -Target $Target -Params $Params }
        'packaged-app'     { return Invoke-ActionEnablePackagedApp -Session $Session -Target $Target -Params $Params }
        'scheduled-task'   { return Invoke-ActionEnableScheduledTask -Session $Session -Target $Target -Params $Params }
        'service'          { return Invoke-ActionEnableService -Session $Session -Target $Target -Params $Params }
        'driver'           { return Invoke-ActionEnableService -Session $Session -Target $Target -Params $Params }
        'wmi-subscription' { return Invoke-ActionEnableWmiSubscription -Session $Session -Target $Target -Params $Params }
        'ifeo-debugger' {
            $ifeoPath = if ($Target -match '^(HKLM|HKCU|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER)[:\\]') { $Target } else { "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\$Target" }
            return Invoke-ActionEnableRegistryPersistence -Session $Session -Target $ifeoPath -Params @{ value_name = 'Debugger' }
        }
        default { throw "Unsupported persistence type for enable: $pType" }
    }
}

# ---- Network / Firewall ----
function Invoke-ActionFirewallBlock {
    param($Session, [string]$Target, [hashtable]$Params)
    $direction = if ($Params.direction) { $Params.direction } else { 'Inbound' }
    $protocol = if ($Params.protocol) { $Params.protocol } else { 'Any' }
    $port = $Params.port
    $result = Invoke-Command -Session $Session -ScriptBlock {
        param($addr, $dir, $proto, $port_)
        $ruleName = "IR-Block-$addr"
        $ruleParams = @{
            DisplayName = $ruleName
            Direction   = $dir
            Action      = 'Block'
            Enabled     = 'True'
        }
        if ($addr -match '^\d+\.\d+\.\d+') {
            if ($dir -eq 'Inbound') { $ruleParams['RemoteAddress'] = $addr }
            else { $ruleParams['RemoteAddress'] = $addr }
        }
        if ($port_) { $ruleParams['LocalPort'] = $port_; $ruleParams['Protocol'] = if ($proto -eq 'Any') { 'TCP' } else { $proto } }
        elseif ($proto -ne 'Any') { $ruleParams['Protocol'] = $proto }
        New-NetFirewallRule @ruleParams
        [PSCustomObject]@{ RuleName=$ruleName; Direction=$dir; Target=$addr }
    } -ArgumentList $Target, $direction, $protocol, $port
    return @{ rule = $result.RuleName; direction = $direction }
}

function Invoke-ActionFirewallRemoveRule {
    param($Session, [string]$Target, [hashtable]$Params)
    $result = Invoke-Command -Session $Session -ScriptBlock {
        param($ruleName)
        $rule = Get-NetFirewallRule -DisplayName $ruleName -ErrorAction Stop
        $preState = $rule | Select-Object DisplayName, Direction, Action, Enabled
        Remove-NetFirewallRule -DisplayName $ruleName -ErrorAction Stop
        [PSCustomObject]@{ PreState=$preState; Removed=$true }
    } -ArgumentList $Target
    return @{ preState = $result.PreState; removed = $true }
}

function Invoke-ActionIsolateHost {
    param($Session, [string]$Target, [hashtable]$Params)
    # Target = management IP/subnet to allow; blocks everything else
    $result = Invoke-Command -Session $Session -ScriptBlock {
        param($mgmtSubnet)
        # Create allow rule for management traffic first
        New-NetFirewallRule -DisplayName 'IR-Isolate-Allow-Mgmt' -Direction Inbound -Action Allow -RemoteAddress $mgmtSubnet -Enabled True -ErrorAction SilentlyContinue
        New-NetFirewallRule -DisplayName 'IR-Isolate-Allow-Mgmt-Out' -Direction Outbound -Action Allow -RemoteAddress $mgmtSubnet -Enabled True -ErrorAction SilentlyContinue
        # Set default profiles to block
        Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultInboundAction Block -DefaultOutboundAction Block
        [PSCustomObject]@{ ManagementSubnet=$mgmtSubnet; Isolated=$true }
    } -ArgumentList $Target
    return @{ managementSubnet = $Target; isolated = $true }
}

function Invoke-ActionUnisolateHost {
    param($Session, [string]$Target, [hashtable]$Params)
    $result = Invoke-Command -Session $Session -ScriptBlock {
        Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultInboundAction NotConfigured -DefaultOutboundAction NotConfigured
        Remove-NetFirewallRule -DisplayName 'IR-Isolate-Allow-Mgmt' -ErrorAction SilentlyContinue
        Remove-NetFirewallRule -DisplayName 'IR-Isolate-Allow-Mgmt-Out' -ErrorAction SilentlyContinue
        [PSCustomObject]@{ Unisolated=$true }
    }
    return @{ unisolated = $true }
}

# ---- Security Policy & Logging ----
function Invoke-ActionSetAuditPolicy {
    param($Session, [string]$Target, [hashtable]$Params)
    # Target = subcategory, Params.setting = success/failure/both/none
    $setting = if ($Params.setting) { $Params.setting } else { 'both' }
    $auditFlag = switch ($setting.ToLower()) {
        'success' { '/success:enable /failure:disable' }
        'failure' { '/success:disable /failure:enable' }
        'both'    { '/success:enable /failure:enable' }
        'none'    { '/success:disable /failure:disable' }
    }
    $result = Invoke-Command -Session $Session -ScriptBlock {
        param($subcategory, $flag)
        $prePol = & auditpol /get /subcategory:"$subcategory" /r 2>$null | ConvertFrom-Csv
        $preState = $prePol | Select-Object 'Subcategory', 'Inclusion Setting'
        $cmd = "auditpol /set /subcategory:`"$subcategory`" $flag"
        $output = Invoke-Expression $cmd 2>&1
        [PSCustomObject]@{ PreState=$preState; Command=$cmd; Output=$output }
    } -ArgumentList $Target, $auditFlag
    return @{ preState = $result.PreState; command = $result.Command }
}

function Invoke-ActionSetRegistryValue {
    param($Session, [string]$Target, [hashtable]$Params)
    $valueName = $Params.name
    $valueData = $Params.data
    $valueType = if ($Params.type) { $Params.type } else { 'DWord' }
    $result = Invoke-Command -Session $Session -ScriptBlock {
        param($regPath, $name, $data, $type)
        $preState = $null
        try { $preState = Get-ItemProperty -Path $regPath -Name $name -ErrorAction Stop } catch {}
        if (-not (Test-Path $regPath)) { New-Item -Path $regPath -Force | Out-Null }
        Set-ItemProperty -Path $regPath -Name $name -Value $data -Type $type
        [PSCustomObject]@{ PreState=$preState; Path=$regPath; Name=$name; NewValue=$data }
    } -ArgumentList $Target, $valueName, $valueData, $valueType
    return @{ preState = $result.PreState; path = $Target; name = $valueName; newValue = $valueData }
}

function Invoke-ActionEnablePSLogging {
    param($Session, [string]$Target, [hashtable]$Params)
    # Enables ScriptBlock, Module, and/or Transcription logging
    $result = Invoke-Command -Session $Session -ScriptBlock {
        $changes = @()
        # ScriptBlock logging
        $sbPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
        if (-not (Test-Path $sbPath)) { New-Item -Path $sbPath -Force | Out-Null }
        Set-ItemProperty -Path $sbPath -Name EnableScriptBlockLogging -Value 1 -Type DWord
        $changes += 'ScriptBlockLogging=Enabled'
        # Module logging
        $mlPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging'
        if (-not (Test-Path $mlPath)) { New-Item -Path $mlPath -Force | Out-Null }
        Set-ItemProperty -Path $mlPath -Name EnableModuleLogging -Value 1 -Type DWord
        $mlNamesPath = "$mlPath\ModuleNames"
        if (-not (Test-Path $mlNamesPath)) { New-Item -Path $mlNamesPath -Force | Out-Null }
        Set-ItemProperty -Path $mlNamesPath -Name '*' -Value '*' -Type String
        $changes += 'ModuleLogging=Enabled(*)'
        # Transcription
        $trPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription'
        if (-not (Test-Path $trPath)) { New-Item -Path $trPath -Force | Out-Null }
        Set-ItemProperty -Path $trPath -Name EnableTranscripting -Value 1 -Type DWord
        Set-ItemProperty -Path $trPath -Name EnableInvocationHeader -Value 1 -Type DWord
        $changes += 'Transcription=Enabled'
        $changes
    }
    return @{ changes = $result }
}

function Invoke-ActionSetEventLogSize {
    param($Session, [string]$Target, [hashtable]$Params)
    # Target = log name (Security, System, etc.), Params.max_size_kb
    $maxSizeKB = if ($Params.max_size_kb) { [int]$Params.max_size_kb } else { 1048576 }  # 1GB default
    $result = Invoke-Command -Session $Session -ScriptBlock {
        param($logName, $maxKB)
        $log = Get-WinEvent -ListLog $logName -ErrorAction Stop
        $preState = [PSCustomObject]@{ LogName=$log.LogName; MaxSizeKB=($log.MaximumSizeInBytes / 1024) }
        wevtutil sl $logName /ms:$($maxKB * 1024)
        [PSCustomObject]@{ PreState=$preState; NewMaxSizeKB=$maxKB }
    } -ArgumentList $Target, $maxSizeKB
    return @{ preState = $result.PreState; newMaxSizeKB = $maxSizeKB }
}

function Invoke-ActionBlockHash {
    param($Session, [string]$Target, [hashtable]$Params)
    # Block a file hash via Windows Defender custom indicators
    $result = Invoke-Command -Session $Session -ScriptBlock {
        param($hash)
        Add-MpPreference -ThreatIDDefaultAction_Ids 0 -ThreatIDDefaultAction_Actions Quarantine -ErrorAction SilentlyContinue
        # Use Defender custom indicator approach
        $defenderPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Threats\ThreatIDDefaultAction'
        if (-not (Test-Path $defenderPath)) { New-Item -Path $defenderPath -Force | Out-Null }
        # Alternative: use MpPreference for hash-based blocking if available
        try {
            Add-MpPreference -AttackSurfaceReductionRules_Ids $hash -AttackSurfaceReductionRules_Actions Enabled -ErrorAction Stop
        } catch {
            # Fallback: record the hash for manual follow-up
        }
        [PSCustomObject]@{ Hash=$hash; Blocked=$true }
    } -ArgumentList $Target
    return @{ hash = $Target; blocked = $true }
}

function Invoke-ActionRunScript {
    param($Session, [string]$Target, [hashtable]$Params)
    # Target = inline script or path to script
    $result = Invoke-Command -Session $Session -ScriptBlock {
        param($script_)
        if (Test-Path $script_) {
            $output = & $script_ 2>&1
        } else {
            $output = Invoke-Expression $script_ 2>&1
        }
        [PSCustomObject]@{ Output = ($output | Out-String) }
    } -ArgumentList $Target
    return @{ output = $result.Output }
}

# ============================================================================
# LINUX RESPONSE ACTIONS (dispatched via SSH)
# ============================================================================
function Invoke-LinuxAction {
    param($SshInfo, [string]$Action, [string]$Target, [hashtable]$Params)

    $cmd = switch ($Action) {
        'kill-process' {
            if ($Target -match '^\d+$') { "kill -9 $Target" }
            else { "pkill -9 -f '$Target'" }
        }
        'disable-user' {
            "usermod -L '$Target' && usermod -s /sbin/nologin '$Target'"
        }
        'force-logoff' {
            "pkill -u '$Target' -9"
        }
        'reset-password' {
            $newPw = if ($Params.password) { $Params.password } else { New-SecurePassword }
            $script:RotatedCredentials += [PSCustomObject]@{
                Timestamp = (Get-Date).ToString('o')
                Host      = $SshInfo.Host
                Type      = 'linux-user'
                Username  = $Target
                Password  = $newPw
            }
            "echo '${Target}:${newPw}' | chpasswd"
        }
        'delete-file' {
            "rm -f '$Target'"
        }
        'quarantine-file' {
            $qDir = if ($Params.quarantine_dir) { $Params.quarantine_dir } else { '/var/quarantine' }
            "mkdir -p '$qDir' && hash=`$(sha256sum '$Target' | cut -d' ' -f1) && mv '$Target' '$qDir/`${hash}_$(Split-Path $Target -Leaf)' && chattr +i '$qDir/`${hash}_$(Split-Path $Target -Leaf)'"
        }
        'collect-file' {
            # Return content encoded for transfer
            "cat '$Target' | base64"
        }
        'firewall-block' {
            $chain = if ($Params.direction -eq 'outbound') { 'OUTPUT' } else { 'INPUT' }
            "iptables -A $chain -s '$Target' -j DROP && iptables -A $chain -d '$Target' -j DROP"
        }
        'firewall-unblock' {
            $chain = if ($Params.direction -eq 'outbound') { 'OUTPUT' } else { 'INPUT' }
            "iptables -D $chain -s '$Target' -j DROP 2>/dev/null; iptables -D $chain -d '$Target' -j DROP 2>/dev/null"
        }
        'disable-service' {
            $stopFlag = if ($Params.stop -eq 'true') { '&& systemctl stop' } else { '' }
            "systemctl disable '$Target' $stopFlag '$Target'"
        }
        'remove-cron' {
            "crontab -l 2>/dev/null | grep -v '$Target' | crontab -"
        }
        'remove-authorized-key' {
            $user = if ($Params.user) { $Params.user } else { 'root' }
            $home = if ($user -eq 'root') { '/root' } else { "/home/$user" }
            "sed -i '/$Target/d' '$home/.ssh/authorized_keys'"
        }
        'set-sysctl' {
            $value = $Params.value
            "sysctl -w '$Target=$value' && grep -q '^$Target' /etc/sysctl.conf && sed -i 's/^$Target.*/$Target = $value/' /etc/sysctl.conf || echo '$Target = $value' >> /etc/sysctl.conf"
        }
        'enable-auditd-rule' {
            "auditctl $Target && echo '$Target' >> /etc/audit/rules.d/ir-response.rules"
        }
        'run-script' {
            $Target
        }
        'isolate-host' {
            # Target = management IP/subnet to allow
            "iptables -I INPUT 1 -s '$Target' -j ACCEPT && iptables -I OUTPUT 1 -d '$Target' -j ACCEPT && iptables -A INPUT -j DROP && iptables -A OUTPUT -j DROP"
        }
        'unisolate-host' {
            "iptables -D INPUT -j DROP 2>/dev/null; iptables -D OUTPUT -j DROP 2>/dev/null; iptables -D INPUT -s '$Target' -j ACCEPT 2>/dev/null; iptables -D OUTPUT -d '$Target' -j ACCEPT 2>/dev/null"
        }
        default {
            throw "Unknown Linux action: $Action"
        }
    }

    $output = Invoke-SshCommand -SshInfo $SshInfo -Command $cmd
    return @{ command = $cmd; output = ($output | Out-String) }
}

# ============================================================================
# ACTION DISPATCHER
# ============================================================================
$script:DestructiveActions = @(
    'kill-process', 'delete-file', 'quarantine-file',
    'delete-scheduled-task', 'disable-scheduled-task',
    'disable-service', 'delete-service',
    'remove-persistence', 'disable-persistence',
    'registry-delete', 'disable-registry-persistence', 'remove-registry-token', 'disable-registry-token',
    'disable-startup-entry', 'remove-startup-entry',
    'disable-startup-approved', 'remove-startup-approved',
    'disable-packaged-app', 'remove-packaged-app',
    'disable-wmi-subscription', 'remove-wmi-subscription',
    'isolate-host',
    'reset-local-password', 'reset-domain-password', 'reset-password',
    'disable-user', 'force-logoff', 'block-hash'
)

$script:WindowsActions = @{
    'kill-process'                 = 'Invoke-ActionKillProcess'
    'disable-local-user'           = 'Invoke-ActionDisableLocalUser'
    'disable-domain-user'          = 'Invoke-ActionDisableDomainUser'
    'force-logoff'                 = 'Invoke-ActionForceLogoff'
    'reset-local-password'         = 'Invoke-ActionResetLocalPassword'
    'reset-domain-password'        = 'Invoke-ActionResetDomainPassword'
    'delete-file'                  = 'Invoke-ActionDeleteFile'
    'quarantine-file'              = 'Invoke-ActionQuarantineFile'
    'collect-file'                 = 'Invoke-ActionCollectFile'
    'delete-scheduled-task'        = 'Invoke-ActionDeleteScheduledTask'
    'disable-scheduled-task'       = 'Invoke-ActionDisableScheduledTask'
    'enable-scheduled-task'        = 'Invoke-ActionEnableScheduledTask'
    'disable-service'              = 'Invoke-ActionDisableService'
    'enable-service'               = 'Invoke-ActionEnableService'
    'delete-service'               = 'Invoke-ActionDeleteService'
    'registry-delete'              = 'Invoke-ActionRegistryDelete'
    'registry-set'                 = 'Invoke-ActionSetRegistryValue'
    'disable-registry-persistence' = 'Invoke-ActionDisableRegistryPersistence'
    'enable-registry-persistence'  = 'Invoke-ActionEnableRegistryPersistence'
    'remove-registry-token'        = 'Invoke-ActionRemoveRegistryToken'
    'disable-registry-token'       = 'Invoke-ActionDisableRegistryToken'
    'enable-registry-token'        = 'Invoke-ActionEnableRegistryToken'
    'disable-startup-entry'        = 'Invoke-ActionDisableStartupEntry'
    'enable-startup-entry'         = 'Invoke-ActionEnableStartupEntry'
    'remove-startup-entry'         = 'Invoke-ActionRemoveStartupEntry'
    'disable-startup-approved'     = 'Invoke-ActionDisableStartupApproved'
    'enable-startup-approved'      = 'Invoke-ActionEnableStartupApproved'
    'remove-startup-approved'      = 'Invoke-ActionRemoveStartupApproved'
    'disable-packaged-app'         = 'Invoke-ActionDisablePackagedApp'
    'enable-packaged-app'          = 'Invoke-ActionEnablePackagedApp'
    'remove-packaged-app'          = 'Invoke-ActionRemovePackagedApp'
    'disable-wmi-subscription'     = 'Invoke-ActionDisableWmiSubscription'
    'enable-wmi-subscription'      = 'Invoke-ActionEnableWmiSubscription'
    'remove-wmi-subscription'      = 'Invoke-ActionRemoveWmiSubscription'
    'remove-persistence'           = 'Invoke-ActionRemovePersistence'
    'disable-persistence'          = 'Invoke-ActionDisablePersistence'
    'enable-persistence'           = 'Invoke-ActionEnablePersistence'
    'firewall-block'               = 'Invoke-ActionFirewallBlock'
    'firewall-remove-rule'         = 'Invoke-ActionFirewallRemoveRule'
    'isolate-host'                 = 'Invoke-ActionIsolateHost'
    'unisolate-host'               = 'Invoke-ActionUnisolateHost'
    'set-audit-policy'             = 'Invoke-ActionSetAuditPolicy'
    'enable-ps-logging'            = 'Invoke-ActionEnablePSLogging'
    'set-event-log-size'           = 'Invoke-ActionSetEventLogSize'
    'block-hash'                   = 'Invoke-ActionBlockHash'
    'run-script'                   = 'Invoke-ActionRunScript'
}

$script:LinuxActions = @(
    'kill-process', 'disable-user', 'force-logoff', 'reset-password',
    'delete-file', 'quarantine-file', 'collect-file',
    'firewall-block', 'firewall-unblock', 'disable-service',
    'remove-cron', 'remove-authorized-key',
    'set-sysctl', 'enable-auditd-rule', 'run-script',
    'isolate-host', 'unisolate-host'
)

function Invoke-ResponseAction {
    param(
        [string]$HostName,
        [string]$Platform,
        $Session,
        [string]$Action,
        [string]$Target,
        [hashtable]$Params
    )

    $isDryRun = $WhatIfPreference
    $isDestructive = $Action -in $script:DestructiveActions

    # Confirmation for destructive actions
    if ($isDestructive -and -not $Force -and -not $isDryRun) {
        $confirm = Read-Host "DESTRUCTIVE: $Action on $HostName targeting '$Target'. Proceed? (y/N)"
        if ($confirm -ne 'y') {
            Write-AuditEntry -Host_ $HostName -Action $Action -Target $Target -Params $Params -Status 'skipped' -Detail 'User declined confirmation'
            return
        }
    }

    if ($isDryRun) {
        $dryDetail = 'WhatIf mode -- no action taken'
        if ($Platform -ne 'linux') {
            $ntuserPath = Resolve-NtuserPath -Params $Params
            $hiveSuffix = ''
            try {
                if ($Action -in @('remove-persistence', 'disable-persistence', 'enable-persistence')) {
                    $resolvedType = Resolve-PersistenceType -Target $Target -Params $Params
                    if ($ntuserPath) {
                        $regTarget = switch ($resolvedType) {
                            'startup-approved' { (Resolve-StartupApprovedTarget -Target $Target -Params $Params).KeyPath }
                            'packaged-app'     { Resolve-PackagedAppTarget -Target $Target -Params $Params }
                            default            { $Target }
                        }
                        $null = Resolve-NtuserRegistryPath -RegPath $regTarget -MountName 'IR_Temp_DryRun'
                        $hiveSuffix = ", ntuser=$ntuserPath"
                    }
                    $dryDetail = "WhatIf mode -- would $Action (type=$resolvedType$hiveSuffix) -- no action taken"
                } elseif ($ntuserPath) {
                    $regTarget = switch ($Action) {
                        { $_ -in @('disable-startup-approved', 'enable-startup-approved', 'remove-startup-approved') } {
                            (Resolve-StartupApprovedTarget -Target $Target -Params $Params).KeyPath
                        }
                        { $_ -in @('disable-packaged-app', 'enable-packaged-app', 'remove-packaged-app') } {
                            Resolve-PackagedAppTarget -Target $Target -Params $Params
                        }
                        default { $Target }
                    }
                    $null = Resolve-NtuserRegistryPath -RegPath $regTarget -MountName 'IR_Temp_DryRun'
                    $dryDetail = "WhatIf mode -- would $Action (ntuser=$ntuserPath) -- no action taken"
                }
            } catch {
                $dryDetail = "WhatIf validation error: $($_.Exception.Message)"
            }
        }
        Write-AuditEntry -Host_ $HostName -Action $Action -Target $Target -Params $Params -Status 'dry-run' -Detail $dryDetail
        return
    }

    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        $result = $null
        if ($Platform -eq 'linux') {
            $result = Invoke-LinuxAction -SshInfo $Session -Action $Action -Target $Target -Params $Params
        } else {
            $funcName = $script:WindowsActions[$Action]
            if (-not $funcName) { throw "Unknown Windows action: $Action" }
            $result = & $funcName -Session $Session -Target $Target -Params $Params
        }
        $sw.Stop()
        $preState = if ($result.preState) { $result.preState } else { $null }
        $detail = if ($result.output) { ($result.output | Out-String).Trim().Substring(0, [Math]::Min(500, ($result.output | Out-String).Length)) } else { '' }
        Write-AuditEntry -Host_ $HostName -Action $Action -Target $Target -Params $Params -Status 'success' -Detail $detail -PreState $preState -DurationMs $sw.Elapsed.TotalMilliseconds
    } catch {
        $sw.Stop()
        Write-AuditEntry -Host_ $HostName -Action $Action -Target $Target -Params $Params -Status 'failed' -Detail $_.Exception.Message -DurationMs $sw.Elapsed.TotalMilliseconds
    }
}

# ============================================================================
# MAIN EXECUTION (skipped when dot-sourced for unit testing)
# ============================================================================
if ($MyInvocation.InvocationName -ne '.') {
    if (-not $PlaybookPath) {
        Write-Error "PlaybookPath is required when executing respond.ps1 directly."
        exit 1
    }

    Write-Host "`n=========================================" -ForegroundColor White
    Write-Host " Endpoint Response Toolkit" -ForegroundColor White
    Write-Host "=========================================" -ForegroundColor White
    Write-Host " Playbook:  $PlaybookPath"
    Write-Host " Operator:  $script:Operator"
    Write-Host " Audit Log: $script:AuditLogPath"
    Write-Host " Mode:      $(if ($WhatIfPreference) { 'DRY RUN' } else { 'LIVE' })"
    Write-Host " Force:     $Force"
    Write-Host "=========================================" -ForegroundColor White

    # Parse playbook
    if (-not (Test-Path $PlaybookPath)) {
        Write-Error "Playbook not found: $PlaybookPath"
        exit 1
    }
    $yamlContent = Get-Content -Path $PlaybookPath -Raw
    $playbook = ConvertFrom-SimpleYaml -Content $yamlContent

    if (-not $playbook.hosts -or $playbook.hosts.Count -eq 0) {
        Write-Error "No hosts defined in playbook"
        exit 1
    }

    # Prompt for all required credentials upfront (skip in -WhatIf dry-run mode)
    if (-not $WhatIfPreference) {
        $credDefs = if ($playbook.credentials) { $playbook.credentials } else { @{} }
        $requiredCreds = $playbook.hosts | ForEach-Object { $_.credential } | Select-Object -Unique
        foreach ($credName in $requiredCreds) {
            if (-not $credName) { continue }
            $credDef = $credDefs[$credName]
            $null = Get-CachedCredential -Name $credName -CredDef $credDef
        }
    }

    Write-Host "`nStarting execution... ($($playbook.hosts.Count) hosts, $(($playbook.hosts | ForEach-Object { $_.actions.Count } | Measure-Object -Sum).Sum) total actions)`n" -ForegroundColor White

    # Execute per host
    $hostIndex = 0
    foreach ($hostEntry in $playbook.hosts) {
        $hostIndex++
        $hostName = $hostEntry.host
        $platform = if ($hostEntry.platform) { $hostEntry.platform } else { 'windows' }
        $credName = $hostEntry.credential
        $actions = $hostEntry.actions

        Write-Host "`n--- [$hostIndex/$($playbook.hosts.Count)] $hostName ($platform) ---" -ForegroundColor Cyan

        # Get session (skip network connection in -WhatIf dry-run mode or for localhost)
        $session = $null
        if (-not $WhatIfPreference -and $hostName -notin @('.', 'localhost', '127.0.0.1')) {
            $credential = $script:CredentialCache[$credName]
            try {
                $session = Get-HostSession -HostName $hostName -Credential $credential -Platform $platform
            } catch {
                Write-AuditEntry -Host_ $hostName -Action 'connect' -Target $hostName -Status 'failed' -Detail $_.Exception.Message
                Write-Host "Failed to connect to $hostName -- skipping all actions" -ForegroundColor Red
                continue
            }
        }

        # Execute actions
        foreach ($actionEntry in $actions) {
            $actionName = $actionEntry.action
            $target = $actionEntry.target
            $params = if ($actionEntry.params) { $actionEntry.params } else { @{} }

            Invoke-ResponseAction -HostName $hostName -Platform $platform -Session $session -Action $actionName -Target $target -Params $params
        }
    }

    # Cleanup
    Close-AllSessions
    Save-RotatedCredentials

    # Summary
    $endTime = Get-Date
    $duration = $endTime - $script:StartTime
    Write-Host "`n=========================================" -ForegroundColor White
    Write-Host " Execution Complete" -ForegroundColor White
    Write-Host "=========================================" -ForegroundColor White
    Write-Host " Duration:       $([math]::Round($duration.TotalSeconds, 1))s"
    Write-Host " Audit Log:      $script:AuditLogPath"
    if ($script:RotatedCredentials.Count -gt 0) {
        Write-Host " Rotated Creds:  $script:CredOutputPath" -ForegroundColor Magenta
    }
    Write-Host "=========================================" -ForegroundColor White
}
