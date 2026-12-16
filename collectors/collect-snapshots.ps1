# Load inventory module
. (Join-Path $PSScriptRoot 'Invoke-Inventory.ps1')

# Load inventory (encrypted, plaintext, or legacy targetHosts.txt)
$inventoryEntries = Get-Inventory
$windowsHosts = $inventoryEntries | Where-Object { $_.Platform -eq 'windows' }

# For backward compatibility: build per-host credential + auth type lookup
$hostCredentials = @{}
$hostAuthTypes = @{}
foreach ($entry in $windowsHosts) {
    $hostCredentials[$entry.HostName] = $entry.Credential
    $hostAuthTypes[$entry.HostName] = $entry.AuthType
}
$targetHosts = @($windowsHosts | Select-Object -ExpandProperty HostName)

$winCollectorScript = Join-Path $PSScriptRoot 'windows-collector.ps1'
if (-not (Test-Path -LiteralPath $winCollectorScript)) {
    throw "Windows collector script not found: $winCollectorScript"
}

$autorunscScriptBlock = {
    param($targetHost, [pscredential]$creds, [string]$authType, [string]$collectorPath)
    write-host "targethost: $targetHost (auth: $authType)"

    # Detect if target is the local machine
    $localNames = @('localhost', '127.0.0.1', '::1', '.', $env:COMPUTERNAME, "$env:COMPUTERNAME.$env:USERDNSDOMAIN")
    try { $localNames += [System.Net.Dns]::GetHostName() } catch {}
    $isLocal = $targetHost -in $localNames
    $session = $null

    if ($isLocal) {
        write-host "  Running locally (no PSRemoting needed)"
    } elseif ($authType -in @('ssh-password', 'ssh-key', 'ssh-powershell')) {
        # Use SSH-based PSRemoting (PowerShell 7+) - no WinRM/Kerberos needed
        write-host "  Using PowerShell over SSH"
        $sshParams = @{
            HostName    = $targetHost
            UserName    = $creds.UserName
            Options     = @{ StrictHostKeyChecking = 'accept-new' }
            ErrorAction = 'Stop'
        }

        # For password-based SSH auth, use SSH_ASKPASS to pass credentials non-interactively
        $askPassFile = $null
        if ($authType -in @('ssh-password', 'ssh-powershell') -and $creds -is [PSCredential]) {
            $askPassFile = Join-Path $env:TEMP "ssh_askpass_$([guid]::NewGuid().ToString('N')).cmd"
            $plainPw = $creds.GetNetworkCredential().Password
            Set-Content -Path $askPassFile -Value "@echo off`necho $plainPw" -Force -NoNewline:$false
            $env:SSH_ASKPASS = $askPassFile
            $env:SSH_ASKPASS_REQUIRE = 'force'
            $env:DISPLAY = 'localhost:0'
        }

        if ($authType -eq 'ssh-key' -or ($creds -is [hashtable] -and $creds.KeyFile)) {
            $keyFile = if ($creds -is [hashtable]) { $creds.KeyFile } else { $null }
            if ($keyFile) { $sshParams['KeyFilePath'] = $keyFile }
        }
        try {
            $session = New-PSSession @sshParams
        } finally {
            # Clean up askpass file and env vars
            if ($askPassFile -and (Test-Path $askPassFile)) { Remove-Item $askPassFile -Force -ErrorAction SilentlyContinue }
            Remove-Item Env:\SSH_ASKPASS -ErrorAction SilentlyContinue
            Remove-Item Env:\SSH_ASKPASS_REQUIRE -ErrorAction SilentlyContinue
            Remove-Item Env:\DISPLAY -ErrorAction SilentlyContinue
        }
        if (!$session) {
            Write-Error "Failed to create SSH session to $targetHost`n"
            exit
        }
    } else {
        # WinRM-based PSRemoting (traditional)
        $session = New-PSSession -ComputerName $targetHost -Credential $creds
        if (!$session) {
            Write-Error "Failed to create a session to $targetHost`n"
            exit
        }
    }

    try {
        # Dispatch: run windows-collector.ps1 directly locally or via PSRemoting
        if ($isLocal) {
            $snapshotResults = & $collectorPath -ReturnObject $true
        } else {
            $snapshotResults = Invoke-Command -Session $session -FilePath $collectorPath -ArgumentList '', $true
        }

        # Copy the MFT CSV from remote host to local (for local, it's already here)
        $saveHostName = if ($targetHost -in @('.', 'localhost', '127.0.0.1')) { $env:COMPUTERNAME } else { $targetHost }
        $localCsvPath = ".\file-inventory_$($saveHostName).csv"
        if ($snapshotResults.FileInventoryCsvPath -and $snapshotResults.FileInventoryCount -gt 0) {
            if ($isLocal) {
                if ($snapshotResults.FileInventoryCsvPath -ne $localCsvPath) {
                    Copy-Item $snapshotResults.FileInventoryCsvPath $localCsvPath -Force -ErrorAction SilentlyContinue
                }
            } else {
                Copy-Item -Path $snapshotResults.FileInventoryCsvPath -Destination $localCsvPath -FromSession $session -Force -ErrorAction SilentlyContinue
            }
            Write-Host "  MFT inventory: $($snapshotResults.FileInventoryCount) files -> $localCsvPath"
        }

        $snapshotResults
    } finally {
        if ($session) {
            Remove-PSSession -Session $session -ErrorAction SilentlyContinue
        }
    }
}
$maxConcurrentJobs = 10

# Create an array to hold the job objects
$jobs = @()
$jobHostMap = @{}  # jobId -> hostname

$ReadFromFileScriptBlock = {
    param($targetHost)
    $json = Get-Content ".\system-info_$($targetHost).json" | ConvertFrom-Json
    $json
}

# Helper: serialize snapshot to JSON field-by-field to avoid ConvertTo-Json OOM on large objects
function Save-SnapshotJson {
    param($Result, [string]$FilePath)
    $sb = [System.Text.StringBuilder]::new(2 * 1024 * 1024)
    $null = $sb.Append('{')
    $first = $true
    foreach ($prop in $Result.PSObject.Properties) {
        if (-not $first) { $null = $sb.Append(',') }
        $first = $false
        $propName = $prop.Name -replace '"', '\"'
        $null = $sb.Append("`n`"$propName`": ")
        try {
            $json = $prop.Value | ConvertTo-Json -Depth 5 -Compress -WarningAction SilentlyContinue
            if ($null -eq $json) { $json = 'null' }
            $null = $sb.Append($json)
        } catch {
            $null = $sb.Append('null')
        }
    }
    $null = $sb.Append("`n}")
    [System.IO.File]::WriteAllText($FilePath, $sb.ToString(), [System.Text.Encoding]::UTF8)
}

# Compress snapshot files per host (JSON + MFT CSV -> single zip)
function Save-CompressedSnapshot {
    param([string]$HostName, [string]$JsonPath)
    $zipPath = $JsonPath -replace '\.json$', '.zip'
    $filesToZip = @($JsonPath)
    # Include MFT CSV if it exists
    $csvPath = Join-Path (Split-Path $JsonPath) "file-inventory_$($HostName).csv"
    if (Test-Path $csvPath) { $filesToZip += $csvPath }
    try {
        Compress-Archive -Path $filesToZip -DestinationPath $zipPath -Force
        $rawMB = [math]::Round(($filesToZip | Get-Item | Measure-Object -Property Length -Sum).Sum / 1MB, 1)
        $zipMB = [math]::Round((Get-Item $zipPath).Length / 1MB, 1)
        Write-Host "  Compressed: $zipMB MB (from $rawMB MB raw)" -ForegroundColor Gray
    } catch {
        Write-Host "  Compression failed: $($_.Exception.Message)" -ForegroundColor Yellow
    }
}

# Start a job for each target host
$targetHostsCount = $targetHosts.Count
$localResults = @{}  # hostname -> result for locally-run hosts
for ($i = 0; $i -lt $targetHostsCount; $i++) {
    $targetHost = $targetHosts[$i]
    $hostCred = $hostCredentials[$targetHost]
    $hostAuthType = $hostAuthTypes[$targetHost]
    write-host "running script on host: $targetHost"

    # Check if this is the local machine -- run synchronously
    $localNames = @('localhost', '127.0.0.1', '::1', '.', $env:COMPUTERNAME, "$env:COMPUTERNAME.$env:USERDNSDOMAIN")
    try { $localNames += [System.Net.Dns]::GetHostName() } catch {}
    $isLocalHost = $targetHost -in $localNames

    # SSH-based Windows hosts must also run synchronously (can't do SSH in Start-Job)
    $isSshWindows = $hostAuthType -in @('ssh-password', 'ssh-key', 'ssh-powershell')

    if ($isLocalHost) {
        Write-Host "  Detected localhost -- running collection directly (no PSRemoting)" -ForegroundColor Cyan
        try {
            $result = & $autorunscScriptBlock $targetHost $hostCred $hostAuthType $winCollectorScript
            $localResults[$targetHost] = $result
            Write-Host "  localhost collection complete" -ForegroundColor Green
        } catch {
            Write-Host "  localhost collection FAILED: $($_.Exception.Message)" -ForegroundColor Red
            $localResults[$targetHost] = $null
        }
        Write-Progress -Activity "Processing target hosts" -Status "$($i+1) of $targetHostsCount completed" -PercentComplete ((($i+1) / $targetHostsCount) * 100)
        continue
    }

    if ($isSshWindows) {
        Write-Host "  Using unified SSH collector (synchronous)" -ForegroundColor Cyan
        $sshCollector = Join-Path $PSScriptRoot 'ssh-collect.py'
        $outputFile = Join-Path (Get-Location) "system-info_$($targetHost).json"
        $sshUser = if ($hostCred -is [PSCredential]) { $hostCred.UserName } elseif ($hostCred -is [hashtable]) { $hostCred.UserName } else { 'Administrator' }
        $sshKey = if ($hostCred -is [hashtable] -and $hostCred.KeyFile) { $hostCred.KeyFile } else { $null }
        $sshPass = if ($hostCred -is [PSCredential]) { $hostCred.GetNetworkCredential().Password } elseif ($hostCred -is [hashtable]) { $hostCred.Password } else { $null }
        $prevSshPass = $env:SSH_COLLECT_PASSWORD
        try {
            $pyArgs = @($sshCollector, '--platform', 'windows', '--host', $targetHost, '--user', $sshUser, '--collector', $winCollectorScript, '--output', $outputFile)
            if ($sshKey) {
                $pyArgs += @('--key-file', $sshKey)
            } else {
                $env:SSH_COLLECT_PASSWORD = $sshPass
            }
            $result = & python @pyArgs 2>&1
            if ($LASTEXITCODE -eq 0) {
                Write-Host "  SSH collection complete" -ForegroundColor Green
                Save-CompressedSnapshot -HostName $targetHost -JsonPath $outputFile
            } else {
                Write-Host "  SSH collection FAILED: $result" -ForegroundColor Red
                $credName = ($inventoryEntries | Where-Object { $_.HostName -eq $targetHost } | Select-Object -First 1).CredentialName
                if ($credName) { Set-CredentialFailed -HostName $targetHost -CredentialName $credName }
            }
        } catch {
            Write-Host "  SSH collection FAILED: $($_.Exception.Message)" -ForegroundColor Red
            $credName = ($inventoryEntries | Where-Object { $_.HostName -eq $targetHost } | Select-Object -First 1).CredentialName
            if ($credName) { Set-CredentialFailed -HostName $targetHost -CredentialName $credName }
        } finally {
            if ($null -eq $prevSshPass) {
                Remove-Item Env:\SSH_COLLECT_PASSWORD -ErrorAction SilentlyContinue
            } else {
                $env:SSH_COLLECT_PASSWORD = $prevSshPass
            }
        }
        Write-Progress -Activity "Processing target hosts" -Status "$($i+1) of $targetHostsCount completed" -PercentComplete ((($i+1) / $targetHostsCount) * 100)
        continue
    }

    # Remote host -- use Start-Job for parallel execution
    # If there are 10 or more running jobs, wait for one to finish
    while (($jobs | Where-Object { $_.State -eq 'Running' }).Count -ge $maxConcurrentJobs) {
        # Wait for any job to finish
        $finishedJob = Get-Job | Wait-Job -Any
        # Remove the finished job from the jobs array
        $jobs = $jobs | Where-Object { $_.Id -ne $finishedJob.Id }
    }
    # Start a new job with per-host credentials
    $job = Start-Job -ScriptBlock $autorunscScriptBlock -ArgumentList @($targetHost, $hostCred, $hostAuthType, $winCollectorScript)
    $jobs += $job
    $jobHostMap[$job.Id] = $targetHost
    #$jobs += Start-Job -ScriptBlock $ReadFromFileScriptBlock -ArgumentList @($targetHost)

    # Update the progress bar
    Write-Progress -Activity "Processing target hosts" -Status "$($i+1) of $targetHostsCount completed" -PercentComplete ((($i+1) / $targetHostsCount) * 100)
}
if ($jobs.Count -gt 0) { $jobs | Wait-Job }
$failedHosts = @()

# Process local results first
foreach ($hostName in $localResults.Keys) {
    $result = $localResults[$hostName]
    $saveHostName = if ($hostName -in @('.', 'localhost', '127.0.0.1')) { $env:COMPUTERNAME } else { $hostName }
    if ($result) {
        try {
            $outPath = Join-Path (Get-Location) "system-info_$($saveHostName).json"
            Save-SnapshotJson -Result $result -FilePath $outPath
            $sizeMB = [math]::Round((Get-Item $outPath).Length / 1MB, 1)
            Write-Host "OK: $hostName -> system-info_$($saveHostName).json ($sizeMB MB)" -ForegroundColor Green
            Save-CompressedSnapshot -HostName $saveHostName -JsonPath $outPath
        } catch {
            Write-Host "FAILED: $hostName -- JSON save error: $($_.Exception.Message)" -ForegroundColor Red
            $failedHosts += $hostName
        }
    } else {
        Write-Host "FAILED: $hostName (local collection returned no data)" -ForegroundColor Red
        $failedHosts += $hostName
    }
}
# Process remote job results
foreach ($job in $jobs) {
    $hostName = $jobHostMap[$job.Id]
    if ($job.State -eq 'Failed') {
        Write-Host "FAILED: $hostName -- $($job.ChildJobs[0].JobStateInfo.Reason)" -ForegroundColor Red
        $failedHosts += $hostName
        $credName = ($inventoryEntries | Where-Object { $_.HostName -eq $hostName } | Select-Object -First 1).CredentialName
        if ($credName) { Set-CredentialFailed -HostName $hostName -CredentialName $credName }
        continue
    }
    try {
        $result = Receive-Job -Job $job -ErrorAction Stop
        $outPath = Join-Path (Get-Location) "system-info_$($hostName).json"
        Save-SnapshotJson -Result $result -FilePath $outPath
        $sizeMB = [math]::Round((Get-Item $outPath).Length / 1MB, 1)
        Write-Host "OK: $hostName -> system-info_$($hostName).json ($sizeMB MB)" -ForegroundColor Green
        Save-CompressedSnapshot -HostName $hostName -JsonPath $outPath
    } catch {
        Write-Host "FAILED: $hostName -- $($_.Exception.Message)" -ForegroundColor Red
        $failedHosts += $hostName
        $credName = ($inventoryEntries | Where-Object { $_.HostName -eq $hostName } | Select-Object -First 1).CredentialName
        if ($credName) { Set-CredentialFailed -HostName $hostName -CredentialName $credName }
    }
}

# ---- Linux Host Collection (via ssh-collect.py) ----
$linuxHosts = @($inventoryEntries | Where-Object { $_.Platform -eq 'linux' })
$linuxSucceeded = 0
$linuxFailed = 0
if ($linuxHosts.Count -gt 0) {
    Write-Host "`n--- Linux Hosts ($($linuxHosts.Count)) ---" -ForegroundColor Cyan
    $sshCollector = Join-Path $PSScriptRoot 'ssh-collect.py'
    $linuxCollector = Join-Path $PSScriptRoot 'linux-collector.py'
    foreach ($lhost in $linuxHosts) {
        $hostName = $lhost.HostName
        $outputFile = Join-Path (Get-Location) "system-info_$($hostName).json"
        # Determine auth: password or key
        $auth = ''
        if ($lhost.AuthType -eq 'ssh-key' -and $lhost.KeyFile) {
            $auth = "KEY:$($lhost.KeyFile)"
        } elseif ($lhost.Credential -is [hashtable]) {
            # SSH info dict
            $auth = if ($lhost.Credential.KeyFile) { "KEY:$($lhost.Credential.KeyFile)" } else { '' }
        }
        if (-not $auth) {
            # Get password from the credential
            $cred = $lhost.Credential
            if ($cred -is [PSCredential]) {
                $auth = $cred.GetNetworkCredential().Password
            } elseif ($cred -is [hashtable] -and $cred.Password) {
                $auth = $cred.Password
            } else {
                # Try to get from inventory credentials
                $credName = $lhost.CredentialName
                $invCreds = (Get-Content (Join-Path $PSScriptRoot 'inventory.yml') -Raw | ConvertFrom-InventoryYaml).credentials
                if ($invCreds -and $invCreds[$credName]) {
                    $auth = $invCreds[$credName].password
                    if (-not $auth -and $invCreds[$credName].key_file) {
                        $auth = "KEY:$($invCreds[$credName].key_file)"
                    }
                }
            }
        }
        $user = if ($lhost.Credential -is [PSCredential]) { $lhost.Credential.UserName } `
                elseif ($lhost.Credential -is [hashtable]) { $lhost.Credential.UserName } `
                else { 'root' }
        
        Write-Host "  Collecting: $hostName ($user)..." -NoNewline
        $prevSshPass = $env:SSH_COLLECT_PASSWORD
        try {
            $pyArgs = @($sshCollector, '--platform', 'linux', '--host', $hostName, '--user', $user, '--collector', $linuxCollector, '--output', $outputFile)
            if ($auth.StartsWith('KEY:')) {
                $pyArgs += @('--key-file', $auth.Substring(4))
            } else {
                $env:SSH_COLLECT_PASSWORD = $auth
            }
            $result = & python @pyArgs 2>&1
            if ($LASTEXITCODE -eq 0) {
                Write-Host " OK" -ForegroundColor Green
                $linuxSucceeded++
            } else {
                Write-Host " FAILED" -ForegroundColor Red
                Write-Host "    $result" -ForegroundColor Red
                $linuxFailed++
                $failedHosts += $hostName
            }
        } finally {
            if ($null -eq $prevSshPass) {
                Remove-Item Env:\SSH_COLLECT_PASSWORD -ErrorAction SilentlyContinue
            } else {
                $env:SSH_COLLECT_PASSWORD = $prevSshPass
            }
        }
    }
}

# Summary
$totalHosts = $targetHostsCount + $linuxHosts.Count
$totalSucceeded = ($targetHostsCount - $failedHosts.Count) + $linuxSucceeded
Write-Host "`n=========================================" -ForegroundColor White
Write-Host " Collection Complete" -ForegroundColor White
Write-Host "=========================================" -ForegroundColor White
Write-Host " Windows: $($targetHostsCount - ($failedHosts | Where-Object { $_ -notin ($linuxHosts.HostName) }).Count) / $targetHostsCount"
Write-Host " Linux:   $linuxSucceeded / $($linuxHosts.Count)"
Write-Host " Total:   $totalSucceeded / $totalHosts"
if ($failedHosts.Count -gt 0) {
    Write-Host " Failed:  $($failedHosts -join ', ')" -ForegroundColor Red
}
Write-Host "=========================================" -ForegroundColor White
