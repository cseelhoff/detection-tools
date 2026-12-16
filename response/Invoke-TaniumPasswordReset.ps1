<#
.SYNOPSIS
    Deploy a Tanium local password reset package to a Windows or Linux host and compute resulting passwords.
.DESCRIPTION
    Consolidated replacement for mass_reset_win_pass.ps1, mass_reset_linux_pass.ps1, and reset_win_pass.ps1.
    Derives the per-host secret key from TargetHost + MagicWord, dispatches the configured Tanium package,
    polls the Tanium Action Log for reset usernames, and prints the deterministic per-user passwords.
.PARAMETER TargetHost
    Target computer name as known to Tanium.
.PARAMETER MagicWord
    Shared secret seed used to derive the per-host secret key.
.PARAMETER Platform
    Target operating system: Windows (default PackageId 4904) or Linux (default PackageId 6961).
.PARAMETER ExcludeUsers
    Local usernames to exclude from password reset.
.PARAMETER PackageId
    Tanium package source_id override. Defaults to 4904 (Windows) or 6961 (Linux).
.PARAMETER ActionGroupId
    Tanium action group ID (default: 4).
.PARAMETER ApiBaseUrl
    Tanium REST API v2 base URL (defaults to $env:TANIUM_API_URL).
.PARAMETER ApiToken
    Tanium API session token (defaults to $env:TANIUM_API_TOKEN).
.PARAMETER PollWaitSeconds
    Seconds to wait before issuing and polling the action log question (default: 5).
.PARAMETER LinesToReturn
    Number of log lines to request from Tanium Action Log (default: 100).
.EXAMPLE
    .\response\Invoke-TaniumPasswordReset.ps1 -TargetHost WORKSTATION01 -Platform Windows -MagicWord 'seed'
.EXAMPLE
    .\response\Invoke-TaniumPasswordReset.ps1 -TargetHost ubuntu24 -Platform Linux -MagicWord 'seed' -ExcludeUsers @('root','ubuntu')
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)]
    [string]$TargetHost,

    [Parameter(Mandatory = $true)]
    [string]$MagicWord,

    [ValidateSet('Windows', 'Linux')]
    [string]$Platform = 'Windows',

    [string[]]$ExcludeUsers = @('DefaultAccount', 'Guest'),

    [int]$PackageId = 0,

    [int]$ActionGroupId = 4,

    [string]$ApiBaseUrl = $env:TANIUM_API_URL,

    [string]$ApiToken = $env:TANIUM_API_TOKEN,

    [int]$PollWaitSeconds = 5,

    [int]$LinesToReturn = 100
)

$ErrorActionPreference = 'Stop'

if ($PackageId -le 0) {
    $PackageId = if ($Platform -eq 'Linux') { 6961 } else { 4904 }
}

if ([string]::IsNullOrWhiteSpace($ApiBaseUrl)) {
    $ApiBaseUrl = 'https://tanium-api.example.com/api/v2'
}
$ApiBaseUrl = $ApiBaseUrl.TrimEnd('/')

$normalizedHost = $TargetHost.Trim().ToUpperInvariant()
$sha = [System.Security.Cryptography.SHA256]::Create()
try {
    $secretKeyRaw = "$normalizedHost$MagicWord"
    $secretBytes = [System.Text.Encoding]::UTF8.GetBytes($secretKeyRaw)
    $secretHash = $sha.ComputeHash($secretBytes)
    $secretKey = -join ($secretHash | ForEach-Object { $_.ToString('x2') })

    $actionName = "Mass $Platform Reset - $normalizedHost"
    $commaUsers = ($ExcludeUsers | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }) -join ','

    $body = @{
        name         = $actionName
        comment      = ''
        action_group = @{ id = $ActionGroupId }
        package_spec = @{
            source_id  = $PackageId
            parameters = @(
                @{ key = '$1'; value = $secretKey;  type = 1 }
                @{ key = '$2'; value = $commaUsers; type = 1 }
            )
        }
        target_group = @{
            and_flag = $true
            filters  = @(
                @{
                    sensor = @{
                        hash = '3409330187' # Computer Name sensor
                    }
                    operator         = 'Equal'
                    value            = $normalizedHost
                    value_type       = 'String'
                    ignore_case_flag = 1
                }
            )
        }
    } | ConvertTo-Json -Depth 10

    if (-not $PSCmdlet.ShouldProcess($normalizedHost, "Deploy Tanium $Platform password reset (PackageId=$PackageId)")) {
        return
    }

    if ([string]::IsNullOrWhiteSpace($ApiToken)) {
        throw 'Tanium API token is required. Pass -ApiToken or set $env:TANIUM_API_TOKEN.'
    }

    $headers = @{
        'Content-Type' = 'application/json'
        'session'      = $ApiToken
    }

    $actionUri = "$ApiBaseUrl/actions"
    Write-Host "Deploying $Platform password reset action to $normalizedHost (PackageId=$PackageId)..." -ForegroundColor Cyan
    $response = Invoke-RestMethod -Uri $actionUri -Method Post -Headers $headers -Body $body
    $actionId = $response.data.id
    Write-Host "Action deployed with ID: $actionId" -ForegroundColor Green

    Start-Sleep -Seconds $PollWaitSeconds

    $questionText = "Get Computer Name and Tanium Action Log[$actionId,$LinesToReturn] from all machines with Computer Name equals $normalizedHost"
    $questionBody = @{ query_text = $questionText } | ConvertTo-Json
    $questionUri = "$ApiBaseUrl/questions"
    $questionResponse = Invoke-RestMethod -Uri $questionUri -Method Post -Headers $headers -Body $questionBody
    $newQuestionId = $questionResponse.data.id
    Write-Host "Question issued (ID: $newQuestionId). Waiting for logs..." -ForegroundColor Cyan

    Start-Sleep -Seconds $PollWaitSeconds

    $resultsUri = "$ApiBaseUrl/result_data/question/$newQuestionId"
    $resultsResponse = Invoke-RestMethod -Uri $resultsUri -Method Get -Headers $headers
    $logText = $resultsResponse.data.result_sets.rows.data.text | Where-Object { $_ -match '^\d{3}\|' }
    $users = $logText |
        ForEach-Object { ($_ -split '\|', 2)[1] } |
        Where-Object { $_ -match '^[A-Za-z][A-Za-z0-9_-]{0,31}$' }

    foreach ($u in $users) {
        $upperUser = $u.ToUpperInvariant()
        $raw = "$upperUser$secretKey"
        $uBytes = [System.Text.Encoding]::UTF8.GetBytes($raw)
        $uHash = $sha.ComputeHash($uBytes)
        $hashHex = -join ($uHash | ForEach-Object { $_.ToString('x2') })
        $password = $hashHex.Substring(0, 16)
        Write-Host "Password for $normalizedHost \ ${upperUser}: $password"
    }
} finally {
    $sha.Dispose()
}
