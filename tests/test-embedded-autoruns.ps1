<#
.SYNOPSIS
    Read-only autoruns scanner validation and optional local binary comparison.
.DESCRIPTION
    Loads only the scanner function, not the full collector. Does not run remediation,
    mount registry hives globally, or enumerate unrelated collection data.
    Binary comparisons use the existing executable supplied by the caller; no downloads.
#>
[CmdletBinding()]
param(
    [string]$CollectorPath = (Join-Path (Split-Path -Parent $PSScriptRoot) 'collectors\windows-collector.ps1'),
    [string]$AutorunscPath,
    [string]$ReferencePath,
    [string]$OutputDirectory = (Join-Path $env:TEMP ('embedded-autoruns-' + [guid]::NewGuid().ToString('N')))
)
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
$null = New-Item -ItemType Directory -Path $OutputDirectory -Force
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($CollectorPath,[ref]$null,[ref]$parseErrors)
if ($parseErrors) { throw "Collector parse errors: $parseErrors" }
$fn = $ast.Find({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Invoke-EmbeddedAutoruns'
},$false)
if (-not $fn) { throw 'Embedded scanner function not found.' }
. ([scriptblock]::Create($fn.Extent.Text))

$schema = @('Time','Entry Location','Entry','Enabled','Category','Profile','Signer','Description','Company','Image Path','Version','Launch String','MD5','SHA-1','PESHA-1','PESHA-256','SHA-256','IMP')
$categories = @('Logon','Explorer','Internet Explorer','Scheduled Tasks','Services','Drivers','Codecs','Boot Execute','Image Hijacks','AppInit','Known DLLs','Winlogon','Winsock Providers','Print Monitors','LSA Providers','Network Providers','WMI','Office','Packaged Apps')
$clock = [Diagnostics.Stopwatch]::StartNew()
$scan = Invoke-EmbeddedAutoruns
$clock.Stop()
@($scan.Entries) | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $OutputDirectory 'embedded.json') -Encoding UTF8
@($scan.Errors) | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $OutputDirectory 'errors.json') -Encoding UTF8
if (-not $scan.Entries.Count) { throw 'Scanner returned no hashed entries; see errors.json.' }
foreach ($row in $scan.Entries) {
    if (($row.PSObject.Properties.Name -join '|') -cne ($schema -join '|')) { throw 'Autorunsc schema or property ordering changed.' }
    foreach ($property in $row.PSObject.Properties) {
        if ($property.Value -isnot [string]) { throw "Non-string Autorunsc value: $($property.Name)" }
    }
    if ($row.MD5 -notmatch '^[A-F0-9]{32}$' -or $row.'SHA-1' -notmatch '^[A-F0-9]{40}$' -or $row.'SHA-256' -notmatch '^[A-F0-9]{64}$') {
        throw "Invalid full-file hashes: $($row.'Image Path')"
    }
    if ($row.Category -notin $categories -or $row.Enabled -notin 'enabled','disabled') { throw 'Invalid category or enabled state.' }
}
$definitions = Get-Content (Join-Path $repoRoot 'db\table_definitions.json') -Raw | ConvertFrom-Json
$table = $definitions | Where-Object { $_.name -eq 'Autorunsc' }
if (-not $table) { throw 'Autorunsc table definition not found.' }
$missing = @($table.columns.name | Where-Object { $_ -notin $schema })
if ($missing) { throw "Table definition columns missing from Autorunsc output: $missing" }
$roundTrip = [pscustomobject]@{ Autorunsc = @($scan.Entries); AutorunscErrors = @($scan.Errors) } |
    ConvertTo-Json -Depth 9 | ConvertFrom-Json
if (@($roundTrip.Autorunsc).Count -ne $scan.Entries.Count) { throw 'Snapshot JSON round trip lost rows.' }

# Exercise the unchanged importer's actual mapping against an in-memory command,
# not a configured database (the importer deletes/reinserts snapshot rows).
$importAst = [System.Management.Automation.Language.Parser]::ParseFile(
    (Join-Path $repoRoot 'db\import-to-psql.ps1'),[ref]$null,[ref]$parseErrors)
if ($parseErrors) { throw "Importer parse errors: $parseErrors" }
$insert = $importAst.Find({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'InsertDataIntoTable'
},$false)
if (-not $insert) { throw 'Importer mapping function not found.' }
. ([scriptblock]::Create($insert.Extent.Text))
$history = [Collections.Generic.List[object]]::new()
$connection = [pscustomobject]@{ History = $history }
$connection | Add-Member ScriptMethod CreateCommand {
    $parameters = [pscustomobject]@{ Values = @{} }
    $parameters | Add-Member ScriptMethod AddWithValue { param($Name,$Value) $this.Values[$Name] = $Value }
    $parameters | Add-Member ScriptMethod Clear { $this.Values.Clear() }
    $command = [pscustomobject]@{ CommandText=''; Parameters=$parameters; History=$this.History }
    $command | Add-Member ScriptMethod ExecuteNonQuery {
        $this.History.Add([pscustomobject]@{ Sql=$this.CommandText; Values=$this.Parameters.Values.Clone() })
        return 0
    }
    $command | Add-Member ScriptMethod Dispose {}
    return $command
}
InsertDataIntoTable 'Autorunsc' $table.columns $roundTrip.Autorunsc 1
$insertions = @($history | Where-Object { $_.Sql.StartsWith('INSERT INTO public.Autorunsc ') })
if ($insertions.Count -ne $scan.Entries.Count) { throw 'Importer lost rows while binding Autorunsc parameters.' }
foreach ($statement in $insertions) {
    if ($statement.Values.Count -ne $table.columns.Count+1) { throw 'Importer parameter count changed.' }
    foreach ($column in $table.columns) {
        $name = '@' + ($column.name -replace '[^a-zA-Z0-9]','')
        if (-not $statement.Values.ContainsKey($name) -or $statement.Values[$name] -isnot [string]) {
            throw "Importer failed to bind a string parameter: $name"
        }
    }
}

# The malformed category must be captured, while a later category still runs.
$recovery = Invoke-EmbeddedAutoruns -Categories 'Not a category','Known DLLs' -CurrentUserOnly
if (-not @($recovery.Errors | Where-Object Category -eq 'Not a category').Count -or
    -not @($recovery.Entries | Where-Object Category -eq 'Known DLLs').Count) { throw 'Per-category error recovery failed.' }
$sample = $scan.Entries | Where-Object { $_.'Image Path' -eq "$env:WINDIR\System32\kernel32.dll" } | Select-Object -First 1
if ($sample) {
    foreach ($algorithm in @('MD5','SHA1','SHA256')) {
        $column = @{ MD5 = 'MD5'; SHA1 = 'SHA-1'; SHA256 = 'SHA-256' }[$algorithm]
        if ($sample.$column -ne (Get-FileHash -LiteralPath $sample.'Image Path' -Algorithm $algorithm).Hash) { throw "Hash mismatch: $algorithm" }
    }
    $signature = Get-AuthenticodeSignature -LiteralPath $sample.'Image Path'
    if ($signature.Status -eq 'Valid' -and -not $sample.Signer.StartsWith('(Verified) ')) { throw 'Valid Windows signature was not preserved.' }
}

function Invoke-ComparisonBinary([string]$Executable, [string]$Name) {
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = (Resolve-Path -LiteralPath $Executable).Path
    $start.Arguments = '-accepteula -a * -ct -s -h -nobanner *'
    $start.UseShellExecute = $false
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $process = [Diagnostics.Process]::new()
    $process.StartInfo = $start
    $file = [IO.File]::Create((Join-Path $OutputDirectory "$Name.stdout"))
    try {
        [void]$process.Start()
        $copy = $process.StandardOutput.BaseStream.CopyToAsync($file)
        $stderr = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit(600000)) {
            $process.Kill()
            $process.WaitForExit()
            throw "$Name exceeded the ten-minute comparison timeout."
        }
        [void]$copy.GetAwaiter().GetResult()
        $errorText = $stderr.GetAwaiter().GetResult()
        $errorText | Set-Content (Join-Path $OutputDirectory "$Name.stderr") -Encoding UTF8
        if ($process.ExitCode -ne 0) { throw "$Name exited $($process.ExitCode): $errorText" }
    } finally { $file.Dispose(); $process.Dispose() }
    $bytes = [IO.File]::ReadAllBytes((Join-Path $OutputDirectory "$Name.stdout"))
    $encoding = if ($bytes.Length -gt 1 -and ($bytes[1] -eq 0 -or ($bytes[0] -eq 255 -and $bytes[1] -eq 254))) {
        [Text.Encoding]::Unicode
    } else { [Text.Encoding]::UTF8 }
    $text = $encoding.GetString($bytes).TrimStart([char]0xfeff)
    $parsed = @($text | ConvertFrom-Csv -Delimiter "`t" | Where-Object { $_.MD5 -ne '' })
    if (-not $parsed.Count) { throw "$Name returned no parsed hashed rows; inspect the saved stdout." }
    $parsed | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $OutputDirectory "$Name.json") -Encoding UTF8
    return $parsed
}
function Compare-AutorunRows($Baseline, [string]$Name, [string]$Executable) {
    $counts = foreach ($category in $categories) {
        [pscustomobject]@{
            Category = $category
            Baseline = @($Baseline | Where-Object Category -eq $category).Count
            Embedded = @($scan.Entries | Where-Object Category -eq $category).Count
        }
    }
    $counts | Export-Csv (Join-Path $OutputDirectory "$Name-counts.csv") -NoTypeInformation
    # Match identities without collapsing repeated rows, e.g. KnownDlls 32/64 or multiple task actions.
    $index = @{}
    foreach ($row in $Baseline) {
        $key = @($row.Category,$row.Profile,$row.'Entry Location',$row.Entry) -join "`0"
        if (-not $index.ContainsKey($key)) { $index[$key] = [Collections.Generic.List[object]]::new() }
        $index[$key].Add($row)
    }
    $differences = [Collections.Generic.List[object]]::new()
    $matched = 0
    foreach ($row in $scan.Entries) {
        $key = @($row.Category,$row.Profile,$row.'Entry Location',$row.Entry) -join "`0"
        if (-not $index.ContainsKey($key) -or -not $index[$key].Count) {
            $differences.Add([pscustomobject]@{ Category=$row.Category; Entry=$row.Entry; Field='Embedded only'; Baseline=''; Embedded=$row.'Image Path' })
            continue
        }
        $candidates = $index[$key]
        $other = $candidates | Where-Object { $_.'Image Path' -eq $row.'Image Path' } | Select-Object -First 1
        if (-not $other) { $other = $candidates[0] }
        [void]$candidates.Remove($other)
        $matched++
        foreach ($field in $schema) {
            if ($row.$field -cne $other.$field) {
                $differences.Add([pscustomobject]@{ Category=$row.Category; Entry=$row.Entry; Field=$field; Baseline=$other.$field; Embedded=$row.$field })
            }
        }
    }
    foreach ($remaining in $index.Values) {
        foreach ($row in $remaining) {
            $differences.Add([pscustomobject]@{ Category=$row.Category; Entry=$row.Entry; Field='Baseline only'; Baseline=$row.'Image Path'; Embedded='' })
        }
    }
    $differences | Export-Csv (Join-Path $OutputDirectory "$Name-differences.csv") -NoTypeInformation
    [pscustomobject]@{
        Name=$Name
        Executable=(Resolve-Path -LiteralPath $Executable).Path
        SHA256=(Get-FileHash -LiteralPath $Executable -Algorithm SHA256).Hash
        FileVersion=(Get-Item -LiteralPath $Executable).VersionInfo.FileVersion
        BaselineRows=$Baseline.Count
        EmbeddedRows=$scan.Entries.Count
        MatchedIdentities=$matched
        Differences=$differences.Count
        ExactObservedParity=($differences.Count -eq 0)
    }
}
$comparisons = @()
if ($AutorunscPath) { $comparisons += Compare-AutorunRows (Invoke-ComparisonBinary $AutorunscPath 'binary') 'binary' $AutorunscPath }
if ($ReferencePath) { $comparisons += Compare-AutorunRows (Invoke-ComparisonBinary $ReferencePath 'reference') 'reference' $ReferencePath }
$summary = [pscustomobject]@{
    CollectorPath = (Resolve-Path -LiteralPath $CollectorPath).Path
    CollectorSHA256 = (Get-FileHash -LiteralPath $CollectorPath -Algorithm SHA256).Hash
    PowerShellVersion = $PSVersionTable.PSVersion.ToString()
    Is64BitProcess = [Environment]::Is64BitProcess
    CompletedUtc = [DateTime]::UtcNow.ToString('o')
    Entries = $scan.Entries.Count
    Errors = $scan.Errors.Count
    ImporterRowsValidated = $insertions.Count
    Seconds = [Math]::Round($clock.Elapsed.TotalSeconds,2)
    Elevated = ([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    ProfilesWithRows = @($scan.Entries.Profile | Sort-Object -Unique)
    Comparisons = $comparisons
    OutputDirectory = $OutputDirectory
}
$summary | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $OutputDirectory 'summary.json') -Encoding UTF8
$summary
