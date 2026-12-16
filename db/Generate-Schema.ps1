<#
.SYNOPSIS
    Generates and validates db/publicddl.sql from the canonical db/table_definitions.json schema.
.DESCRIPTION
    Establishes db/table_definitions.json as the single source of truth for the PostgreSQL schema.
    Generates deterministic DDL matching db/import-to-psql.ps1 (including SystemSnapshots, all
    snapshot child tables with ON DELETE CASCADE, fileinventory, and unique_autorunsc_signer_path_cmdline).
    Run with -Check in CI or local verification to fail on any schema drift.
.PARAMETER TableDefinitionsPath
    Path to table_definitions.json (defaults to db/table_definitions.json next to this script).
.PARAMETER OutputPath
    Path to generated publicddl.sql (defaults to db/publicddl.sql next to this script).
.PARAMETER Check
    Verify that OutputPath matches the generated DDL without modifying it. Exits 1 on drift.
.EXAMPLE
    .\db\Generate-Schema.ps1
    .\db\Generate-Schema.ps1 -Check
#>
[CmdletBinding()]
param(
    [string]$TableDefinitionsPath = (Join-Path $PSScriptRoot 'table_definitions.json'),
    [string]$OutputPath = (Join-Path $PSScriptRoot 'publicddl.sql'),
    [switch]$Check
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $TableDefinitionsPath)) {
    throw "Schema source not found: $TableDefinitionsPath"
}

$rawJson = Get-Content -LiteralPath $TableDefinitionsPath -Raw -Encoding UTF8
$tables = $rawJson | ConvertFrom-Json

# Validate canonical table_definitions.json
$seenTables = @{}
$errors = [System.Collections.Generic.List[string]]::new()

foreach ($t in $tables) {
    $tName = ($t.name -replace '[^a-zA-Z0-9_]', '').ToLowerInvariant()
    if (-not $tName) {
        $errors.Add("Table with empty name encountered.")
        continue
    }
    if ($seenTables.ContainsKey($tName)) {
        $errors.Add("Duplicate table definition: $tName")
    }
    $seenTables[$tName] = $true

    $seenCols = @{ 'id' = $true; 'snapshotid' = $true }
    foreach ($col in @($t.columns)) {
        $cName = ([string]$col.name -replace '[^a-zA-Z0-9_]', '').ToLowerInvariant()
        if (-not $cName) {
            $errors.Add("Table '$tName' has an empty column name.")
            continue
        }
        if ($seenCols.ContainsKey($cName)) {
            $errors.Add("Table '$tName' has duplicate or reserved column: $cName")
        }
        $seenCols[$cName] = $true
        if ([string]::IsNullOrWhiteSpace([string]$col.type)) {
            $errors.Add("Table '$tName' column '$cName' has an empty SQL type.")
        }
    }
}

if ($errors.Count -gt 0) {
    Write-Error ("Schema validation failed:`n - " + ($errors -join "`n - "))
    exit 1
}

$sb = [System.Text.StringBuilder]::new()
[void]$sb.AppendLine('-- ============================================================================')
[void]$sb.AppendLine('-- AUTO-GENERATED FILE -- DO NOT EDIT MANUALLY')
[void]$sb.AppendLine('-- Source of truth : db/table_definitions.json')
[void]$sb.AppendLine('-- Generator       : db/Generate-Schema.ps1')
[void]$sb.AppendLine('-- Drift check     : pwsh ./db/Generate-Schema.ps1 -Check')
[void]$sb.AppendLine('-- ============================================================================')
[void]$sb.AppendLine('')
[void]$sb.AppendLine('-- Core snapshot index table')
[void]$sb.AppendLine('CREATE TABLE IF NOT EXISTS public.systemsnapshots (')
[void]$sb.AppendLine('    snapshotid SERIAL PRIMARY KEY,')
[void]$sb.AppendLine('    computername VARCHAR(255),')
[void]$sb.AppendLine('    snapshottime TIMESTAMP,')
[void]$sb.AppendLine('    machineuuid VARCHAR(64)')
[void]$sb.AppendLine(');')
[void]$sb.AppendLine('CREATE INDEX IF NOT EXISTS idx_systemsnapshots_uuid_time')
[void]$sb.AppendLine('    ON public.systemsnapshots (machineuuid, snapshottime DESC);')
[void]$sb.AppendLine('')

foreach ($t in $tables) {
    $tName = ($t.name -replace '[^a-zA-Z0-9_]', '').ToLowerInvariant()
    [void]$sb.AppendLine("CREATE TABLE IF NOT EXISTS public.$tName (")
    [void]$sb.AppendLine('    id SERIAL PRIMARY KEY,')
    [void]$sb.AppendLine('    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,')

    $cols = @($t.columns)
    for ($i = 0; $i -lt $cols.Count; $i++) {
        $cName = ([string]$cols[$i].name -replace '[^a-zA-Z0-9_]', '').ToLowerInvariant()
        $cType = ([string]$cols[$i].type).Trim()
        $comma = if ($i -lt ($cols.Count - 1)) { ',' } else { '' }
        [void]$sb.AppendLine("    $cName $cType$comma")
    }

    [void]$sb.AppendLine(');')
    [void]$sb.AppendLine("CREATE INDEX IF NOT EXISTS idx_${tName}_snapshotid ON public.$tName (snapshotid);")
    [void]$sb.AppendLine('')
}

[void]$sb.AppendLine('-- Bulk file inventory table (populated via COPY in db/import-to-psql.ps1)')
[void]$sb.AppendLine('CREATE TABLE IF NOT EXISTS public.fileinventory (')
[void]$sb.AppendLine('    id BIGSERIAL PRIMARY KEY,')
[void]$sb.AppendLine('    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,')
[void]$sb.AppendLine('    fullpath TEXT,')
[void]$sb.AppendLine('    filename VARCHAR(512),')
[void]$sb.AppendLine('    fileattributes INTEGER,')
[void]$sb.AppendLine('    filesize BIGINT DEFAULT 0')
[void]$sb.AppendLine(');')
[void]$sb.AppendLine('CREATE INDEX IF NOT EXISTS idx_fileinventory_snap ON public.fileinventory (snapshotid);')
[void]$sb.AppendLine('CREATE INDEX IF NOT EXISTS idx_fileinventory_name ON public.fileinventory (filename);')
[void]$sb.AppendLine('')
[void]$sb.AppendLine('-- Deduplicated autoruns lookup table (maintained by db/schema-migration.sql)')
[void]$sb.AppendLine('CREATE TABLE IF NOT EXISTS public.unique_autorunsc_signer_path_cmdline (')
[void]$sb.AppendLine('    id SERIAL PRIMARY KEY,')
[void]$sb.AppendLine('    signer VARCHAR(255),')
[void]$sb.AppendLine('    imagepath VARCHAR(255),')
[void]$sb.AppendLine('    launchstring VARCHAR(2048),')
[void]$sb.AppendLine('    short_launchstring VARCHAR(255)')
[void]$sb.AppendLine(');')

# Normalize to LF for deterministic cross-platform comparison
$generated = ($sb.ToString() -replace "`r`n", "`n")

if ($Check) {
    if (-not (Test-Path -LiteralPath $OutputPath)) {
        Write-Host "DRIFT: $OutputPath does not exist. Run db/Generate-Schema.ps1 to generate it." -ForegroundColor Red
        exit 1
    }
    $existing = ([System.IO.File]::ReadAllText($OutputPath, [System.Text.Encoding]::UTF8) -replace "`r`n", "`n")
    if ($existing -ne $generated) {
        Write-Host "DRIFT: $OutputPath is out of sync with $TableDefinitionsPath." -ForegroundColor Red
        Write-Host "Run 'pwsh ./db/Generate-Schema.ps1' to regenerate." -ForegroundColor Yellow
        exit 1
    }
    Write-Host "OK: $OutputPath matches $TableDefinitionsPath ($($tables.Count) snapshot tables + 3 core tables)." -ForegroundColor Green
    exit 0
}

[System.IO.File]::WriteAllText($OutputPath, $generated, (New-Object System.Text.UTF8Encoding($false)))
Write-Host "Generated $OutputPath from $TableDefinitionsPath ($($tables.Count) snapshot tables + 3 core tables)." -ForegroundColor Green
