param(
    [string]$InputFile  = (Join-Path (Split-Path -Parent $PSScriptRoot) 'response\Reset-LocalWinPasswords.ps1'),
    [string]$OutputFile = (Join-Path (Split-Path -Parent $PSScriptRoot) 'tanium-mini.ps1')
)

$ErrorActionPreference = 'Stop'
$src = Get-Content -LiteralPath $InputFile -Raw
$tokens = $null
$errs = $null
[void][System.Management.Automation.Language.Parser]::ParseInput($src,[ref]$tokens,[ref]$errs)
if ($errs) { throw "Cannot minify invalid PowerShell: $errs" }

# Tokens keep strings (including C# here-strings) verbatim. Retain statement
# newlines: replacing them with semicolons breaks attributes and control flow.
$sb = [Text.StringBuilder]::new()
$end = 0
foreach ($token in $tokens) {
    if ($token.Kind -eq 'EndOfInput') { break }
    $start = $token.Extent.StartOffset
    $gap = if ($start -gt $end) { $src.Substring($end,$start-$end) } else { '' }
    if ($gap -match '\S') { throw 'Unexpected untokenized source text.' }
    if ($gap -and $sb.Length -and -not [char]::IsWhiteSpace($sb[$sb.Length-1])) {
        [void]$sb.Append(' ')
    }
    switch ($token.Kind) {
        'Comment' {
            if ($token.Extent.Text -match '[\r\n]') { [void]$sb.Append("`n") }
            else { [void]$sb.Append(' ') }
        }
        'NewLine' {
            while ($sb.Length -and $sb[$sb.Length-1] -eq ' ') { $sb.Length-- }
            if ($sb.Length -and $sb[$sb.Length-1] -ne "`n") { [void]$sb.Append("`n") }
        }
        default { [void]$sb.Append($token.Extent.Text) }
    }
    $end = $token.Extent.EndOffset
}
$out = $sb.ToString().Trim() + "`n"
[void][System.Management.Automation.Language.Parser]::ParseInput($out,[ref]$null,[ref]$errs)
if ($errs) { throw "Minified PowerShell failed parsing: $errs" }
Set-Content -LiteralPath $OutputFile -Value $out -Encoding UTF8 -NoNewline
Write-Host "Wrote $OutputFile ($($out.Length) chars)"
