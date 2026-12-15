<#
.SYNOPSIS
    L3-05 : Advanced malware analysis - YARA false-positive test on goodware (clean Windows + tools).

.DESCRIPTION
    Runs the L3-05 rules over a clean FLARE-VM (System32, SysWOW64, Program Files, Program Files (x86), C:\Tools)
    and classifies every hit by rule level, using the rule-name convention of L3-05-yara-rules.yar:
      *_Triage, *_Canary_*, *_Hunt_*   -> allowed tags (reported, do not fail the test)
      *_Family_*, *_Sample             -> FAIL: a family/sample rule must never match goodware
    Optionally runs "yr check" (YARA-X) for syntax compatibility if yr.exe is on PATH.

    Where : FLARE-VM (DESKTOP-FIN07, 172.16.98.20) inside MAL-NET, on a CLEAN snapshot (malnet_clean_20270628)
            or after rollback - never right after detonating a sample, or the sample becomes "goodware".
    Output: console + CSV (text only; safe for outbox-export).
    Exit  : 0 pass, 1 family/sample hit on goodware, 2 setup error.
    NOT run in the authoring environment.

.EXAMPLE
    & C:\Analysis\rules\L3-05-Test-YaraGoodware.ps1 -RulesPath C:\Analysis\rules\L3-05-yara-rules.yar -OutCsv C:\Analysis\out\l305-goodware.csv
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$RulesPath,
    [string[]]$Targets = @("$env:SystemRoot\System32", "$env:SystemRoot\SysWOW64", $env:ProgramFiles,
                           ${env:ProgramFiles(x86)}, 'C:\Tools'),
    [string]$OutCsv = 'C:\Analysis\out\l305-goodware.csv',
    [string]$YaraExe
)

$ErrorActionPreference = 'Stop'
$start = Get-Date

if (-not (Test-Path -LiteralPath $RulesPath)) { Write-Error "rules not found: $RulesPath"; exit 2 }
if (-not $YaraExe) {
    $cmd = Get-Command yara64.exe, yara.exe -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $cmd) { Write-Error 'yara64.exe / yara.exe not found on PATH; pass -YaraExe'; exit 2 }
    $YaraExe = $cmd.Source
}

# compile check: a syntax error must not look like "no hits"
$null = & $YaraExe -w $RulesPath $RulesPath 2>&1
if ($LASTEXITCODE -ne 0) { Write-Error "rules do not compile with $YaraExe"; exit 2 }

$targetsPresent = $Targets | Where-Object { $_ -and (Test-Path -LiteralPath $_) }
$fileCount = 0
foreach ($t in $targetsPresent) {
    $fileCount += (Get-ChildItem -LiteralPath $t -Recurse -File -Force -ErrorAction SilentlyContinue | Measure-Object).Count
}

$hits = New-Object System.Collections.Generic.List[object]
foreach ($t in $targetsPresent) {
    # -r recursive, -w no warnings; access-denied errors go to stderr and are ignored
    $lines = & $YaraExe -r -w $RulesPath $t 2>$null
    foreach ($line in $lines) {
        if ($line -match '^(\S+)\s+(.+)$') {
            $rule = $Matches[1]; $path = $Matches[2]
            $level = if ($rule -match '_Triage$') { 'triage' }
                     elseif ($rule -match '_Canary_') { 'canary' }
                     elseif ($rule -match '_Hunt_') { 'hunting' }
                     elseif ($rule -match '_Family_|_Sample$') { 'FAMILY/SAMPLE' }
                     else { 'unknown' }
            $hits.Add([pscustomobject]@{ rule = $rule; level = $level; path = $path; target = $t })
        }
    }
}

$outDir = Split-Path -Parent $OutCsv
if ($outDir -and -not (Test-Path -LiteralPath $outDir)) { New-Item -ItemType Directory -Force -Path $outDir | Out-Null }
$hits | Export-Csv -LiteralPath $OutCsv -NoTypeInformation -Encoding UTF8

$elapsed = (Get-Date) - $start
Write-Host ("== L3-05 goodware test {0:yyyy-MM-ddTHH:mm:ssZ} ==" -f (Get-Date).ToUniversalTime())
Write-Host "yara      : $YaraExe"
Write-Host "rules     : $RulesPath"
Write-Host "targets   : $($targetsPresent -join ', ')"
Write-Host ("files     : {0:N0} scanned in {1:hh\:mm\:ss}" -f $fileCount, $elapsed)
Write-Host "hits      : $($hits.Count)"
$hits | Where-Object { $_.level -in 'triage', 'canary', 'hunting' } | Group-Object rule | ForEach-Object {
    Write-Host ("  {0,-7} : {1,-36} {2}   (allowed: {0} tag)" -f $_.Group[0].level, $_.Name, $_.Count)
}
$bad = @($hits | Where-Object { $_.level -in 'FAMILY/SAMPLE', 'unknown' })
Write-Host "  FAMILY/SAMPLE hits : $($bad.Count)"
foreach ($b in $bad) { Write-Host "    FAIL  $($b.rule)  $($b.path)" -ForegroundColor Red }

$yr = Get-Command yr.exe -ErrorAction SilentlyContinue
if ($yr) {
    $chk = & $yr.Source check $RulesPath 2>&1
    Write-Host "yara-x    : yr check exit $LASTEXITCODE"
    $chk | ForEach-Object { Write-Host "            $_" }
} else {
    Write-Host 'yara-x    : yr.exe not found - compatibility NOT tested (write this in the report)'
}

if ($bad.Count -gt 0) {
    Write-Host 'RESULT    : FAIL (a family or sample rule matched goodware: fix the rule, rerun all three test sets)' -ForegroundColor Red
    exit 1
}
Write-Host 'RESULT    : PASS (no family or sample rule matched goodware)'
exit 0
