<#
.SYNOPSIS
    L2-02: run Eric Zimmerman's tools over one triage collection and write every result as CSV.

.DESCRIPTION
    Input : a folder that holds the volume tree of one host, e.g. ...\WS01-triage-20270118T110540Z\C
            (output of L2-02-collect-from-image.sh, a KAPE target collection, or L2-02-Collect-WinTriage.ps1).
    Output: <OutDir>\<tool>\*.csv, one sub folder per tool, plus
            <OutDir>\parse-log.txt   every command line, exit code, duration and tool version
            <OutDir>\PCA\pca.csv     Windows 11 22H2+ PCA files parsed by this script (no EZ tool for them)

    The script never writes into the collection. It reads hives and logs from there and lets each tool replay
    transaction logs in memory. SRUM is the exception: SRUDB.dat from a live system is usually "dirty", so the
    script copies the sru folder to <OutDir>\_work\sru first and, only if SrumECmd fails, runs esentutl recovery
    on that COPY.

    Tools are found by name anywhere under -EZRoot (Get-ZimmermanTools.ps1 layout changes between versions).
    Written against the 2026.11 releases (.NET 10 builds). SBECmd switches were not verified (chapter 10.4).

    Evidence is CONFIDENTIAL. The CSVs contain user names, paths, browsing and execution history.
    Keep <OutDir> inside the case folder on the encrypted volume.

.EXAMPLE
    # WS02 (analysis workstation in this chapter), Windows PowerShell 5.1, no elevation needed.
    # Run it as the analyst's own standard account. NOT as CORP\it.admin: that account is part of INC-2027-002.
    .\L2-02-Invoke-EZParse.ps1 -SourceRoot C:\Cases\INC-2027-002\work\WS01-triage-20270118T110540Z\C `
        -OutDir C:\Cases\INC-2027-002\parsed -EZRoot C:\Tools\EZ -Keywords bonuscalc,q4_bonus

.NOTES
    Chapter L2-02, section 3.7. Not executed in the writing environment. Read it before the first run.
    Exit code: 0 if every tool returned 0, 1 otherwise (see parse-log.txt).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string]$SourceRoot,
    [Parameter(Mandatory = $true)] [string]$OutDir,
    [string]$EZRoot = 'C:\Tools\EZ',
    [string[]]$Keywords = @()
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $SourceRoot -PathType Container)) { throw "SourceRoot not found: $SourceRoot" }
$src = (Resolve-Path -LiteralPath $SourceRoot).ProviderPath.TrimEnd('\')
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$out = (Resolve-Path -LiteralPath $OutDir).ProviderPath.TrimEnd('\')
if ($out.StartsWith($src, [StringComparison]::OrdinalIgnoreCase)) { throw 'OutDir must not be inside the collection.' }
$log = Join-Path $out 'parse-log.txt'
$script:failed = 0

function Write-Log([string]$text) {
    $line = '{0}  {1}' -f (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'), $text
    Add-Content -LiteralPath $log -Value $line -Encoding UTF8
    Write-Host $line
}

function Find-Tool([string]$exe) {
    $hit = Get-ChildItem -LiteralPath $EZRoot -Recurse -Filter $exe -File -ErrorAction SilentlyContinue |
           Sort-Object { $_.VersionInfo.FileVersion } -Descending | Select-Object -First 1
    if (-not $hit) { Write-Log "MISSING tool $exe under $EZRoot"; return $null }
    return $hit
}

function Invoke-Tool([string]$exe, [string[]]$arguments, [string]$label) {
    $tool = Find-Tool $exe
    if (-not $tool) { $script:failed++; return $false }
    $quoted = $arguments | ForEach-Object { if ($_ -match '\s') { '"{0}"' -f $_ } else { $_ } }
    Write-Log ("RUN   {0} {1} (version {2})" -f $tool.Name, ($quoted -join ' '), $tool.VersionInfo.FileVersion)
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $p = Start-Process -FilePath $tool.FullName -ArgumentList $quoted -NoNewWindow -Wait -PassThru `
         -RedirectStandardOutput (Join-Path $out "_stdout_$label.txt") -RedirectStandardError (Join-Path $out "_stderr_$label.txt")
    $sw.Stop()
    Write-Log ("EXIT  {0} code {1} in {2:n0} s" -f $label, $p.ExitCode, $sw.Elapsed.TotalSeconds)
    if ($p.ExitCode -ne 0) { $script:failed++; return $false }
    return $true
}

function Test-In([string]$rel) { Test-Path -LiteralPath (Join-Path $src $rel) }

Write-Log "START source $src -> $out, EZRoot $EZRoot, operator $env:USERDOMAIN\$env:USERNAME on $env:COMPUTERNAME"

# ---- Prefetch ----
if (Test-In 'Windows\Prefetch') {
    $args1 = @('-d', (Join-Path $src 'Windows\Prefetch'), '--csv', (Join-Path $out 'PECmd'), '-q', '--mp')
    if ($Keywords.Count -gt 0) { $args1 += @('-k', ($Keywords -join ',')) }
    Invoke-Tool 'PECmd.exe' $args1 'PECmd' | Out-Null
} else { Write-Log 'SKIP  Prefetch folder not in collection' }

# ---- Amcache ----
if (Test-In 'Windows\AppCompat\Programs\Amcache.hve') {
    Invoke-Tool 'AmcacheParser.exe' @('-f', (Join-Path $src 'Windows\AppCompat\Programs\Amcache.hve'), '-i',
        '--csv', (Join-Path $out 'Amcache'), '--mp') 'Amcache' | Out-Null
} else { Write-Log 'SKIP  Amcache.hve not in collection' }

# ---- Shimcache (AppCompatCache) from SYSTEM ----
if (Test-In 'Windows\System32\config\SYSTEM') {
    Invoke-Tool 'AppCompatCacheParser.exe' @('-f', (Join-Path $src 'Windows\System32\config\SYSTEM'),
        '--csv', (Join-Path $out 'AppCompatCache'), '-t') 'AppCompatCache' | Out-Null
} else { Write-Log 'SKIP  SYSTEM hive not in collection' }

# ---- $MFT and $J ----
$mft = Join-Path $src '$MFT'
if (Test-Path -LiteralPath $mft) {
    Invoke-Tool 'MFTECmd.exe' @('-f', $mft, '--csv', (Join-Path $out 'MFT'), '--csvf', 'MFT.csv') 'MFT' | Out-Null
    $j = Join-Path $src '$Extend\$J'
    if (Test-Path -LiteralPath $j) {
        Invoke-Tool 'MFTECmd.exe' @('-f', $j, '-m', $mft, '--csv', (Join-Path $out 'MFT'), '--csvf', 'UsnJrnl_J.csv') 'UsnJ' | Out-Null
    } else { Write-Log 'SKIP  $J not in collection' }
} else { Write-Log 'SKIP  $MFT not in collection' }

# ---- Event logs ----
if (Test-In 'Windows\System32\winevt\Logs') {
    Invoke-Tool 'EvtxECmd.exe' @('-d', (Join-Path $src 'Windows\System32\winevt\Logs'),
        '--csv', (Join-Path $out 'Evtx'), '--csvf', 'evtx.csv') 'Evtx' | Out-Null
} else { Write-Log 'SKIP  event logs not in collection' }

# ---- Registry (all hives in the collection) with a batch file ----
$recmd = Find-Tool 'RECmd.exe'
if ($recmd) {
    $batch = $null
    foreach ($b in 'Kroll_Batch.reb', 'DFIRBatch.reb') {
        $cand = Get-ChildItem -LiteralPath $recmd.DirectoryName -Recurse -Filter $b -File -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($cand) { $batch = $cand.FullName; break }
    }
    if ($batch) {
        Invoke-Tool 'RECmd.exe' @('--bn', $batch, '-d', $src, '--csv', (Join-Path $out 'RECmd')) 'RECmd' | Out-Null
    } else { Write-Log "MISSING RECmd batch file (Kroll_Batch.reb / DFIRBatch.reb) under $($recmd.DirectoryName)"; $script:failed++ }
}

# ---- ShellBags (UsrClass.dat, NTUSER.DAT) ----
if (Test-In 'Users') {
    Invoke-Tool 'SBECmd.exe' @('-d', (Join-Path $src 'Users'), '--csv', (Join-Path $out 'SBECmd')) 'SBECmd' | Out-Null
    # ---- LNK and Jump Lists ----
    Invoke-Tool 'LECmd.exe'  @('-d', (Join-Path $src 'Users'), '--csv', (Join-Path $out 'LECmd'), '-q') 'LECmd' | Out-Null
    Invoke-Tool 'JLECmd.exe' @('-d', (Join-Path $src 'Users'), '--csv', (Join-Path $out 'JLECmd'), '-q') 'JLECmd' | Out-Null
} else { Write-Log 'SKIP  Users folder not in collection' }

# ---- SRUM (on a working copy; recovery only if needed) ----
if (Test-In 'Windows\System32\sru\SRUDB.dat') {
    $work = Join-Path $out '_work\sru'
    New-Item -ItemType Directory -Force -Path $work | Out-Null
    Copy-Item -Path (Join-Path $src 'Windows\System32\sru\*') -Destination $work -Force
    $srumArgs = @('-f', (Join-Path $work 'SRUDB.dat'), '--csv', (Join-Path $out 'SRUM'))
    if (Test-In 'Windows\System32\config\SOFTWARE') { $srumArgs += @('-r', (Join-Path $src 'Windows\System32\config\SOFTWARE')) }
    $ok = Invoke-Tool 'SrumECmd.exe' $srumArgs 'SRUM'
    if (-not $ok) {
        Write-Log 'SRUM  first attempt failed: running esentutl /r sru /i on the WORKING COPY, then retrying'
        Push-Location $work
        try { & esentutl.exe /r sru /i | Out-File -Encoding utf8 (Join-Path $out '_esentutl_sru.txt') } finally { Pop-Location }
        $script:failed--
        Invoke-Tool 'SrumECmd.exe' $srumArgs 'SRUM_retry' | Out-Null
    }
} else { Write-Log 'SKIP  SRUDB.dat not in collection' }

# ---- PCA (Windows 11 22H2+). Plain text, pipe separated. Encoding differs between files: detect it. ----
$pcaDir = Join-Path $src 'Windows\appcompat\pca'
if (Test-Path -LiteralPath $pcaDir) {
    New-Item -ItemType Directory -Force -Path (Join-Path $out 'PCA') | Out-Null
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($f in Get-ChildItem -LiteralPath $pcaDir -File -Filter 'Pca*.txt') {
        $bytes = [IO.File]::ReadAllBytes($f.FullName)
        if ($bytes.Length -eq 0) { continue }
        $isUtf16 = ($bytes.Length -ge 2 -and (($bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE) -or $bytes[1] -eq 0))
        $enc = if ($isUtf16) { [Text.Encoding]::Unicode } else { [Text.Encoding]::GetEncoding(1252) }
        $n = 0
        foreach ($line in $enc.GetString($bytes) -split "`r?`n") {
            $line = $line.Trim([char]0xFEFF, ' ', [char]0)
            if (-not $line) { continue }
            $p = $line -split '\|'
            $n++
            if ($f.Name -like 'PcaAppLaunchDic*') {
                $rows.Add([pscustomobject]@{ SourceFile = $f.Name; Line = $n; TimeUtc = ($p | Select-Object -Last 1)
                    Path = $p[0]; RecordType = '-'; ProductName = '-'; Company = '-'; Version = '-'; Message = '-' })
            } else {
                $get = { param($i) if ($p.Count -gt $i -and $p[$i]) { $p[$i] } else { '-' } }
                $rows.Add([pscustomobject]@{ SourceFile = $f.Name; Line = $n; TimeUtc = (& $get 0)
                    Path = (& $get 2); RecordType = (& $get 1); ProductName = (& $get 3); Company = (& $get 4)
                    Version = (& $get 5); Message = (& $get 7) })
            }
        }
        Write-Log ("PCA   {0}: {1} lines, encoding {2}" -f $f.Name, $n, $enc.WebName)
    }
    $rows | Export-Csv -LiteralPath (Join-Path $out 'PCA\pca.csv') -NoTypeInformation -Encoding UTF8
} else { Write-Log 'SKIP  no PCA folder (Windows 10, Windows 11 before 22H2, or not collected)' }

Write-Log ("END   failures: {0}" -f $script:failed)
if ($script:failed -gt 0) { exit 1 } else { exit 0 }
