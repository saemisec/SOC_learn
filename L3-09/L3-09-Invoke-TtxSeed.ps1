<#
.SYNOPSIS
    L3-09: leave the TRACES of a ransomware impact phase in the lab, so tabletop injects and the functional exercise
    (chapter sections 3.4 and 4) come with real alerts. Trace-only: nothing is encrypted, nothing spreads.

.DESCRIPTION
    !!! ISOLATED LAB ONLY (corp.internal, chapter L1-03). Refuses to run anywhere else. Snapshot first. !!!

    Parts:
      Stage   DC01 (or WS01/WS02), elevated   creates C:\L309Lab\Finance\<12 month folders> and C:\L309Lab\Payroll\<2 folders>
                                              with 5 dummy CSV files each (70 files, text "L309 LAB DUMMY DATA", no real data)
      Inject  any lab host                    writes a marker process: cmd.exe /d /c echo L309-INJECT-<Id>   (rule 103950)
                                              so the white cell can prove that an inject's evidence reached Wazuh
      Impact  same host as Stage, elevated    the traces of the impact phase, in this order:
                1. vssadmin create shadow /for=C:  (Windows Server only; on Windows 11 the step is skipped)
                   then deletes ONLY that shadow:  vssadmin delete shadows /shadow={id} /quiet        -> L2-02 102213
                2. a STRING test for bcdedit: cmd.exe /d /c echo bcdedit /set {default} recoveryenabled No
                   bcdedit itself is NOT run; the command line only trips rule 103930. This tests the rule,
                   not the behaviour (chapter section 3.4).                                            -> 103930
                3. five sc.exe stop calls for services that do not exist (L309-Dummy-*)               -> 103932, 103933
                4. renames every dummy file to <name>.siltw (delete+add in FIM)                       -> 103902, 103903, 103904
                5. writes SILTWAKE-README.txt into every folder (14 notes in a few seconds)           -> 103900, 103901
      Reveal  any                             prints what was done on this host, with exact UTC times
      Remove  any                             deletes C:\L309Lab and the state; nothing else was changed

    What is deliberately NOT done: encryption of any kind, deleting shadow copies the seed did not create, changing boot
    configuration, stopping real services, touching real shares (C:\Shares), GPO creation, lateral movement.
    Reason: the exercise needs the telemetry, not the damage. The GPO and SYSVOL steps of the scenario exist only as
    constructed sample events in the chapter (section 4).

    State: C:\ProgramData\L309Seed\state.json (Administrators and SYSTEM only).

.EXAMPLE
    # DC01, CORP\t0.admin, elevated Windows PowerShell 5.1. Snapshot pre_L309_<date> first (L1-03-pve-snapshots.sh).
    .\L3-09-Invoke-TtxSeed.ps1 -Part Stage
    .\L3-09-Invoke-TtxSeed.ps1 -Part Inject -Id INJ-02
    .\L3-09-Invoke-TtxSeed.ps1 -Part Impact
    .\L3-09-Invoke-TtxSeed.ps1 -Part Reveal
    .\L3-09-Invoke-TtxSeed.ps1 -Part Remove

.NOTES
    Chapter L3-09. Not executed in the writing environment. Needs L3-09-agent-conf-additions.xml (FIM on C:\L309Lab)
    and L3-09-wazuh-rules.xml on the manager for the FIM and note rules to fire.
    Sensitive data: none. The files contain a fixed dummy string.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Stage', 'Inject', 'Impact', 'Reveal', 'Remove')][string]$Part,
    [ValidatePattern('^[A-Z0-9-]{2,20}$')][string]$Id = 'TEST',
    [ValidateRange(0, 2000)][int]$DelayMs = 150
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$Domain   = 'corp.internal'
$Root     = 'C:\L309Lab'
$StateDir = 'C:\ProgramData\L309Seed'
$State    = Join-Path $StateDir 'state.json'
$Ext      = '.siltw'
$NoteName = 'SILTWAKE-README.txt'

function Assert-Lab([string[]]$Hosts) {
    $cs = Get-CimInstance Win32_ComputerSystem
    if ($cs.Domain -ne $Domain) { throw "Refusing: this host is in '$($cs.Domain)', not $Domain. LAB ONLY." }
    if ($Hosts -and $Hosts -notcontains $env:COMPUTERNAME) { throw "Refusing: runs on $($Hosts -join '/'), this is $env:COMPUTERNAME." }
}
function Assert-Elevated {
    $p = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run elevated.' }
}
function Get-Utc { (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss') + 'Z' }
function Get-State { if (Test-Path $State) { @(Get-Content $State -Raw | ConvertFrom-Json) } else { @() } }
function Add-State($obj) {
    if (-not (Test-Path $StateDir)) {
        New-Item -ItemType Directory -Path $StateDir | Out-Null
        & icacls.exe $StateDir /inheritance:r /grant:r 'BUILTIN\Administrators:(OI)(CI)F' 'NT AUTHORITY\SYSTEM:(OI)(CI)F' | Out-Null
    }
    $all = @(Get-State); $all += $obj
    ConvertTo-Json -InputObject @($all) -Depth 6 | Set-Content -Path $State -Encoding UTF8
}

$LabHosts = @('DC01', 'WS01', 'WS02')

switch ($Part) {

'Stage' {
    Assert-Lab $LabHosts; Assert-Elevated
    if (Test-Path $Root) { throw "$Root exists. Run -Part Remove first." }
    $months = 1..12 | ForEach-Object { '2027-{0:D2}' -f $_ }
    $folders = @($months | ForEach-Object { Join-Path "$Root\Finance" $_ }) + @("$Root\Payroll\2027-H1", "$Root\Payroll\2027-H2")
    $n = 0
    foreach ($f in $folders) {
        New-Item -ItemType Directory -Path $f -Force | Out-Null
        1..5 | ForEach-Object {
            $file = Join-Path $f ('L309-dummy-{0:D2}.csv' -f $_)
            Set-Content -Path $file -Value "L309 LAB DUMMY DATA,$(Split-Path $f -Leaf),$_" -Encoding ASCII
            $n++
        }
    }
    Add-State ([pscustomobject]@{ Part = 'Stage'; Host = $env:COMPUTERNAME; Utc = (Get-Utc); Folders = $folders.Count; Files = $n })
    Write-Host "Staged $n dummy files in $($folders.Count) folders under $Root. Wait 2-3 min for the FIM baseline before -Part Impact."
}

'Inject' {
    Assert-Lab $LabHosts
    $t = Get-Utc
    $marker = "L309-INJECT-$Id"
    $p = Start-Process -FilePath "$env:SystemRoot\System32\cmd.exe" -ArgumentList "/d /c echo $marker" -WindowStyle Hidden -Wait -PassThru
    Add-State ([pscustomobject]@{ Part = 'Inject'; Host = $env:COMPUTERNAME; Utc = $t; Marker = $marker; Exit = $p.ExitCode })
    Write-Host "[$t] marker $marker written (Wazuh rule 103950, filter: rule.groups:l309_exercise)."
}

'Impact' {
    Assert-Lab $LabHosts; Assert-Elevated
    if (-not (Test-Path $Root)) { throw "Run -Part Stage first." }
    $steps = @()

    # 1. own shadow copy, then delete only that one
    $os = (Get-CimInstance Win32_OperatingSystem).ProductType   # 1 = workstation, 2 = DC, 3 = server
    if ($os -ne 1) {
        $out = & vssadmin.exe create shadow /for=C: 2>&1 | Out-String
        $m = [regex]::Match($out, 'Shadow Copy ID:\s*(\{[0-9a-fA-F-]{36}\})')
        if ($m.Success) {
            $sid = $m.Groups[1].Value
            $t = Get-Utc
            & vssadmin.exe delete shadows "/shadow=$sid" /quiet | Out-Null
            $steps += [pscustomobject]@{ Utc = $t; Step = "vssadmin delete shadows /shadow=$sid /quiet (own shadow only)"; Exit = $LASTEXITCODE }
        } else {
            $steps += [pscustomobject]@{ Utc = (Get-Utc); Step = 'vssadmin create shadow failed; delete step skipped'; Exit = -1 }
            Write-Warning "vssadmin create shadow output:`n$out"
        }
    } else {
        $steps += [pscustomobject]@{ Utc = (Get-Utc); Step = 'workstation: vssadmin create shadow not available, step skipped'; Exit = 0 }
    }
    Start-Sleep -Milliseconds 800

    # 2. string test for 103930: bcdedit is NOT executed
    $t = Get-Utc
    Start-Process -FilePath "$env:SystemRoot\System32\cmd.exe" -ArgumentList '/d /c echo bcdedit /set {default} recoveryenabled No' -WindowStyle Hidden -Wait
    $steps += [pscustomobject]@{ Utc = $t; Step = 'cmd /c echo bcdedit /set {default} recoveryenabled No (string only)'; Exit = 0 }

    # 3. five stops of services that do not exist
    foreach ($s in 'L309-Dummy-SQL', 'L309-Dummy-Backup', 'L309-Dummy-Exchange', 'L309-Dummy-AV', 'L309-Dummy-Agent') {
        $t = Get-Utc
        & sc.exe stop $s 2>&1 | Out-Null
        $steps += [pscustomobject]@{ Utc = $t; Step = "sc.exe stop $s (service does not exist)"; Exit = $LASTEXITCODE }
        Start-Sleep -Milliseconds 400
    }

    # 4. rename files (FIM: delete + add)
    $t4 = Get-Utc
    $files = Get-ChildItem $Root -Recurse -File -Filter 'L309-dummy-*.csv'
    foreach ($f in $files) {
        Rename-Item -LiteralPath $f.FullName -NewName ($f.Name + $Ext)
        if ($DelayMs -gt 0) { Start-Sleep -Milliseconds $DelayMs }
    }
    $steps += [pscustomobject]@{ Utc = $t4; Step = "renamed $($files.Count) files to *$Ext"; Exit = 0 }

    # 5. notes in every folder
    $t5 = Get-Utc
    $note = @(
        'L309 LAB EXERCISE - NOT REAL. This file was written by L3-09-Invoke-TtxSeed.ps1.',
        'SILTWAKE is a fictional group invented for the handbook chapter L3-09.',
        'Nothing on this host was encrypted.'
    ) -join "`r`n"
    $dirs = Get-ChildItem $Root -Recurse -Directory | Where-Object { -not (Get-ChildItem $_.FullName -Directory) }
    foreach ($d in $dirs) { Set-Content -Path (Join-Path $d.FullName $NoteName) -Value $note -Encoding ASCII }
    $steps += [pscustomobject]@{ Utc = $t5; Step = "wrote $NoteName into $($dirs.Count) folders"; Exit = 0 }

    Add-State ([pscustomobject]@{ Part = 'Impact'; Host = $env:COMPUTERNAME; Steps = $steps
        Attack = 'T1490, T1489, T1486 traces only (ATT&CK v20.1)' })
    $steps | Format-Table -AutoSize | Out-Host
    Write-Host 'Done. Expected in Wazuh within ~1 min: 102213, 103930, 103933, 103903, 103904, 103901 (agent' $env:COMPUTERNAME ').'
}

'Reveal' {
    $s = Get-State
    if (-not $s) { Write-Host "Nothing recorded on $env:COMPUTERNAME." } else { ConvertTo-Json -InputObject @($s) -Depth 6 }
}

'Remove' {
    Assert-Lab $LabHosts; Assert-Elevated
    if (Test-Path $Root) { Remove-Item -LiteralPath $Root -Recurse -Force; Write-Host "Deleted $Root." }
    if (Test-Path $StateDir) {
        Copy-Item $State "$env:TEMP\L309-seed-$env:COMPUTERNAME.json" -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $StateDir -Recurse -Force
        Write-Host "State removed; copy for the exercise record: $env:TEMP\L309-seed-$env:COMPUTERNAME.json"
    }
}
}
