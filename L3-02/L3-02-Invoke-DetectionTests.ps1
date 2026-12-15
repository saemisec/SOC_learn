<#
.SYNOPSIS
    L3-02: generate the true-positive and benign telemetry for detections DE-2027-001, -002, -004, -005 (chapter
    sections 3.5 - 3.9), install / remove the simulated inventory agent of the scenario (chapter 4), and run the
    regression set of encoded-PowerShell true positives.

.DESCRIPTION
    !!! ISOLATED LAB ONLY (corp.internal, chapter L1-03). Refuses to run anywhere else. !!!

    Every action produces the TELEMETRY of a technique with a harmless effect:
      D1  reg.exe save of the SAM hive to C:\ProgramData\L302Test, deleted again within the same run.
          SENSITIVE: for a few seconds the file holds the local account hashes of this host. The folder is locked to
          Administrators/SYSTEM and the file is removed in a finally block. Never copy it anywhere.
      D2  a Defender exclusion for an EMPTY test folder, then for C:\Users\Public\ (broad), both removed at the end.
          While they exist, Defender does not scan those folders: run, check, remove. Nothing is placed in them.
      D4  fDenyTSConnections set to 0 and restored to its previous value. The firewall is not touched, so RDP does not
          become reachable from the attacker segment (MikroTik blocks it anyway, L1-03).
      D5  comsvcs.dll MiniDump of a NOTEPAD process this script starts (never LSASS). The command line has the same shape
          as an LSASS dump, which is all the detection looks at. Defender may block or flag it; Sysmon 1 is written
          before that. The dump file is deleted.
      Noise / NoiseRemove   the CORP-IT inventory agent of the scenario (CHG-2027-026): a SYSTEM task every 10 minutes
          that runs an encoded launcher for C:\Program Files\CorpInventory\inv.ps1 (reads OS version and hotfixes,
          writes C:\ProgramData\CorpInventory\inv.json).
      Regression   five encoded-PowerShell true positives (TP-SCHTASK, TP-CMD, TP-WMI, TP-MIMIC, TP-SLASH). The encoded
          command is "whoami" (or the inventory launcher + ";whoami").
      Remove   delete everything this script created on this host (state in C:\ProgramData\L302Test\state.json).

    Snapshot first: pre_L302_<date> with L1-03-pve-snapshots.sh.

.EXAMPLE
    # WS02, CORP\it.admin, elevated (chapter 3.5 - 3.9)
    .\L3-02-Invoke-DetectionTests.ps1 -Action D1 -Mode TP
    .\L3-02-Invoke-DetectionTests.ps1 -Action D1 -Mode Benign
    .\L3-02-Invoke-DetectionTests.ps1 -Action All -Mode Both
    # DC01, WS01, WS02 (scenario, chapter 4)
    .\L3-02-Invoke-DetectionTests.ps1 -Action Noise
    # WS02 (scenario regression set)
    .\L3-02-Invoke-DetectionTests.ps1 -Action Regression
    .\L3-02-Invoke-DetectionTests.ps1 -Action Remove

.NOTES
    Chapter L3-02. Windows PowerShell 5.1. Not executed in the writing environment.
    The Linux detection DE-2027-003 is simulated with L3-02-detection-tests-linux.sh on SRV-LNX01.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('D1', 'D2', 'D4', 'D5', 'All', 'Noise', 'NoiseRemove', 'Regression', 'Remove')][string]$Action,
    [ValidateSet('TP', 'Benign', 'Both')][string]$Mode = 'Both'
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$Domain    = 'corp.internal'
$TestDir   = 'C:\ProgramData\L302Test'
$StateFile = Join-Path $TestDir 'state.json'
$InvDir    = 'C:\Program Files\CorpInventory'
$InvTask   = 'Inventory-Agent'
$InvPath   = '\CORP-IT\'
$PsExe     = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
# The exact blob that rule 103250 and the Sigma filter of DE-2027-006 expect. Computed below and compared.
$InvLauncher = "& 'C:\Program Files\CorpInventory\inv.ps1'"
$InvBlobBook = 'JgAgACcAQwA6AFwAUAByAG8AZwByAGEAbQAgAEYAaQBsAGUAcwBcAEMAbwByAHAASQBuAHYAZQBuAHQAbwByAHkAXABpAG4AdgAuAHAAcwAxACcA'
$WhoamiBlob  = 'dwBoAG8AYQBtAGkA'   # "whoami" in UTF-16LE, base64

function Assert-Lab {
    $cs = Get-CimInstance Win32_ComputerSystem
    if ($cs.Domain -ne $Domain) { throw "Refusing: this host is in '$($cs.Domain)', not $Domain. LAB ONLY." }
    $p = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run elevated.' }
}

function Initialize-TestDir {
    if (-not (Test-Path $TestDir)) {
        New-Item -ItemType Directory -Path $TestDir | Out-Null
        & icacls.exe $TestDir /inheritance:r /grant:r 'BUILTIN\Administrators:(OI)(CI)F' 'NT AUTHORITY\SYSTEM:(OI)(CI)F' | Out-Null
    }
}

function Add-State([string]$Kind, [string]$Value) {
    Initialize-TestDir
    $all = @()
    if (Test-Path $StateFile) { $all = @(Get-Content $StateFile -Raw | ConvertFrom-Json) }
    $all += [pscustomobject]@{ Kind = $Kind; Value = $Value; Utc = (Get-Date).ToUniversalTime().ToString('s') + 'Z' }
    ConvertTo-Json -InputObject @($all) -Depth 3 | Set-Content -Path $StateFile -Encoding UTF8
}

function Write-Step([string]$Text) {
    Write-Host ("{0:yyyy-MM-dd HH:mm:ss}Z  {1}" -f (Get-Date).ToUniversalTime(), $Text)
}

function ConvertTo-EncodedCommand([string]$Text) {
    [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($Text))
}

# ------------------------------------------------------------------------------------------------ DE-2027-001
function Invoke-D1([string]$M) {
    Initialize-TestDir
    if ($M -in 'TP', 'Both') {
        $hiv = Join-Path $TestDir 'sam.hiv'
        try {
            Write-Step 'D1 TP: reg.exe save HKLM\SAM (deleted immediately)'
            & reg.exe save HKLM\SAM $hiv /y | Out-Null
            Write-Step 'D1 TP: REG.EXE SAVE "HKLM\SECURITY" from cmd.exe, upper case'
            & cmd.exe /c "REG.EXE SAVE `"HKLM\SECURITY`" $TestDir\sec.hiv /Y" | Out-Null
        } finally {
            Remove-Item -Path $hiv, (Join-Path $TestDir 'sec.hiv') -Force -ErrorAction SilentlyContinue
            Write-Step 'D1 TP: hive copies removed'
        }
    }
    if ($M -in 'Benign', 'Both') {
        Write-Step 'D1 Benign: reg export of the Tcpip\Parameters subkey and reg query HKLM\SAM'
        & reg.exe export HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters (Join-Path $TestDir 'tcpip.reg') /y | Out-Null
        & reg.exe query HKLM\SAM 2>$null | Out-Null
        Remove-Item (Join-Path $TestDir 'tcpip.reg') -Force -ErrorAction SilentlyContinue
    }
}

# ------------------------------------------------------------------------------------------------ DE-2027-002
function Invoke-D2([string]$M) {
    $st = Get-MpComputerStatus
    if (-not $st.AMServiceEnabled) { Write-Warning 'Defender is not running here: D2 skipped (no 5007 would be written).'; return }
    if ($M -in 'TP', 'Both') {
        $excl = 'C:\ProgramData\L302Excl'
        if (-not (Test-Path $excl)) { New-Item -ItemType Directory -Path $excl | Out-Null; Add-State 'Dir' $excl }
        try {
            Write-Step "D2 TP: Add-MpPreference -ExclusionPath $excl"
            Add-MpPreference -ExclusionPath $excl
            Start-Sleep -Seconds 20
            Write-Step 'D2 TP: Add-MpPreference -ExclusionPath C:\Users\Public\ (broad)'
            Add-MpPreference -ExclusionPath 'C:\Users\Public\'
            Start-Sleep -Seconds 20
        } finally {
            Remove-MpPreference -ExclusionPath $excl, 'C:\Users\Public\' -ErrorAction SilentlyContinue
            Write-Step 'D2 TP: both exclusions removed'
        }
    }
    if ($M -in 'Benign', 'Both') {
        $old = (Get-MpPreference).SignatureUpdateInterval
        Write-Step "D2 Benign: SignatureUpdateInterval $old -> 4 -> $old"
        Set-MpPreference -SignatureUpdateInterval 4
        Start-Sleep -Seconds 10
        Set-MpPreference -SignatureUpdateInterval $old
    }
}

# ------------------------------------------------------------------------------------------------ DE-2027-004
function Invoke-D4([string]$M) {
    $key = 'HKLM:\System\CurrentControlSet\Control\Terminal Server'
    $orig = (Get-ItemProperty -Path $key -Name fDenyTSConnections).fDenyTSConnections
    if ($M -in 'TP', 'Both') {
        try {
            Write-Step "D4 TP: fDenyTSConnections $orig -> 0 (firewall untouched)"
            Set-ItemProperty -Path $key -Name fDenyTSConnections -Value 0 -Type DWord
            Start-Sleep -Seconds 5
        } finally {
            Set-ItemProperty -Path $key -Name fDenyTSConnections -Value $orig -Type DWord
            Write-Step "D4: fDenyTSConnections restored to $orig"
        }
        $pol = 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
        $had = $null -ne (Get-ItemProperty -Path "Registry::$pol" -Name fDenyTSConnections -ErrorAction SilentlyContinue)
        if (-not $had) {
            Write-Step 'D4 TP: policy value set to 0 with reg.exe, then deleted (no GPO sets it in corp.internal)'
            & reg.exe add $pol /v fDenyTSConnections /t REG_DWORD /d 0 /f | Out-Null
            Start-Sleep -Seconds 5
            & reg.exe delete $pol /v fDenyTSConnections /f | Out-Null
        } else {
            Write-Warning 'D4: a policy value already exists (GPO?). Policy part skipped to avoid changing a real setting.'
        }
    }
    if ($M -in 'Benign', 'Both' -and $orig -eq 1) {
        Write-Step 'D4 Benign: the restore above wrote value 1 (DE004-BN-02). BN-01 (GP client) comes from gpupdate only if a GPO sets the value.'
    }
}

# ------------------------------------------------------------------------------------------------ DE-2027-005
function Invoke-D5([string]$M) {
    Initialize-TestDir
    if ($M -in 'TP', 'Both') {
        $np = Start-Process -FilePath notepad.exe -PassThru
        Start-Sleep -Seconds 2
        $dmp = Join-Path $TestDir 'notepad.dmp'
        try {
            Write-Step "D5 TP: comsvcs.dll MiniDump of notepad.exe PID $($np.Id) (NOT lsass)"
            # One argument string: in PowerShell "a, b" would become an array and the comma would disappear.
            Start-Process -FilePath rundll32.exe -ArgumentList "C:\Windows\System32\comsvcs.dll, MiniDump $($np.Id) $dmp full" -Wait
            Start-Sleep -Seconds 3
            Write-Step 'D5 TP: ordinal #24 variant from cmd.exe'
            & cmd.exe /c "rundll32.exe C:\windows\system32\comsvcs.dll #24 $($np.Id) $TestDir\n.dmp full"
            Start-Sleep -Seconds 3
        } catch {
            Write-Warning "D5: blocked or failed ($($_.Exception.Message)). Sysmon 1 should still exist; check Defender 1116/1117."
        } finally {
            Stop-Process -Id $np.Id -Force -ErrorAction SilentlyContinue
            Remove-Item -Path $dmp, (Join-Path $TestDir 'n.dmp') -Force -ErrorAction SilentlyContinue
        }
    }
    if ($M -in 'Benign', 'Both') {
        Write-Step 'D5 Benign: rundll32 advapi32.dll,ProcessIdleTasks'
        Start-Process -FilePath rundll32.exe -ArgumentList 'advapi32.dll,ProcessIdleTasks' -Wait
    }
}

# ------------------------------------------------------------------------------------------------ Scenario: inventory agent
function Install-Inventory {
    $blob = ConvertTo-EncodedCommand $InvLauncher
    if ($blob -ne $InvBlobBook) { throw "Blob mismatch: computed $blob, rule 103250 expects $InvBlobBook. Fix the book or the launcher before installing." }
    if (-not (Test-Path $InvDir)) { New-Item -ItemType Directory -Path $InvDir | Out-Null }   # inherits Program Files ACL: admins write, users read
    $script = @'
# CORP-IT inventory agent v3 (lab simulation, chapter L3-02). Reads, never changes, the system.
$o = [ordered]@{
  h  = $env:COMPUTERNAME
  t  = (Get-Date).ToUniversalTime().ToString('o')
  os = (Get-CimInstance Win32_OperatingSystem).Version
  hf = @(Get-HotFix | Select-Object -ExpandProperty HotFixID)
}
New-Item -ItemType Directory -Force -Path C:\ProgramData\CorpInventory | Out-Null
$o | ConvertTo-Json -Compress | Set-Content -Path C:\ProgramData\CorpInventory\inv.json -Encoding UTF8
'@
    Set-Content -Path (Join-Path $InvDir 'inv.ps1') -Value $script -Encoding UTF8
    $act  = New-ScheduledTaskAction -Execute $PsExe -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand $blob"
    $trig = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 10)
    $prin = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask -TaskPath $InvPath -TaskName $InvTask -Action $act -Trigger $trig -Principal $prin `
        -Description 'CORP-IT inventory agent (CHG-2027-026, lab simulation L3-02)' -Force | Out-Null
    Write-Step "Noise: task $InvPath$InvTask registered (every 10 min, SYSTEM). Expected: 144 Sysmon 1 per day on this host."
    Write-Step 'Noise: expect ONE 101726 (level 13) now for the task creation (4698), as on 2027-03-29 (BTP, CHG-2027-026).'
}

function Remove-Inventory {
    Unregister-ScheduledTask -TaskPath $InvPath -TaskName $InvTask -Confirm:$false -ErrorAction SilentlyContinue
    Remove-Item -Path $InvDir -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -Path 'C:\ProgramData\CorpInventory' -Recurse -Force -ErrorAction SilentlyContinue
    Write-Step 'NoiseRemove: inventory task and files removed.'
}

# ------------------------------------------------------------------------------------------------ Scenario: regression set
function Register-OneShotTask([string]$Name, [string]$Arguments) {
    $act  = New-ScheduledTaskAction -Execute $PsExe -Argument $Arguments
    $prin = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask -TaskPath $InvPath -TaskName $Name -Action $act -Principal $prin -Force | Out-Null
    Add-State 'Task' "$InvPath$Name"
    Start-ScheduledTask -TaskPath $InvPath -TaskName $Name
    Start-Sleep -Seconds 8
    Unregister-ScheduledTask -TaskPath $InvPath -TaskName $Name -Confirm:$false
}

function Invoke-Regression {
    Write-Step "TP-SCHTASK: one-shot SYSTEM task, -EncodedCommand $WhoamiBlob"
    Register-OneShotTask 'L302-HealthCheck' "-NoProfile -EncodedCommand $WhoamiBlob"

    Write-Step 'TP-CMD: cmd.exe /c powershell.exe -ec'
    & cmd.exe /c "powershell.exe -ec $WhoamiBlob" | Out-Null

    Write-Step 'TP-WMI: Win32_Process.Create (parent WmiPrvSE.exe)'
    Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = "powershell.exe -NoProfile -enc $WhoamiBlob" } | Out-Null
    Start-Sleep -Seconds 5

    if (Test-Path (Join-Path $InvDir 'inv.ps1')) {
        $mimic = ConvertTo-EncodedCommand ($InvLauncher + ';whoami')
        Write-Step "TP-MIMIC: inventory launcher + ';whoami' (blob prefix identical to the approved one)"
        Register-OneShotTask 'Inventory-Agent-Update' "-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand $mimic"
    } else {
        Write-Warning 'TP-MIMIC skipped: run -Action Noise first (the launcher target must exist).'
    }

    Write-Step 'TP-SLASH: powershell.exe /e'
    & cmd.exe /c "powershell.exe /e $WhoamiBlob" | Out-Null
    Write-Step 'Regression set done. Expected final rules: 103251, 101705, 103252, 103251, 101705 (chapter 4.3).'
}

function Invoke-Remove {
    if (Test-Path $StateFile) {
        foreach ($s in @(Get-Content $StateFile -Raw | ConvertFrom-Json)) {
            switch ($s.Kind) {
                'Task' { $p = $s.Value.Substring(0, $s.Value.LastIndexOf('\') + 1); $n = $s.Value.Substring($s.Value.LastIndexOf('\') + 1)
                         Unregister-ScheduledTask -TaskPath $p -TaskName $n -Confirm:$false -ErrorAction SilentlyContinue }
                'Dir'  { Remove-Item -Path $s.Value -Recurse -Force -ErrorAction SilentlyContinue }
            }
        }
    }
    Remove-MpPreference -ExclusionPath 'C:\ProgramData\L302Excl', 'C:\Users\Public\' -ErrorAction SilentlyContinue
    Remove-Item -Path $TestDir -Recurse -Force -ErrorAction SilentlyContinue
    Write-Step 'Remove: test folder, one-shot tasks and test exclusions removed. Inventory agent: use -Action NoiseRemove.'
}

# ------------------------------------------------------------------------------------------------ main
Assert-Lab
switch ($Action) {
    'D1'          { Invoke-D1 $Mode }
    'D2'          { Invoke-D2 $Mode }
    'D4'          { Invoke-D4 $Mode }
    'D5'          { Invoke-D5 $Mode }
    'All'         { Invoke-D1 $Mode; Invoke-D2 $Mode; Invoke-D4 $Mode; Invoke-D5 $Mode }
    'Noise'       { Install-Inventory }
    'NoiseRemove' { Remove-Inventory }
    'Regression'  { Invoke-Regression }
    'Remove'      { Invoke-Remove }
}
