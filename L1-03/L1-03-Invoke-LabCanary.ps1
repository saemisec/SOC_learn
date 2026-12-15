<#
.SYNOPSIS
    L1-03: generate harmless canary events on a Windows lab host and check them locally (hop 1).

.DESCRIPTION
    [1] Starts cmd.exe with a unique marker in the command line:
          cmd.exe /d /c echo L103-CANARY-<HOST>-<yyyyMMddTHHmmssZ>
        -> Sysmon event 1 (Wazuh rule 101300) and Security 4688 with command line (if the audit GPO applied).
    [2] Failed network logon to the host itself with the non-existent account CORP\l103.canary:
          net use \\127.0.0.1\IPC$ /user:CORP\l103.canary <fixed dummy value>
        -> Security 4625 (Wazuh rule 101301). The dummy value is not a password of anything.
    [3] TCP connection to FW01 10.10.10.2 port 65001 -> blocked and logged by FW01 (Wazuh rule 101303).
        Run it on every host; FW01 logs the source IP, so each host proves its own path.
    Then checks on the host itself that Sysmon 1, 4688 and 4625 were written. If they are missing here,
    the problem is hop 1 (Sysmon, audit policy), not Wazuh.

    Nothing is installed or changed. No real credential is used.

.EXAMPLE
    # WS01, WS02 or DC01, elevated Windows PowerShell 5.1
    .\L1-03-Invoke-LabCanary.ps1

.NOTES
    Chapter L1-03, section 3.14. Then run L1-03-lab-health-check.py on SRV-LNX01.
    Exit code: 0 all local checks found, 1 at least one missing.
#>
[CmdletBinding()]
param(
    [string]$Firewall = '10.10.10.2',
    [int]$CanaryPort = 65001
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run elevated: reading the Security log needs admin rights.'
}

$now    = (Get-Date).ToUniversalTime()
$stamp  = $now.ToString('yyyyMMddTHHmmssZ')
$marker = "L103-CANARY-$($env:COMPUTERNAME)-$stamp"
$start  = $now.AddSeconds(-5).ToLocalTime()
Write-Host "L1-03 canary on $($env:COMPUTERNAME) at $($now.ToString('yyyy-MM-ddTHH:mm:ssZ'))"

# [1] process creation with marker
$p = Start-Process -FilePath "$env:SystemRoot\System32\cmd.exe" -ArgumentList "/d /c echo $marker" `
    -WindowStyle Hidden -Wait -PassThru
Write-Host ("[1] Sysmon/4688 marker : cmd.exe /d /c echo {0}   (exit {1})" -f $marker, $p.ExitCode)

# [2] failed logon with a non-existent account (dummy value, never a real password)
$null = & net.exe use '\\127.0.0.1\IPC$' '/user:CORP\l103.canary' 'not-a-password-L103' 2>&1
Write-Host ("[2] Security 4625      : net use \\127.0.0.1\IPC$ /user:CORP\l103.canary -> exit {0} (expected failure)" -f $LASTEXITCODE)
& net.exe use '\\127.0.0.1\IPC$' /delete /y 2>&1 | Out-Null

# [3] FW01 block
$t = Test-NetConnection $Firewall -Port $CanaryPort -WarningAction SilentlyContinue
Write-Host ("[3] FW01 block         : {0}:{1} TcpTestSucceeded={2} (expected False, blocked and logged by FW01)" -f $Firewall, $CanaryPort, $t.TcpTestSucceeded)
if ($t.TcpTestSucceeded) { Write-Warning 'Connection to FW01:65001 succeeded. Something listens there or FW01 passes it. Investigate.' }

Start-Sleep -Seconds 3
$missing = 0

# local check: Sysmon
$sysmonLog = Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational' -ErrorAction SilentlyContinue
if (-not $sysmonLog) {
    Write-Host 'Local check: Sysmon channel Microsoft-Windows-Sysmon/Operational NOT PRESENT.'; $missing++
} else {
    $s = Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 1; StartTime = $start } -ErrorAction SilentlyContinue |
        Where-Object { $_.Message -match [regex]::Escape($marker) } | Select-Object -First 1
    if ($s) { Write-Host "Local check: Sysmon event 1 with marker FOUND (RecordId $($s.RecordId))." }
    else    { Write-Host 'Local check: Sysmon event 1 with marker NOT FOUND (config filter? service stopped?).'; $missing++ }
}

# local check: 4688 with command line
$p4688 = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4688; StartTime = $start } -ErrorAction SilentlyContinue |
    Where-Object { $_.Message -match [regex]::Escape($marker) } | Select-Object -First 1
if ($p4688) { Write-Host "Local check: 4688 with marker FOUND (RecordId $($p4688.RecordId))." }
else        { Write-Host 'Local check: no 4688 with the marker in Security (process creation auditing or command line may be off).'; $missing++ }

# local check: 4625 for l103.canary
$f = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625; StartTime = $start } -ErrorAction SilentlyContinue |
    Where-Object { $_.Message -match 'l103\.canary' } | Select-Object -First 1
if ($f) { Write-Host "Local check: Security 4625 for l103.canary FOUND (RecordId $($f.RecordId))." }
else    { Write-Host 'Local check: Security 4625 for l103.canary NOT FOUND (Logon failure auditing off?).'; $missing++ }

Write-Host ("Now check Wazuh: rule.groups:l103_canary and agent.name:{0}   since {1}" -f $env:COMPUTERNAME, $now.ToString('yyyy-MM-ddTHH:mm:ssZ'))
if ($missing -gt 0) { exit 1 } else { exit 0 }
