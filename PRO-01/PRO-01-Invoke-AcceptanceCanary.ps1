<#
.SYNOPSIS
    PRO-01: generate harmless acceptance-test events on a Windows host and check them locally (hop 1).

.DESCRIPTION
    Used in the acceptance test of a Wazuh deployment project (SOW annex B). Neutral version of
    L1-03-Invoke-LabCanary.ps1 that can be run at a client, inside the window agreed in the rules of engagement.

    [1] Starts cmd.exe with a unique marker in the command line:
          cmd.exe /d /c echo PRO01-ACCEPT-<ENGAGEMENT>-<HOST>-<yyyyMMddTHHmmssZ>
        -> Sysmon event 1 (Wazuh rule 109100) and Security 4688 with command line (rule 109103, only if the
           audit policy for process creation AND command line inclusion is applied).
    [2] Failed network logon to the host itself with a non-existent account <DOMAIN>\pro01.accept:
          net use \\127.0.0.1\IPC$ /user:<DOMAIN>\pro01.accept <fixed dummy value>
        -> Security 4625 (rule 109101). The dummy value is not a password of anything.
    [3] Optional: TCP connection to a host and port that the client firewall blocks and logs (-FirewallTarget).
        Only if the client named that target and port in the rules of engagement.

    Then checks on the host itself that Sysmon 1, 4688 and 4625 were written. Missing here = hop 1 problem
    (Sysmon, audit policy), not Wazuh.

    Nothing is installed or changed. No real credential is used. The output contains only the host name and
    the marker; keep it with the acceptance evidence of the project (client-confidential).

.PARAMETER EngagementId
    Short ID of the project, letters, digits and '-', e.g. NMP-2027-01 at a client or LAB in the lab.

.PARAMETER FirewallTarget
    Optional IP for check [3]. Leave empty unless it is written in the rules of engagement.

.EXAMPLE
    # Lab: WS01, elevated Windows PowerShell 5.1
    .\PRO-01-Invoke-AcceptanceCanary.ps1 -EngagementId LAB

.EXAMPLE
    # Lab, with the FW01 block test of L1-03 (port 65001 is blocked and logged by FW01)
    .\PRO-01-Invoke-AcceptanceCanary.ps1 -EngagementId LAB -FirewallTarget 10.10.10.2 -Port 65001

.EXAMPLE
    # Several servers over WinRM, from an admin workstation, if the client allows remote execution in the RoE
    Invoke-Command -ComputerName DC01 -FilePath .\PRO-01-Invoke-AcceptanceCanary.ps1 -ArgumentList 'LAB'

.NOTES
    Chapter PRO-01, section 3.8. Then run PRO-01-acceptance-check.py against the indexer.
    Exit code: 0 all local checks found, 1 at least one missing, 2 bad parameter.
    Written for Windows PowerShell 5.1 on Windows 11 24H2 and Windows Server 2022 (lab baseline).
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)][string]$EngagementId = 'LAB',
    [string]$FirewallTarget = '',
    [int]$Port = 65001,
    [string]$Account = 'pro01.accept'
)

if ($EngagementId -notmatch '^[A-Za-z0-9-]{1,24}$') {
    Write-Error "EngagementId: letters, digits and '-' only, max 24 characters."
    exit 2
}

$hostName = $env:COMPUTERNAME
$stamp    = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
$marker   = "PRO01-ACCEPT-$EngagementId-$hostName-$stamp"
$start    = (Get-Date).AddSeconds(-5)
$domain   = $env:USERDOMAIN
$missing  = 0

Write-Output "PRO-01 acceptance canary on $hostName at $((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))"

# [1] process creation with marker
$p = Start-Process -FilePath "$env:SystemRoot\System32\cmd.exe" -ArgumentList "/d /c echo $marker" -NoNewWindow -Wait -PassThru
Write-Output ("[1] Sysmon/4688 marker : cmd.exe /d /c echo {0}   (exit {1})" -f $marker, $p.ExitCode)

# [2] failed network logon with a non-existent account
$null = & net.exe use '\\127.0.0.1\IPC$' "/user:$domain\$Account" 'NotAPassword-PRO01' 2>&1
$rc = $LASTEXITCODE
& net.exe use '\\127.0.0.1\IPC$' /delete /y 2>&1 | Out-Null
Write-Output ("[2] Security 4625      : net use \\127.0.0.1\IPC$ /user:{0}\{1} -> exit {2} (expected failure)" -f $domain, $Account, $rc)

# [3] optional firewall block test
if ($FirewallTarget) {
    $t = Test-NetConnection -ComputerName $FirewallTarget -Port $Port -WarningAction SilentlyContinue
    Write-Output ("[3] Firewall block     : {0}:{1} TcpTestSucceeded={2} (expected False, blocked and logged)" -f $FirewallTarget, $Port, $t.TcpTestSucceeded)
}

Start-Sleep -Seconds 3

# Local checks (hop 1)
$sysmonLog = Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational' -ErrorAction SilentlyContinue
if (-not $sysmonLog) {
    Write-Output 'Local check: Sysmon channel Microsoft-Windows-Sysmon/Operational NOT PRESENT.'
    $missing++
} else {
    $s = Get-WinEvent -FilterHashtable @{LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 1; StartTime = $start} -ErrorAction SilentlyContinue |
         Where-Object { $_.Message -like "*$marker*" } | Select-Object -First 1
    if ($s) { Write-Output "Local check: Sysmon event 1 with marker FOUND (RecordId $($s.RecordId))." }
    else    { Write-Output 'Local check: Sysmon event 1 with marker NOT FOUND (service stopped or config excludes cmd.exe?).'; $missing++ }
}

$e4688 = Get-WinEvent -FilterHashtable @{LogName = 'Security'; Id = 4688; StartTime = $start} -ErrorAction SilentlyContinue |
         Where-Object { $_.Message -like "*$marker*" } | Select-Object -First 1
if ($e4688) { Write-Output "Local check: 4688 with marker FOUND (RecordId $($e4688.RecordId))." }
else        { Write-Output 'Local check: 4688 with marker NOT FOUND (process creation auditing or command line inclusion is off).'; $missing++ }

$e4625 = Get-WinEvent -FilterHashtable @{LogName = 'Security'; Id = 4625; StartTime = $start} -ErrorAction SilentlyContinue |
         Where-Object { $_.Message -match [regex]::Escape($Account) } | Select-Object -First 1
if ($e4625) { Write-Output "Local check: Security 4625 for $Account FOUND (RecordId $($e4625.RecordId))." }
else        { Write-Output "Local check: Security 4625 for $Account NOT FOUND."; $missing++ }

Write-Output ("Now check the indexer: rule.groups:pro01_acceptance AND agent.name:{0}   since {1}" -f $hostName, $start.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))
if ($missing -gt 0) { exit 1 } else { exit 0 }
