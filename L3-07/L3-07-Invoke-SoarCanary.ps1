<#
.SYNOPSIS
    L3-07 : start the end-to-end SOAR canary on a lab workstation (chapter sections 3.12 and 3.13).

.DESCRIPTION
    Runs   cmd.exe /c echo L307-SOAR-CANARY-<COMPUTERNAME>-<yyyyMMddTHHmmssZ>
    Sysmon event 1 -> Wazuh rule 103700 -> custom-l307-thehive.py -> TheHive alert -> Cortex -> case
    -> Shuffle approval request -> (only after a human clicks "continue") Wazuh active response l307-isolate.

    The marker is harmless and unique per run, so every run is a new alert (the glue puts the command line in
    the fingerprint for 103700). Same idea as the L1-03 canary (L103-CANARY-...).

    -ExpectIsolation only prints what to check; it does not approve anything. Approval is always a human click.

.EXAMPLE
    # WS02, normal user PowerShell (no admin needed)
    .\L3-07-Invoke-SoarCanary.ps1
    .\L3-07-Invoke-SoarCanary.ps1 -ExpectIsolation

.NOTES
    Lab only. Take a snapshot of WS02 first if you plan to approve the isolation (L1-03-pve-snapshots.sh).
#>
[CmdletBinding()]
param([switch]$ExpectIsolation)

$stamp  = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
$marker = "L307-SOAR-CANARY-$($env:COMPUTERNAME)-$stamp"
& cmd.exe /c "echo $marker" | Out-Null
Write-Host "Canary started : $marker"
Write-Host "Wazuh          : rule.id:103700 and agent.name:$($env:COMPUTERNAME)   (expect < 1 min)"
Write-Host "Glue status    : rule.id:(103710 or 103712 or 103713 or 103720) and data.source.agent_name:$($env:COMPUTERNAME)"
Write-Host "TheHive        : Alerts, tag rule:103700, title [$($env:COMPUTERNAME)] L3-07 canary ..."
if ($ExpectIsolation) {
    Write-Host "Approval       : the Containment approval task of the new case holds the Shuffle continue/abort links."
    Write-Host "After approval : rule.id:(103730 or 103735) and agent.name:$($env:COMPUTERNAME)"
    Write-Host "Check here     : Test-NetConnection 10.10.10.50 -Port 1514 (True), Test-NetConnection 10.10.10.30 -Port 22 (False)"
    Write-Host "Release        : elevated, C:\Program Files (x86)\ossec-agent\active-response\bin\L1-07-Set-HostIsolation.ps1 -Disable"
}
