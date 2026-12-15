<#
.SYNOPSIS
    BASE-05 : Traffic analysis for security
    Create or remove the lab DNS zone for the beacon simulation on DC01.

.DESCRIPTION
    -Install : creates the primary zone cdn-metrics-sync.test (AD-integrated, domain replication scope) and
               an A record for the zone apex pointing to the isolated attacker host 10.10.99.5, TTL 5 minutes.
    -Remove  : deletes the zone.
    -Status  : shows the zone and the record, and resolves the name through DC01.

    Why .test : RFC 6761 reserves .test for testing. It can never collide with a real internet domain,
    so a forgotten lab record can never send a real client to a real stranger.
    Why TTL 300 : the chapter shows how the client DNS cache shapes the DNS-query rhythm (section 2.9).

.EXAMPLE
    # On DC01, elevated Windows PowerShell 5.1, as a Domain Admin of corp.internal
    .\BASE-05-Setup-BeaconDns.ps1 -Install
    .\BASE-05-Setup-BeaconDns.ps1 -Status
    .\BASE-05-Setup-BeaconDns.ps1 -Remove

.NOTES
    Uses the DnsServer module (installed with the DNS Server role on DC01, Windows Server 2022).
    NOT EXECUTED BY THE AUTHOR: written and reviewed by hand (Dec 2026).
#>
[CmdletBinding(DefaultParameterSetName = 'Status')]
param(
    [Parameter(ParameterSetName = 'Install')][switch]$Install,
    [Parameter(ParameterSetName = 'Remove')][switch]$Remove,
    [Parameter(ParameterSetName = 'Status')][switch]$Status,
    [string]$Zone = 'cdn-metrics-sync.test',
    [string]$Address = '10.10.99.5',
    [switch]$LabOk
)

$ErrorActionPreference = 'Stop'
Import-Module DnsServer

if ($env:COMPUTERNAME -ne 'DC01' -and -not $LabOk) { throw "Meant for DC01 in the lab. Use -LabOk on another lab DNS server." }
if ($Address -notmatch '^10\.10\.99\.\d{1,3}$') { throw "Address must be in the attacker segment 10.10.99.0/24." }
if ($Zone -notmatch '\.test$') { throw "Use a .test zone (RFC 6761) for lab-only names." }

switch ($PSCmdlet.ParameterSetName) {
    'Install' {
        if (-not (Get-DnsServerZone -Name $Zone -ErrorAction SilentlyContinue)) {
            Add-DnsServerPrimaryZone -Name $Zone -ReplicationScope Domain
        }
        Add-DnsServerResourceRecordA -ZoneName $Zone -Name '@' -IPv4Address $Address -TimeToLive (New-TimeSpan -Minutes 5)
        Write-Host "[+] $Zone -> $Address (TTL 300). Check from WS02: Resolve-DnsName $Zone -Server 10.10.10.10"
    }
    'Remove' {
        Remove-DnsServerZone -Name $Zone -Force
        Write-Host "[+] zone $Zone removed. On WS02 also run: Clear-DnsClientCache"
    }
    'Status' {
        Get-DnsServerZone -Name $Zone -ErrorAction SilentlyContinue | Format-Table ZoneName, ZoneType, IsDsIntegrated, ReplicationScope
        Get-DnsServerResourceRecord -ZoneName $Zone -RRType A -ErrorAction SilentlyContinue | Format-Table HostName, RecordType, TimeToLive, RecordData
        Resolve-DnsName -Name $Zone -Server 127.0.0.1 -Type A -ErrorAction SilentlyContinue
    }
}
