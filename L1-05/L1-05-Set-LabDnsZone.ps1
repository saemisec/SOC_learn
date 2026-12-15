<#
.SYNOPSIS
  L1-05 : create (or remove) the lab DNS zone static-cdn-sync.test on DC01, pointing at the attacker VM.

.DESCRIPTION
  LAB ONLY. Run on DC01 (10.10.10.10) in an elevated Windows PowerShell 5.1, as CORP\t0.admin.
  The lab has no internet (L1-03 build window closed). To make the T-1052 beacon look like a real
  "external domain" in Zeek dns.log, http.log (Host header) and Suricata, DC01 serves a primary zone for a
  name in the reserved .test TLD (RFC 6761) with one A record -> 10.10.99.5 (Kali, attacker segment).
  .test can never collide with a real internet domain.
  -Remove deletes the zone at the end of the chapter.

  Why not a hosts file on WS01? A hosts entry produces no DNS query, so Zeek dns.log, Sysmon 22 and
  Suricata sid 1130022 would never see the lookup - the chapter needs that evidence.

.EXAMPLE
  .\L1-05-Set-LabDnsZone.ps1
  Resolve-DnsName static-cdn-sync.test -Server 10.10.10.10     # expect 10.10.99.5
.EXAMPLE
  .\L1-05-Set-LabDnsZone.ps1 -Remove
.NOTES
  Uses the DnsServer module (present on a DC with the DNS role). Not executed by the author.
  -ReplicationScope Domain = AD-integrated, replicated to DNS servers of corp.internal (only DC01 here).
#>
[CmdletBinding()]
param(
    [string]$Zone = 'static-cdn-sync.test',
    [ValidatePattern('^10\.10\.99\.\d{1,3}$')][string]$Target = '10.10.99.5',
    [switch]$Remove
)
$ErrorActionPreference = 'Stop'
Import-Module DnsServer

if ($env:COMPUTERNAME -ne 'DC01') { throw "Run this on DC01 (current host: $env:COMPUTERNAME)." }
if ($Zone -notmatch '\.test$')     { throw "Refusing: lab zones must be in the reserved .test TLD." }

if ($Remove) {
    if (Get-DnsServerZone -Name $Zone -ErrorAction SilentlyContinue) {
        Remove-DnsServerZone -Name $Zone -Force
        "Removed zone $Zone"
    } else { "Zone $Zone not present" }
    Clear-DnsServerCache -Force
    return
}

if (-not (Get-DnsServerZone -Name $Zone -ErrorAction SilentlyContinue)) {
    Add-DnsServerPrimaryZone -Name $Zone -ReplicationScope Domain
    "Created zone $Zone"
}
# apex A record (static-cdn-sync.test) and one sub-name the chapter does not use yet
foreach ($n in '@', 'www') {
    if (-not (Get-DnsServerResourceRecord -ZoneName $Zone -Name $n -RRType A -ErrorAction SilentlyContinue)) {
        Add-DnsServerResourceRecordA -ZoneName $Zone -Name $n -IPv4Address $Target -TimeToLive 00:05:00
        "A $n.$Zone -> $Target (TTL 300)"
    }
}
Get-DnsServerResourceRecord -ZoneName $Zone -RRType A | Format-Table HostName, RecordType, TimeToLive, @{n='IP';e={$_.RecordData.IPv4Address}}
