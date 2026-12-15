<#
.SYNOPSIS
  L2-05 : create (or remove) the lab DNS names of the network-forensics simulation on DC01.

.DESCRIPTION
  LAB ONLY. Run on DC01 (10.10.10.10) in an elevated Windows PowerShell 5.1 as CORP\t0.admin.
  Same idea as L1-05-Set-LabDnsZone.ps1: the lab has no Internet, so "external" names live in the
  reserved .test TLD (RFC 6761) and point to the attacker VM (Kali, 10.10.99.5).

  Creates:
    zone  l205lab.test (AD-integrated, replicated in the domain)
      A   c2.l205lab.test  -> 10.10.99.5   TTL 60   (HTTPS beacon of L2-05-netsim.sh)
      A   up.l205lab.test  -> 10.10.99.5   TTL 60   (HTTPS upload of L2-05-netsim.sh)
    delegation  t.l205lab.test -> NS ns1.t.l205lab.test (glue 10.10.99.5)
      DC01 does not answer *.t.l205lab.test itself. It recurses to 10.10.99.5, where
      L2-05-lab-sink.py dns answers. This is how a real DNS tunnel reaches the attacker:
      the client asks its own resolver, the resolver asks the attacker's name server.

  Why TTL 60: shorter than every beacon sleep, so the client asks DC01 before EVERY beacon and
  DC01 asks 10.10.99.5 every time. With a long TTL, DNS shows the TTL rhythm, not the beacon rhythm (BASE-05 2.9).

  -Remove deletes the zone (and with it the delegation) and clears the DNS server cache.

.EXAMPLE
  .\L2-05-Set-LabDnsZones.ps1
  Resolve-DnsName c2.l205lab.test -Server 10.10.10.10                 # expect 10.10.99.5
  Resolve-DnsName test1.t.l205lab.test -Type TXT -Server 10.10.10.10  # expect "ok" once the sink runs on Kali
.EXAMPLE
  .\L2-05-Set-LabDnsZones.ps1 -Remove
.NOTES
  DnsServer module (present on a DC with the DNS role). Cmdlets: Add-DnsServerPrimaryZone,
  Add-DnsServerResourceRecordA, Add-DnsServerZoneDelegation. Not executed by the author.
  DC01 must be allowed to recurse (default for an AD DNS server) and MikroTik must allow LAN -> attacker
  (rule "L1-03 LAN to attacker", already present).
#>
[CmdletBinding()]
param(
    [string]$Zone = 'l205lab.test',
    [ValidatePattern('^10\.10\.99\.\d{1,3}$')][string]$Target = '10.10.99.5',
    [switch]$Remove
)
$ErrorActionPreference = 'Stop'
Import-Module DnsServer

if ($env:COMPUTERNAME -ne 'DC01') { throw "Run this on DC01 (current host: $env:COMPUTERNAME)." }
if ($Zone -notmatch '\.test$')     { throw 'Refusing: lab zones must be in the reserved .test TLD.' }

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
foreach ($n in 'c2', 'up') {
    if (-not (Get-DnsServerResourceRecord -ZoneName $Zone -Name $n -RRType A -ErrorAction SilentlyContinue)) {
        Add-DnsServerResourceRecordA -ZoneName $Zone -Name $n -IPv4Address $Target -TimeToLive 00:01:00
        "A $n.$Zone -> $Target (TTL 60)"
    }
}
if (-not (Get-DnsServerZoneDelegation -Name $Zone -ChildZoneName 't' -ErrorAction SilentlyContinue)) {
    Add-DnsServerZoneDelegation -Name $Zone -ChildZoneName 't' -NameServer "ns1.t.$Zone" -IPAddress $Target
    "Delegated t.$Zone -> ns1.t.$Zone ($Target)"
}
Get-DnsServerResourceRecord -ZoneName $Zone | Format-Table HostName, RecordType, TimeToLive, RecordData -AutoSize
