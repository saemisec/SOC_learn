<#
.SYNOPSIS
  L2-09 : Vulnerability management
  Create the GPO "L209-VulnScan-Access" that lets the authorized scanner (SRV-LNX01, 10.10.10.30) run an
  authenticated Greenbone scan against the workstations, and nothing more.

.DESCRIPTION
  Greenbone's manual (GOS 25.0, "Requirements on target systems with Microsoft Windows") asks for:
    - a domain account that is local administrator through a domain policy  -> CORP\svc-vulnscan is already a
      member of WS-LocalAdmins (L1-08, CHG-2026-047). This script does NOT change group membership.
    - the Remote Registry service startable (Automatic or Manual; with Manual the scan starts it and stops it)
    - an exception in Windows Firewall for the scanner, file and printer sharing, and WMI access
  This GPO does exactly that, scoped to the scanner IP only:
    1. RemoteRegistry start type = 3 (Manual) via a registry policy value (the service key, not a Policies key:
       it "tattoos" and stays if the GPO is removed. Set it back to 4 = Disabled by hand if you remove the GPO).
    2. Inbound firewall rules in the GPO: TCP 445 (SMB) and TCP 135 + dynamic RPC (WMI/DCOM, remote registry),
       remote address 10.10.10.30 only, profile Domain.
  It does not touch LocalAccountTokenFilterPolicy. That setting is only needed for LOCAL admin accounts, and
  Greenbone explicitly does not recommend a local admin. Keeping it off keeps UAC remote restrictions for
  local accounts, which blocks a classic lateral movement path (pass-the-hash with a local admin, L2-06).
  Domain controllers: NOT linked. Greenbone wants Domain Admins for full results on a DC. This lab does not
  give the scanner Domain Admin; DC01 is covered by the Wazuh agent (Vulnerability Detection) instead.
  That trade-off is chapter insight 6.7.

.NOTES
  Run on DC01 as CORP\t0.admin, Windows PowerShell 5.1, modules GroupPolicy and NetSecurity.
  Workstations get the GPO at the next refresh (gpupdate /force or reboot).
  Verify on WS02:  gpresult /r /scope computer | findstr L209
                   Get-Service RemoteRegistry | Select Name,StartType,Status
                   Get-NetFirewallRule -PolicyStore RSOP -DisplayName 'L209*' | Select DisplayName,Enabled,Action
  Not executed in the writing environment. -WhatIf is supported on the GPO creation step only by reading first.

.EXAMPLE
  .\L2-09-New-VulnScanGpo.ps1
  .\L2-09-New-VulnScanGpo.ps1 -ScannerIp 10.10.10.30 -TargetOu 'OU=Workstations,DC=corp,DC=internal'
#>
[CmdletBinding()]
param(
    [string]$GpoName   = 'L209-VulnScan-Access',
    [string]$ScannerIp = '10.10.10.30',
    [string]$TargetOu  = 'OU=Workstations,DC=corp,DC=internal',
    [string]$Domain    = 'corp.internal'
)

$ErrorActionPreference = 'Stop'
Import-Module GroupPolicy, NetSecurity

function Write-Step($m) { Write-Host ("[{0:u}] {1}" -f (Get-Date).ToUniversalTime(), $m) }

# --- 1. GPO
$gpo = Get-GPO -Name $GpoName -ErrorAction SilentlyContinue
if (-not $gpo) {
    $gpo = New-GPO -Name $GpoName -Comment "L2-09: authenticated vulnerability scan from $ScannerIp only (CHG-2027-012)"
    Write-Step "GPO $GpoName created ($($gpo.Id))"
} else {
    Write-Step "GPO $GpoName exists ($($gpo.Id)); settings are re-applied"
}

# --- 2. Remote Registry start type Manual (3). Default on Windows 11 clients is not documented here with
#        certainty (chapter 10.4); the scan fails with "registry access" errors if the service cannot start.
Set-GPRegistryValue -Name $GpoName -Key 'HKLM\SYSTEM\CurrentControlSet\Services\RemoteRegistry' `
    -ValueName 'Start' -Type DWord -Value 3 | Out-Null
Write-Step 'RemoteRegistry Start=3 (Manual) set in the GPO'

# --- 3. Firewall rules inside the GPO (PolicyStore = domain\GPO name)
$store = "$Domain\$GpoName"
$rules = @(
    @{ Name = 'L209-Scan-SMB-In';     Display = 'L209 scanner SMB 445 in';       Proto = 'TCP'; Port = '445' },
    @{ Name = 'L209-Scan-RPCEPM-In';  Display = 'L209 scanner RPC endpoint mapper in'; Proto = 'TCP'; Port = 'RPCEPMap' },
    @{ Name = 'L209-Scan-RPCDyn-In';  Display = 'L209 scanner RPC dynamic in';   Proto = 'TCP'; Port = 'RPC' }
)
foreach ($r in $rules) {
    $existing = Get-NetFirewallRule -PolicyStore $store -Name $r.Name -ErrorAction SilentlyContinue
    if ($existing) { Remove-NetFirewallRule -PolicyStore $store -Name $r.Name }
    New-NetFirewallRule -PolicyStore $store -Name $r.Name -DisplayName $r.Display `
        -Direction Inbound -Action Allow -Protocol $r.Proto -LocalPort $r.Port `
        -RemoteAddress $ScannerIp -Profile Domain -Enabled True `
        -Description "L2-09 authenticated scan from $ScannerIp only" | Out-Null
    Write-Step "firewall rule $($r.Name) ($($r.Proto) $($r.Port) from $ScannerIp)"
}

# --- 4. Link to the workstation OU only
$links = (Get-GPInheritance -Target $TargetOu).GpoLinks | Where-Object DisplayName -eq $GpoName
if (-not $links) {
    New-GPLink -Name $GpoName -Target $TargetOu -LinkEnabled Yes | Out-Null
    Write-Step "linked to $TargetOu"
} else {
    Write-Step "already linked to $TargetOu"
}

# --- 5. Report
Write-Step 'Done. Check on WS01/WS02 after gpupdate /force:'
Write-Host '  gpresult /r /scope computer | findstr L209'
Write-Host '  Get-Service RemoteRegistry | Select-Object Name,StartType,Status'
Write-Host "  Get-NetFirewallRule -PolicyStore RSOP -DisplayName 'L209*' | Select-Object DisplayName,Enabled,Action"
