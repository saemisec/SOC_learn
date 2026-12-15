<#
.SYNOPSIS
    L1-03: put WS01 or WS02 on the lab network and join it to corp.internal in OU=Workstations.

.DESCRIPTION
    Join mode (default):
      - static IP, gateway 10.10.10.1, DNS 10.10.10.10, time zone UTC
      - checks DNS and LDAP to DC01 before joining
      - Add-Computer -NewName <Name> -OUPath "OU=Workstations,DC=corp,DC=internal" (asks for a domain credential)
      - if the machine is ALREADY a domain member, it does not join again. It checks the computer's OU
        through ADSI and exits with code 2 if the object is not in OU=Workstations.
        (This check was added after finding A in chapter section 4: WS02 had been joined from the GUI
        into CN=Computers, so no GPO applied and Sysmon was never installed.)
    PostJoin mode (after the reboot, as a domain account that is local admin):
      - adds CORP\WS-LocalAdmins to the local Administrators group
      - prints the computer DN and the secure channel state; exit code 2 if the OU is wrong

.EXAMPLE
    # WS01, elevated Windows PowerShell 5.1, local admin
    .\L1-03-Join-LabWorkstation.ps1 -Name WS01 -IPAddress 10.10.10.21
    # after the reboot, as CORP\t0.admin
    .\L1-03-Join-LabWorkstation.ps1 -Name WS01 -PostJoin

.NOTES
    Chapter L1-03. Log: C:\ProgramData\L1-03\join.log
    Exit codes: 0 ok, 1 error, 2 wrong OU (GPOs will not apply).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('WS01', 'WS02')][string]$Name,
    [string]$IPAddress,
    [switch]$PostJoin
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$Domain   = 'corp.internal'
$TargetOu = 'OU=Workstations,DC=corp,DC=internal'
$LogDir   = 'C:\ProgramData\L1-03'
New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
$Log = Join-Path $LogDir 'join.log'

function Write-Step([string]$msg) {
    $line = '{0} {1}' -f (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'), $msg
    Write-Host $line
    Add-Content -Path $Log -Value $line
}

function Get-MyComputerDn {
    # ADSI search with the computer's own context; works without RSAT
    $searcher = New-Object DirectoryServices.DirectorySearcher
    $searcher.Filter = "(&(objectCategory=computer)(sAMAccountName=$($env:COMPUTERNAME)`$))"
    $r = $searcher.FindOne()
    if ($r) { return [string]$r.Properties['distinguishedname'][0] }
    return $null
}

function Test-Ou {
    $dn = Get-MyComputerDn
    if (-not $dn) { Write-Step 'WARNING: could not read my computer object from AD'; return $false }
    Write-Step "Computer DN: $dn"
    if ($dn -notlike "*,$TargetOu") {
        Write-Step "ERROR: not in $TargetOu. GPOs linked there (BASE01-Audit-Baseline, L1-03-Sysmon-Deploy) will NOT apply."
        Write-Step "Fix on DC01: Get-ADComputer $($env:COMPUTERNAME) | Move-ADObject -TargetPath '$TargetOu' ; then gpupdate /force and reboot here."
        return $false
    }
    return $true
}

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run from an elevated PowerShell session.'
}

$cs = Get-CimInstance Win32_ComputerSystem

if ($PostJoin) {
    if (-not $cs.PartOfDomain) { throw 'Not a domain member yet.' }
    $member = Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue |
        Where-Object Name -eq 'CORP\WS-LocalAdmins'
    if (-not $member) {
        Add-LocalGroupMember -Group 'Administrators' -Member 'CORP\WS-LocalAdmins'
        Write-Step 'Added CORP\WS-LocalAdmins to local Administrators'
    }
    Get-LocalGroupMember -Group 'Administrators' | Format-Table Name, PrincipalSource -AutoSize | Out-Host
    & nltest.exe /sc_verify:$Domain
    if (-not (Test-Ou)) { exit 2 }
    exit 0
}

if (-not $IPAddress) { throw '-IPAddress is required in join mode (10.10.10.21 or 10.10.10.22).' }

# --- Network
$nic = Get-NetAdapter | Where-Object Status -eq 'Up' | Select-Object -First 1
if (-not $nic) { throw 'No connected network adapter.' }
$current = Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue
if ($current.IPAddress -notcontains $IPAddress) {
    Set-NetIPInterface -InterfaceIndex $nic.ifIndex -Dhcp Disabled
    $current | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
    Get-NetRoute -InterfaceIndex $nic.ifIndex -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
        Remove-NetRoute -Confirm:$false
    New-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress $IPAddress -PrefixLength 24 -DefaultGateway '10.10.10.1' | Out-Null
}
Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses '10.10.10.10'
Set-TimeZone -Id 'UTC'
Write-Step "IP $IPAddress/24 gw 10.10.10.1 dns 10.10.10.10, time zone UTC"

# --- Reachability of DC01
$dns  = Resolve-DnsName "_ldap._tcp.dc._msdcs.$Domain" -Type SRV -ErrorAction SilentlyContinue
$ldap = Test-NetConnection 10.10.10.10 -Port 389 -WarningAction SilentlyContinue
if (-not $dns -or -not $ldap.TcpTestSucceeded) { throw 'DC01 not reachable (DNS SRV or LDAP 389). Fix the network first.' }
Write-Step 'DC01 reachable: DNS SRV and LDAP OK'

# --- Join (or check the OU if already joined)
if ($cs.PartOfDomain -and $cs.Domain -eq $Domain) {
    Write-Step "$($env:COMPUTERNAME) is already a member of $Domain. Skipping Add-Computer."
    if (-not (Test-Ou)) { exit 2 }
    exit 0
}

$cred = Get-Credential -Message "Domain account allowed to join computers to $Domain (e.g. CORP\t0.admin)"
if ($env:COMPUTERNAME -ne $Name) {
    Add-Computer -DomainName $Domain -OUPath $TargetOu -NewName $Name -Credential $cred -Force
} else {
    Add-Computer -DomainName $Domain -OUPath $TargetOu -Credential $cred -Force
}
Write-Step "Joined $Domain as $Name in $TargetOu. Rebooting in 10 s; then run -PostJoin."
Start-Sleep -Seconds 10
Restart-Computer -Force
