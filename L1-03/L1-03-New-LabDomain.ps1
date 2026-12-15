<#
.SYNOPSIS
    L1-03: build DC01 and the corp.internal forest in three phases.

.DESCRIPTION
    Phase Prepare   : static IP 10.10.10.10/24 (gateway 10.10.10.1, DNS 127.0.0.1 after promotion),
                      time zone UTC, rename to DC01, install AD DS and DNS roles. Reboot afterwards.
    Phase Promote   : Install-ADDSForest corp.internal / CORP, forest and domain mode WinThreshold (2016).
                      Asks for the DSRM password. The server reboots by itself.
    Phase Configure : DNS forwarder (FW01 10.10.10.2), reverse zone, A records for non-domain hosts,
                      OUs, groups, lab users (asks each password), PDC time source (Proxmox host chrony).

    Nothing is hard-coded: every password is asked at run time with Read-Host -AsSecureString.
    Idempotent where possible: existing OUs, users, groups and records are reported and skipped.

.PARAMETER Phase
    Prepare, Promote or Configure.

.PARAMETER TimeSource
    NTP peer for the PDC emulator. Default 192.168.50.10 (Proxmox host, EXAMPLE address).

.EXAMPLE
    # DC01, elevated Windows PowerShell 5.1, Windows Server 2022
    .\L1-03-New-LabDomain.ps1 -Phase Prepare
    .\L1-03-New-LabDomain.ps1 -Phase Promote
    .\L1-03-New-LabDomain.ps1 -Phase Configure

.NOTES
    Chapter L1-03 Building the SOC lab. Lab only. Accounts created here are documented in the as-built
    WITHOUT passwords. Store passwords in a password manager.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Prepare', 'Promote', 'Configure')][string]$Phase,
    [string]$TimeSource = '192.168.50.10'
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$DomainFqdn = 'corp.internal'
$NetBios    = 'CORP'
$DomainDn   = 'DC=corp,DC=internal'
$DcIp       = '10.10.10.10'
$Gateway    = '10.10.10.1'
$LogDir     = 'C:\ProgramData\L1-03'
New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
$Log = Join-Path $LogDir 'domain-build.log'

function Write-Step([string]$msg) {
    $line = '{0} {1}' -f (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'), $msg
    Write-Host $line
    Add-Content -Path $Log -Value $line
}

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run from an elevated PowerShell session.'
}

switch ($Phase) {

'Prepare' {
    $nic = Get-NetAdapter | Where-Object Status -eq 'Up' | Select-Object -First 1
    if (-not $nic) { throw 'No connected network adapter.' }
    Write-Step "Using adapter $($nic.Name)"
    $existing = Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue
    if ($existing.IPAddress -notcontains $DcIp) {
        Set-NetIPInterface -InterfaceIndex $nic.ifIndex -Dhcp Disabled
        $existing | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
        Get-NetRoute -InterfaceIndex $nic.ifIndex -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
            Remove-NetRoute -Confirm:$false
        New-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress $DcIp -PrefixLength 24 -DefaultGateway $Gateway | Out-Null
    }
    # FW01 resolves for now; after promotion DNS points to the DC itself
    Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses '10.10.10.2'
    Set-TimeZone -Id 'UTC'
    Write-Step "IP $DcIp/24 gw $Gateway, time zone UTC"

    Install-WindowsFeature AD-Domain-Services, DNS -IncludeManagementTools | Out-Null
    Write-Step 'AD DS and DNS roles installed'

    if ($env:COMPUTERNAME -ne 'DC01') {
        Rename-Computer -NewName 'DC01' -Force
        Write-Step 'Renamed to DC01. Reboot now, then run -Phase Promote.'
    } else {
        Write-Step 'Name already DC01. Run -Phase Promote.'
    }
}

'Promote' {
    if ($env:COMPUTERNAME -ne 'DC01') { throw 'Reboot after Prepare first (name is not DC01 yet).' }
    $dsrm = Read-Host -AsSecureString 'DSRM (Directory Services Restore Mode) password'
    Write-Step "Promoting: forest $DomainFqdn ($NetBios)"
    Install-ADDSForest -DomainName $DomainFqdn -DomainNetbiosName $NetBios `
        -ForestMode WinThreshold -DomainMode WinThreshold -InstallDns `
        -SafeModeAdministratorPassword $dsrm -NoRebootOnCompletion:$false -Force
}

'Configure' {
    Import-Module ActiveDirectory
    Import-Module DnsServer

    # --- DNS client of the DC itself, forwarder, reverse zone, records
    $nic = Get-NetAdapter | Where-Object Status -eq 'Up' | Select-Object -First 1
    Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses '127.0.0.1'
    Set-DnsServerForwarder -IPAddress '10.10.10.2' -UseRootHint $false
    Write-Step 'DNS forwarder -> FW01 10.10.10.2 (Unbound), root hints off'

    if (-not (Get-DnsServerZone -Name '10.10.10.in-addr.arpa' -ErrorAction SilentlyContinue)) {
        Add-DnsServerPrimaryZone -NetworkId '10.10.10.0/24' -ReplicationScope Forest
        Write-Step 'Reverse zone 10.10.10.0/24 created'
    }
    $records = [ordered]@{ 'mikrotik' = '10.10.10.1'; 'fw01' = '10.10.10.2'; 'srv-lnx01' = '10.10.10.30';
                           'wazuh' = '10.10.10.50'; 'so01' = '10.10.10.60' }
    foreach ($name in $records.Keys) {
        if (Get-DnsServerResourceRecord -ZoneName $DomainFqdn -Name $name -RRType A -ErrorAction SilentlyContinue) {
            Write-Step "DNS A $name exists"
        } else {
            Add-DnsServerResourceRecordA -ZoneName $DomainFqdn -Name $name -IPv4Address $records[$name] -CreatePtr
            Write-Step "DNS A $name -> $($records[$name]) (+PTR)"
        }
    }

    # --- OUs
    foreach ($ou in 'Workstations', 'Servers', 'CorpUsers', 'AdminAccounts', 'Groups') {
        $dn = "OU=$ou,$DomainDn"
        if (Get-ADOrganizationalUnit -Filter "DistinguishedName -eq '$dn'" -ErrorAction SilentlyContinue) {
            Write-Step "OU $ou exists"
        } else {
            New-ADOrganizationalUnit -Name $ou -Path $DomainDn -ProtectedFromAccidentalDeletion $true
            Write-Step "OU $ou created"
        }
    }

    # --- Groups
    if (-not (Get-ADGroup -Filter "SamAccountName -eq 'WS-LocalAdmins'" -ErrorAction SilentlyContinue)) {
        New-ADGroup -Name 'WS-LocalAdmins' -SamAccountName 'WS-LocalAdmins' -GroupScope Global -GroupCategory Security `
            -Path "OU=Groups,$DomainDn" -Description 'L1-03: local Administrators on WS01 and WS02'
        Write-Step 'Group WS-LocalAdmins created'
    }

    # --- Users: name, OU, description, groups
    $users = @(
        @{ Sam = 'm.ahmadi'; Ou = 'CorpUsers';     Desc = 'L1-03 user of WS01 (BASE-01)';        Groups = @() },
        @{ Sam = 's.rahimi'; Ou = 'CorpUsers';     Desc = 'L1-03 user of WS02 (BASE-04, BASE-05)'; Groups = @() },
        @{ Sam = 'it.admin'; Ou = 'AdminAccounts'; Desc = 'L1-03 workstation admin (BASE-01)';   Groups = @('WS-LocalAdmins') },
        @{ Sam = 't0.admin'; Ou = 'AdminAccounts'; Desc = 'L1-03 Tier 0 domain admin for lab work'; Groups = @('Domain Admins') }
    )
    foreach ($u in $users) {
        if (Get-ADUser -Filter "SamAccountName -eq '$($u.Sam)'" -ErrorAction SilentlyContinue) {
            Write-Step "User $($u.Sam) exists (not changed)"
        } else {
            $pw = Read-Host -AsSecureString "Password for $($u.Sam)"
            New-ADUser -Name $u.Sam -SamAccountName $u.Sam -UserPrincipalName "$($u.Sam)@$DomainFqdn" `
                -Path "OU=$($u.Ou),$DomainDn" -AccountPassword $pw -Enabled $true -Description $u.Desc
            Write-Step "User $($u.Sam) created in OU=$($u.Ou)"
        }
        foreach ($g in $u.Groups) { Add-ADGroupMember -Identity $g -Members $u.Sam -ErrorAction SilentlyContinue }
    }

    # --- Time: PDC emulator syncs from the Proxmox host and advertises itself as reliable
    & w32tm.exe /config "/manualpeerlist:$TimeSource,0x8" /syncfromflags:manual /reliable:yes /update | Out-Null
    Restart-Service w32time
    Start-Sleep -Seconds 5
    & w32tm.exe /resync /rediscover | Out-Null
    Write-Step "w32time: peer $TimeSource, reliable:yes"

    # --- Verification summary
    Get-ADDomain | Select-Object DNSRoot, NetBIOSName, DomainMode, PDCEmulator | Format-Table -AutoSize | Out-Host
    & w32tm.exe /query /source
    & dcdiag.exe /test:advertising /test:services /test:fsmocheck /q
    Write-Step 'Configure done. Next: BASE-03-Set-DCAuditPolicy.ps1 on DC01, then join WS01 and WS02.'
}
}
