<#
.SYNOPSIS
    BASE-03 LAB ONLY: create the deliberately misconfigured Active Directory objects used by the
    "regular user to Domain Admin" scenario. Run on DC01 (corp.internal) in the isolated lab.

.DESCRIPTION
    !!! ISOLATED LAB ONLY !!!
    This script WEAKENS the domain on purpose: a service account with a guessable password and an SPN
    (Kerberoastable), a user with Kerberos pre-authentication disabled (AS-REP roastable), a custom
    group nested into Domain Admins, and a dangerous ACL that lets the service account control that
    group. Running it anywhere real is reckless and in many places illegal. It refuses to run unless:
        - the domain is exactly corp.internal, and
        - the computer is exactly DC01, and
        - you pass -IUnderstandThisWeakensTheDomain.

    The attack chain it enables (teaching the defender to read each step in the logs):
        1. svc-sql has SPN MSSQLSvc/sql01.corp.internal:1433 and weak password -> Kerberoasting (4769, RC4).
        2. Cracked svc-sql has GenericAll over the group CORP\IT-Admins -> can add any member (ACL abuse).
        3. CORP\IT-Admins is a member of Domain Admins (dangerous nesting) -> adding a member = effective DA.
        4. As DA, DCSync pulls krbtgt and all hashes (4662 with replication rights) -> full compromise.
    Bonus: svc-legacy has "Do not require Kerberos preauthentication" -> AS-REP roasting (4768, PreAuthType 0).

    Revert everything with BASE-03-Cleanup-VulnLab.ps1.

.PARAMETER IUnderstandThisWeakensTheDomain
    Required safety switch. Without it the script only prints what it would do.

.EXAMPLE
    # DC01, elevated PowerShell
    .\BASE-03-Setup-VulnLab.ps1                                   # dry run, prints the plan
    .\BASE-03-Setup-VulnLab.ps1 -IUnderstandThisWeakensTheDomain  # actually provision

.NOTES
    Chapter BASE-03. Passwords here are intentionally weak lab secrets. Change the OU/names only if
    your lab already uses corp.internal with DC01. PowerShell 5.1 + ActiveDirectory module (RSAT-AD).
#>
[CmdletBinding()]
param(
    [switch]$IUnderstandThisWeakensTheDomain
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory

# ---- lab values (match the project standard lab) ----
$ExpectedDomain = 'corp.internal'
$ExpectedHost   = 'DC01'
$LabOU          = 'OU=Lab,DC=corp,DC=internal'
$WeakPwdSql     = 'Summer2026!'      # lab-only, deliberately crackable
$WeakPwdLegacy  = 'Autumn2026!'      # lab-only
$SqlUser        = 'svc-sql'
$LegacyUser     = 'svc-legacy'
$PrivGroup      = 'IT-Admins'
$StdUser        = 'm.ahmadi'         # standard user, starting point (created in BASE-01 context)

# ---- guard rails ----
$domain = (Get-ADDomain).DNSRoot
$host   = $env:COMPUTERNAME
Write-Host "Domain: $domain   Host: $host" -ForegroundColor Cyan
if ($domain -ne $ExpectedDomain -or $host -ne $ExpectedHost) {
    throw "Refusing to run: expected domain $ExpectedDomain on host $ExpectedHost. This is a LAB ONLY script."
}
if (-not $IUnderstandThisWeakensTheDomain) {
    Write-Warning 'DRY RUN. Nothing changed. This script weakens the domain on purpose.'
    Write-Host 'It would create:'
    Write-Host "  OU    $LabOU"
    Write-Host "  user  $SqlUser    SPN MSSQLSvc/sql01.corp.internal:1433, weak password, RC4 allowed (Kerberoastable)"
    Write-Host "  user  $LegacyUser  DOES_NOT_REQUIRE_PREAUTH set (AS-REP roastable)"
    Write-Host "  group $PrivGroup   nested INTO Domain Admins"
    Write-Host "  ACL   $SqlUser granted GenericAll over group $PrivGroup"
    Write-Host 'Re-run with -IUnderstandThisWeakensTheDomain to provision.'
    return
}

$banner = @'
=====================================================================
  BASE-03 VULN LAB SETUP
  This intentionally weakens corp.internal for detection training.
  ISOLATED LAB ONLY. Revert with BASE-03-Cleanup-VulnLab.ps1.
=====================================================================
'@
Write-Host $banner -ForegroundColor Yellow

# ---- OU ----
if (-not (Get-ADOrganizationalUnit -Filter "distinguishedName -eq '$LabOU'" -ErrorAction SilentlyContinue)) {
    New-ADOrganizationalUnit -Name 'Lab' -Path 'DC=corp,DC=internal' -ProtectedFromAccidentalDeletion $false
    Write-Host "Created OU $LabOU"
}

# ---- 1. Kerberoastable service account ----
$sqlSec = ConvertTo-SecureString $WeakPwdSql -AsPlainText -Force
if (Get-ADUser -Filter "sAMAccountName -eq '$SqlUser'" -ErrorAction SilentlyContinue) {
    Set-ADAccountPassword -Identity $SqlUser -NewPassword $sqlSec -Reset
} else {
    New-ADUser -Name 'svc-sql (LAB)' -SamAccountName $SqlUser -UserPrincipalName "$SqlUser@corp.internal" `
        -Path $LabOU -AccountPassword $sqlSec -Enabled $true -PasswordNeverExpires $true `
        -Description 'LAB-ONLY Kerberoastable service account (BASE-03)'
}
# SPN makes it Kerberoastable; leaving msDS-SupportedEncryptionTypes unset lets the KDC still issue RC4 (0x17).
Set-ADUser -Identity $SqlUser -ServicePrincipalNames @{Replace='MSSQLSvc/sql01.corp.internal:1433'}
Write-Host "svc-sql ready: SPN set, weak password, RC4-issuable (Kerberoastable)."

# ---- 2. AS-REP roastable account ----
$legSec = ConvertTo-SecureString $WeakPwdLegacy -AsPlainText -Force
if (Get-ADUser -Filter "sAMAccountName -eq '$LegacyUser'" -ErrorAction SilentlyContinue) {
    Set-ADAccountPassword -Identity $LegacyUser -NewPassword $legSec -Reset
} else {
    New-ADUser -Name 'svc-legacy (LAB)' -SamAccountName $LegacyUser -UserPrincipalName "$LegacyUser@corp.internal" `
        -Path $LabOU -AccountPassword $legSec -Enabled $true -PasswordNeverExpires $true `
        -Description 'LAB-ONLY AS-REP roastable account (BASE-03)'
}
# DONT_REQ_PREAUTH -> AS-REP can be requested without the user and roasted offline.
Set-ADAccountControl -Identity $LegacyUser -DoesNotRequirePreAuth $true
Write-Host "svc-legacy ready: pre-authentication disabled (AS-REP roastable)."

# ---- 3. Privileged custom group nested into Domain Admins ----
if (-not (Get-ADGroup -Filter "sAMAccountName -eq '$PrivGroup'" -ErrorAction SilentlyContinue)) {
    New-ADGroup -Name $PrivGroup -SamAccountName $PrivGroup -GroupScope Global -GroupCategory Security `
        -Path $LabOU -Description 'LAB-ONLY group dangerously nested into Domain Admins (BASE-03)'
}
Add-ADGroupMember -Identity 'Domain Admins' -Members $PrivGroup -ErrorAction SilentlyContinue
Write-Host "Group $PrivGroup created and nested INTO Domain Admins (dangerous on purpose)."

# ---- 4. Dangerous ACL: svc-sql gets GenericAll over the IT-Admins group ----
$sqlObj  = Get-ADUser  $SqlUser
$grpObj  = Get-ADGroup $PrivGroup
$grpDN   = $grpObj.DistinguishedName
$sqlSid  = [System.Security.Principal.SecurityIdentifier]$sqlObj.SID
$acl     = Get-Acl "AD:$grpDN"
$ace     = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
    $sqlSid,
    [System.DirectoryServices.ActiveDirectoryRights]::GenericAll,
    [System.Security.AccessControl.AccessControlType]::Allow,
    [System.DirectoryServices.ActiveDirectorySecurityInheritance]::None)
$acl.AddAccessRule($ace)
Set-Acl -Path "AD:$grpDN" -AclObject $acl
Write-Host "ACL: $SqlUser now has GenericAll over group $PrivGroup (ACL abuse path)."

Write-Host ''
Write-Host 'VULN LAB READY.' -ForegroundColor Green
Write-Host 'Attack chain to run from the attacker host (10.10.99.5) / a domain workstation as CORP\m.ahmadi:'
Write-Host "  1) Recon:        SharpHound / BloodHound.py, import into BloodHound CE."
Write-Host "  2) Kerberoast:   request a TGS for $SqlUser's SPN, crack $WeakPwdSql offline."
Write-Host "  3) ACL abuse:    as $SqlUser, add a controlled account to group $PrivGroup."
Write-Host "  4) DCSync:       as effective Domain Admin, replicate krbtgt and all hashes."
Write-Host 'Then read the Security log on DC01 for 4769 (RC4), 4768 (PreAuthType 0), 4728/4756, 5136, 4662.'
