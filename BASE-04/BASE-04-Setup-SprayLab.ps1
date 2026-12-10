<#
.SYNOPSIS
    BASE-04 : Scripting for analysts - create (or remove) the lab accounts for the password-spray
    simulation of section 3. LAB ONLY. Run on DC01 (10.10.10.10), elevated, ActiveDirectory module.

.DESCRIPTION
    Creates OU=BASE04-Lab,DC=corp,DC=internal with the users of the chapter's story:
      * 16 normal users with long random passwords (the spray must fail for them)
      * n.jafari with the deliberately weak password Winter2026!  (the spray succeeds here)
      * k.mousavi, disabled (gives SubStatus 0xc0000072 in 4625)
    It does NOT open SMB on WS01. Do that on WS01 itself (chapter section 3.2), so you see and later
    close exactly what you opened.

    m.ahmadi, it.admin and svc-sql already exist from BASE-01 / BASE-03 and are not touched.
    -Cleanup removes the OU and everything in it.

    WARNING: a weak password on purpose. Never run this outside the isolated lab.

.EXAMPLE
    # DC01, elevated PowerShell
    .\BASE-04-Setup-SprayLab.ps1
.EXAMPLE
    .\BASE-04-Setup-SprayLab.ps1 -Cleanup
#>
[CmdletBinding()]
param([switch]$Cleanup)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory

$domainDn = (Get-ADDomain).DistinguishedName          # DC=corp,DC=internal
$ouName   = 'BASE04-Lab'
$ouDn     = "OU=$ouName,$domainDn"

if ($Cleanup) {
    if (Get-ADOrganizationalUnit -Filter "DistinguishedName -eq '$ouDn'" -ErrorAction SilentlyContinue) {
        Set-ADOrganizationalUnit -Identity $ouDn -ProtectedFromAccidentalDeletion $false
        Remove-ADOrganizationalUnit -Identity $ouDn -Recursive -Confirm:$false
        Write-Host "Removed $ouDn and its users."
    } else {
        Write-Host "$ouDn does not exist."
    }
    return
}

if (-not (Get-ADOrganizationalUnit -Filter "DistinguishedName -eq '$ouDn'" -ErrorAction SilentlyContinue)) {
    New-ADOrganizationalUnit -Name $ouName -Path $domainDn -ProtectedFromAccidentalDeletion $false
}

function New-RandomPassword {
    # 24 chars from a crypto RNG, with all four character classes, so the domain policy accepts it
    $sets = 'ABCDEFGHJKLMNPQRSTUVWXYZ', 'abcdefghijkmnopqrstuvwxyz', '23456789', '!@#$%^&*-_=+'
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $bytes = New-Object byte[] 24
    $rng.GetBytes($bytes)
    $chars = for ($i = 0; $i -lt 24; $i++) { $s = $sets[$i % 4]; $s[$bytes[$i] % $s.Length] }
    -join $chars
}

$users = 'a.rezaei', 's.rahimi', 'h.moradi', 'z.karimi', 'r.hosseini', 'm.kazemi', 'f.najafi',
         'e.sadeghi', 'p.ghasemi', 'l.heidari', 'b.ebrahimi', 'y.akbari', 't.salehi', 'o.bagheri'
foreach ($u in $users + 'n.jafari', 'k.mousavi') {
    if (Get-ADUser -Filter "SamAccountName -eq '$u'" -ErrorAction SilentlyContinue) {
        Write-Host "exists: $u"; continue
    }
    $pw = if ($u -eq 'n.jafari') { 'Winter2026!' } else { New-RandomPassword }
    New-ADUser -Name $u -SamAccountName $u -UserPrincipalName "$u@corp.internal" -Path $ouDn `
        -AccountPassword (ConvertTo-SecureString $pw -AsPlainText -Force) -Enabled ($u -ne 'k.mousavi') `
        -PasswordNeverExpires $true -Description 'BASE-04 lab account'
    Write-Host "created: $u$(if ($u -eq 'k.mousavi') { ' (disabled)' })$(if ($u -eq 'n.jafari') { ' (WEAK password, lab only)' })"
}
$pw = $null

# Lockout policy check: a spray is designed to stay under it. Show what the domain has.
$p = Get-ADDefaultDomainPasswordPolicy
Write-Host ("Domain lockout threshold: {0} (0 = never lock), observation window: {1}" -f $p.LockoutThreshold, $p.LockoutObservationWindow)
