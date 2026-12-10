<#
.SYNOPSIS
    BASE-03: revert everything BASE-03-Setup-VulnLab.ps1 created. Run on DC01 (corp.internal) after
    you finish the scenario. Leaves no weakened object behind.

.DESCRIPTION
    Removes the IT-Admins -> Domain Admins nesting FIRST (the most dangerous item), then deletes the
    lab accounts, the group, and the Lab OU. Also resets any key material the attack touched:
      - rotates the krbtgt password TWICE (recommended after any DCSync / Golden Ticket exercise),
        with a wait between rotations so the change replicates; in a single-DC lab the wait is short.
    Safe to run more than once. Only runs on corp.internal / DC01.

.PARAMETER RotateKrbtgt
    Reset the krbtgt account password twice. Do this after you have practised DCSync or Golden Ticket,
    so a ticket forged in the lab can no longer be used. Default: on.

.PARAMETER KrbtgtWaitSeconds
    Seconds between the two krbtgt resets. Default 60 (enough for a single-DC lab; use 10+ hours in a
    real multi-DC domain so the first reset replicates before the second).

.EXAMPLE
    # DC01, elevated PowerShell
    .\BASE-03-Cleanup-VulnLab.ps1
    .\BASE-03-Cleanup-VulnLab.ps1 -RotateKrbtgt:$false

.NOTES
    Chapter BASE-03. PowerShell 5.1 + ActiveDirectory module.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [switch]$RotateKrbtgt = $true,
    [int]$KrbtgtWaitSeconds = 60
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory

$ExpectedDomain = 'corp.internal'
$ExpectedHost   = 'DC01'
$LabOU          = 'OU=Lab,DC=corp,DC=internal'
$SqlUser        = 'svc-sql'
$LegacyUser     = 'svc-legacy'
$PrivGroup      = 'IT-Admins'

$domain = (Get-ADDomain).DNSRoot
if ($domain -ne $ExpectedDomain -or $env:COMPUTERNAME -ne $ExpectedHost) {
    throw "Refusing to run: expected $ExpectedDomain on $ExpectedHost."
}

function Reset-Krbtgt {
    $krbtgt = Get-ADUser krbtgt
    $pwd = ([System.Web.Security.Membership]::GeneratePassword(32,8))
    Set-ADAccountPassword -Identity $krbtgt -NewPassword (ConvertTo-SecureString $pwd -AsPlainText -Force) -Reset
}

# 1. Break the dangerous nesting first.
if (Get-ADGroup -Filter "sAMAccountName -eq '$PrivGroup'" -ErrorAction SilentlyContinue) {
    if ($PSCmdlet.ShouldProcess("Domain Admins", "remove member $PrivGroup")) {
        Remove-ADGroupMember -Identity 'Domain Admins' -Members $PrivGroup -Confirm:$false -ErrorAction SilentlyContinue
    }
}

# 2. Delete the lab accounts and group.
foreach ($u in @($SqlUser, $LegacyUser)) {
    if (Get-ADUser -Filter "sAMAccountName -eq '$u'" -ErrorAction SilentlyContinue) {
        if ($PSCmdlet.ShouldProcess($u, 'Remove-ADUser')) { Remove-ADUser -Identity $u -Confirm:$false }
    }
}
if (Get-ADGroup -Filter "sAMAccountName -eq '$PrivGroup'" -ErrorAction SilentlyContinue) {
    if ($PSCmdlet.ShouldProcess($PrivGroup, 'Remove-ADGroup')) { Remove-ADGroup -Identity $PrivGroup -Confirm:$false }
}

# 3. Delete the OU (unprotect, then remove its contents).
if (Get-ADOrganizationalUnit -Filter "distinguishedName -eq '$LabOU'" -ErrorAction SilentlyContinue) {
    if ($PSCmdlet.ShouldProcess($LabOU, 'Remove-ADOrganizationalUnit -Recursive')) {
        Set-ADOrganizationalUnit -Identity $LabOU -ProtectedFromAccidentalDeletion $false
        Remove-ADOrganizationalUnit -Identity $LabOU -Recursive -Confirm:$false
    }
}

# 4. Rotate krbtgt twice (after any DCSync / Golden Ticket practice).
if ($RotateKrbtgt) {
    if ($PSCmdlet.ShouldProcess('krbtgt', "reset password twice, $KrbtgtWaitSeconds s apart")) {
        Add-Type -AssemblyName System.Web
        Reset-Krbtgt
        Write-Host "krbtgt reset 1 done. Waiting $KrbtgtWaitSeconds s for replication..."
        Start-Sleep -Seconds $KrbtgtWaitSeconds
        Reset-Krbtgt
        Write-Host 'krbtgt reset 2 done. Any lab-forged Golden Ticket is now invalid.'
    }
}

Write-Host 'Cleanup complete. Verify with: Get-ADGroupMember "Domain Admins"' -ForegroundColor Green
