<#
.SYNOPSIS
    L3-09: disable (and optionally reset) a list of domain accounts during a major incident, with a before-state
    record, a "do not re-enable" marker for the service desk, a CDB list for Wazuh, and an exact undo.

.DESCRIPTION
    Containment of identities is the step that is most often done badly under pressure:
      - accounts disabled with no record of their previous state, so nobody can undo cleanly
      - the service desk re-enables an account at 07:00 because the user called (rule 103911 catches this)
      - the last working Domain Admin is disabled and the team locks itself out of its own domain
      - "disabled" is reported as "evicted" although live sessions and issued tickets still work (chapter 2.7)

    -Mode Disable  : for each account in the CSV
                       1. records the before-state to <OutDir>\<Incident>-<Decision>-before.json
                       2. prefixes Description with "[IR HOLD <Incident> <Decision>]" (visible in ADUC to the service desk)
                       3. disables the account; with -ResetPassword also sets a random 32-char password (not shown,
                          not stored: the owner gets a new one in person later)
                       4. appends "<sam>:<Incident> <Decision> disabled <time>Z <reason>" to <OutDir>\l309-ir-disabled
                          (copy to the Wazuh manager: /var/ossec/etc/lists/l309/l309-ir-disabled, rules 103911-103913)
    -Mode Decoy    : creates a DISABLED account with the given name (e.g. the attacker's account name that does not
                     exist in a restored AD) so that any use produces 4768 0x12 / 4625 0xC0000072 with the source
                     (rules 103912, 103913) instead of a silent "unknown principal". Random password, never used.
    -Mode Restore  : reads the before.json of a decision and restores Enabled and Description. Does not restore
                     passwords (cannot, by design).
    -Mode Report   : prints the current state of the accounts in the CSV.

    Safety checks: refuses to disable the account running the script; refuses if after the change fewer than
    -MinEnabledDomainAdmins (default 1) enabled members of Domain Admins would remain; -WhatIf is supported.

.PARAMETER CsvPath
    CSV with columns SamAccountName,Reason. Example in chapter section 3.7.2.

.EXAMPLE
    # restored DC01 in the clean room (chapter 4), CORP\Administrator (break-glass), elevated Windows PowerShell 5.1
    .\L3-09-Invoke-AccountContainment.ps1 -Mode Disable -CsvPath .\inc012-accounts.csv -Incident INC-2027-012 -Decision D-09 -ResetPassword -WhatIf
    .\L3-09-Invoke-AccountContainment.ps1 -Mode Disable -CsvPath .\inc012-accounts.csv -Incident INC-2027-012 -Decision D-09 -ResetPassword
    .\L3-09-Invoke-AccountContainment.ps1 -Mode Decoy -DecoyName svc_bkpmon -Incident INC-2027-012 -Decision D-09
    .\L3-09-Invoke-AccountContainment.ps1 -Mode Restore -Incident INC-2027-012 -Decision D-09

.NOTES
    Chapter L3-09, sections 3.7.2 and 4. Lab only as written; for a client adapt OU and the Tier 0 group list.
    Not executed in the writing environment. Needs the ActiveDirectory module (RSAT or a DC).
    Sensitive data: the before.json holds account names, group memberships and timestamps. Treat as evidence.
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][ValidateSet('Disable', 'Decoy', 'Restore', 'Report')][string]$Mode,
    [string]$CsvPath,
    [Parameter(Mandatory)][ValidatePattern('^INC-\d{4}-\d{3}$')][string]$Incident,
    [ValidatePattern('^D-\d{2}$')][string]$Decision = 'D-00',
    [string]$DecoyName,
    [string]$DecoyOu = 'OU=CorpUsers,DC=corp,DC=internal',
    [switch]$ResetPassword,
    [int]$MinEnabledDomainAdmins = 1,
    [string]$OutDir = 'C:\ProgramData\L309IR'
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory

function Get-Utc { (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss') + 'Z' }
function New-RandomSecret {
    $bytes = New-Object byte[] 32
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    # base64 plus fixed classes so domain complexity policy is always met
    $s = [Convert]::ToBase64String($bytes).Substring(0, 28) + 'aZ9!'
    return (ConvertTo-SecureString $s -AsPlainText -Force)
}

if (-not (Test-Path $OutDir)) {
    New-Item -ItemType Directory -Path $OutDir | Out-Null
    & icacls.exe $OutDir /inheritance:r /grant:r 'BUILTIN\Administrators:(OI)(CI)F' 'NT AUTHORITY\SYSTEM:(OI)(CI)F' | Out-Null
}
$before = Join-Path $OutDir "$Incident-$Decision-before.json"
$cdb    = Join-Path $OutDir 'l309-ir-disabled'
$me     = $env:USERNAME.ToLower()

switch ($Mode) {

'Report' {
    if (-not $CsvPath) { throw '-CsvPath is required' }
    Import-Csv $CsvPath | ForEach-Object {
        Get-ADUser -Identity $_.SamAccountName -Properties Enabled, Description, pwdLastSet, lastLogonTimestamp |
            Select-Object SamAccountName, Enabled,
                @{ n = 'PwdLastSetUtc'; e = { [datetime]::FromFileTimeUtc($_.pwdLastSet) } },
                @{ n = 'LastLogonUtc';  e = { if ($_.lastLogonTimestamp) { [datetime]::FromFileTimeUtc($_.lastLogonTimestamp) } } },
                Description
    } | Format-Table -AutoSize
}

'Disable' {
    if (-not $CsvPath) { throw '-CsvPath is required' }
    $rows = @(Import-Csv $CsvPath)
    if ($rows | Where-Object { $_.SamAccountName.ToLower() -eq $me }) { throw "Refusing: the list contains the account running this script ($me)." }

    $daEnabled = @(Get-ADGroupMember 'Domain Admins' -Recursive | Where-Object objectClass -eq 'user' |
        ForEach-Object { Get-ADUser $_ -Properties Enabled } | Where-Object Enabled)
    $remaining = @($daEnabled | Where-Object { $rows.SamAccountName -notcontains $_.SamAccountName })
    if ($remaining.Count -lt $MinEnabledDomainAdmins) {
        throw "Refusing: only $($remaining.Count) enabled Domain Admin(s) would remain ($($remaining.SamAccountName -join ', ')). Keep a break-glass account."
    }

    $record = @()
    foreach ($r in $rows) {
        $u = Get-ADUser -Identity $r.SamAccountName -Properties Enabled, Description, pwdLastSet, lastLogonTimestamp, MemberOf, whenChanged
        $record += [pscustomobject]@{
            SamAccountName = $u.SamAccountName; Enabled = $u.Enabled; Description = $u.Description
            PwdLastSetUtc = ([datetime]::FromFileTimeUtc($u.pwdLastSet)).ToString('o')
            LastLogonUtc  = $(if ($u.lastLogonTimestamp) { ([datetime]::FromFileTimeUtc($u.lastLogonTimestamp)).ToString('o') } else { $null })
            MemberOf = @($u.MemberOf); Reason = $r.Reason; RecordedUtc = (Get-Utc); RecordedBy = $me
        }
    }
    if (-not $WhatIfPreference) { ConvertTo-Json -InputObject @($record) -Depth 4 | Set-Content -Path $before -Encoding UTF8 }

    foreach ($r in $rows) {
        $sam = $r.SamAccountName
        $u = Get-ADUser -Identity $sam -Properties Description
        $tag = "[IR HOLD $Incident $Decision]"
        if ($PSCmdlet.ShouldProcess($sam, "disable$(if ($ResetPassword) { ' + random password reset' })")) {
            $desc = if ($u.Description -and $u.Description.StartsWith('[IR HOLD')) { $u.Description } else { "$tag $($u.Description)".Trim() }
            Set-ADUser -Identity $sam -Description $desc
            if ($ResetPassword) { Set-ADAccountPassword -Identity $sam -Reset -NewPassword (New-RandomSecret) }
            Disable-ADAccount -Identity $sam
            $t = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmZ')
            $reason = ($r.Reason -replace '[:\r\n]', ' ')
            Add-Content -Path $cdb -Value ("{0}:{1} {2} disabled {3} {4}" -f $sam.ToLower(), $Incident, $Decision, $t, $reason) -Encoding ASCII
            Write-Host "[$(Get-Utc)] $sam disabled$(if ($ResetPassword) { ', password reset' }). Expect 4725 (rule 103910)$(if ($ResetPassword) { ' and 4724' })."
        }
    }
    Write-Host "Before-state: $before"
    Write-Host "CDB lines   : $cdb  -> copy to /var/ossec/etc/lists/l309/l309-ir-disabled on 10.10.10.50, then restart wazuh-manager"
    Write-Host 'Reminder    : disabled is not evicted. Existing sessions and issued service tickets keep working until they end (chapter 2.7).'
}

'Decoy' {
    if (-not $DecoyName) { throw '-DecoyName is required' }
    if (Get-ADUser -Filter "SamAccountName -eq '$DecoyName'" -ErrorAction SilentlyContinue) { throw "$DecoyName already exists: it is not a decoy, investigate it." }
    if ($PSCmdlet.ShouldProcess($DecoyName, 'create disabled decoy account')) {
        New-ADUser -Name $DecoyName -SamAccountName $DecoyName -UserPrincipalName "$DecoyName@corp.internal" -Path $DecoyOu `
            -AccountPassword (New-RandomSecret) -Enabled $false -Description "[IR DECOY $Incident $Decision] attacker account name. Never enable."
        $t = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmZ')
        Add-Content -Path $cdb -Value ("{0}:{1} {2} decoy re-created disabled {3} attacker account name" -f $DecoyName.ToLower(), $Incident, $Decision, $t) -Encoding ASCII
        Write-Host "[$(Get-Utc)] decoy $DecoyName created disabled in $DecoyOu. Any use -> 4768 status 0x12 / 4625 0xC0000072 (rules 103912, 103913)."
    }
}

'Restore' {
    if (-not (Test-Path $before)) { throw "No before-state file $before" }
    foreach ($r in @(Get-Content $before -Raw | ConvertFrom-Json)) {
        if ($PSCmdlet.ShouldProcess($r.SamAccountName, "restore Enabled=$($r.Enabled) and Description")) {
            if ($r.Description) { Set-ADUser -Identity $r.SamAccountName -Description ([string]$r.Description) }
            else { Set-ADUser -Identity $r.SamAccountName -Clear Description }
            if ($r.Enabled) { Enable-ADAccount -Identity $r.SamAccountName }
            Write-Host "[$(Get-Utc)] $($r.SamAccountName) restored (Enabled=$($r.Enabled)). Password NOT restored. Remove its line from l309-ir-disabled."
        }
    }
}
}
