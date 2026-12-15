<#
.SYNOPSIS
    L3-09: read-only checks on a domain controller restored from backup into the clean room, BEFORE it is trusted
    again. Answers one question: "does this restore point already contain the attacker?"

.DESCRIPTION
    A backup taken after the intrusion started restores the attacker with the data. The restore point is chosen from
    the earliest evidence of compromise (chapter 2.9), and then PROVEN clean with checks like these. Each check prints
    PASS, REVIEW or FAIL. REVIEW means "a human must look"; it is not a pass.

    Checks (read-only, nothing is changed):
      C01  accounts created on or after -SuspectSince (the restore point should predate the intrusion)
      C02  members of Tier 0 groups (recursive) compared with -ExpectedTier0
      C03  accounts with adminCount=1 that are no longer in a protected group (leftover or hidden admin)
      C04  non-default principals with replication rights on the domain root (DCSync backdoor, L2-06 2.9)
      C05  non-default principals with write rights on AdminSDHolder (L2-06 2.11)
      C06  GPOs changed on or after -SuspectSince, and GPOs whose SYSVOL folder holds ScheduledTasks.xml
      C07  executables or installers anywhere under SYSVOL (NETLOGON included)
      C08  accounts with sIDHistory
      C09  computers other than DCs trusted for unconstrained delegation
      C10  krbtgt KVNO and pwdLastSet (the key the attacker may hold)
      C11  non-Microsoft scheduled tasks on this DC
      C12  services whose binary is outside Windows, Program Files and ProgramData\Microsoft
    Report: console + JSON in -OutDir.

.PARAMETER SuspectSince
    Earliest time the attacker may have been present (UTC). Scenario INC-2027-012: initial access 2027-09-09 13:20Z,
    restore point 2027-09-01 02:00Z. Use the earliest evidence minus a margin, never the "first alert" time.

.EXAMPLE
    # restored DC01 (VM 910 on vmbr4, clean room), Proxmox console, CORP\Administrator, elevated Windows PowerShell 5.1
    .\L3-09-Test-RestoredDC.ps1 -SuspectSince '2027-09-02T00:00:00Z' -ExpectedTier0 Administrator,t0.admin

.NOTES
    Chapter L3-09, sections 3.8 and 4. Not executed in the writing environment. Needs the ActiveDirectory and
    GroupPolicy modules (present on a DC). It is a first filter, not a full AD security assessment: tools such as
    PingCastle or Purple Knight go much deeper (chapter 2.9). Isolated DC: DNS forwarder tests in dcdiag fail by design.
    Sensitive data: the report lists privileged accounts and ACLs. Treat as evidence.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][datetime]$SuspectSince,
    [string[]]$ExpectedTier0 = @('Administrator', 't0.admin'),
    [string]$OutDir = 'C:\ProgramData\L309IR'
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory
Import-Module GroupPolicy

$since  = $SuspectSince.ToUniversalTime()
$domain = Get-ADDomain
$dn     = $domain.DistinguishedName
$sysvol = "C:\Windows\SYSVOL\domain"
$results = New-Object System.Collections.ArrayList

function Add-Result([string]$Id, [string]$Verdict, [string]$Title, $Detail) {
    [void]$results.Add([pscustomobject]@{ Id = $Id; Verdict = $Verdict; Title = $Title; Detail = $Detail })
    $color = @{ PASS = 'Green'; REVIEW = 'Yellow'; FAIL = 'Red' }[$Verdict]
    Write-Host ("[{0}] {1,-6} {2}" -f $Id, $Verdict, $Title) -ForegroundColor $color
    if ($Detail) { @($Detail) | ForEach-Object { Write-Host "         $_" } }
}

# Well-known SIDs/names that legitimately hold replication rights or AdminSDHolder write
$okPrincipals = @(
    'NT AUTHORITY\SYSTEM', 'NT AUTHORITY\ENTERPRISE DOMAIN CONTROLLERS', 'BUILTIN\Administrators',
    "$($domain.NetBIOSName)\Domain Admins", "$($domain.NetBIOSName)\Enterprise Admins", "$($domain.NetBIOSName)\Domain Controllers",
    "$($domain.NetBIOSName)\Enterprise Read-only Domain Controllers", "$($domain.NetBIOSName)\Read-only Domain Controllers",
    'NT AUTHORITY\SELF', 'BUILTIN\Pre-Windows 2000 Compatible Access', 'Everyone', 'NT AUTHORITY\Authenticated Users',
    "$($domain.NetBIOSName)\Cert Publishers", 'BUILTIN\Windows Authorization Access Group', 'BUILTIN\Terminal Server License Servers'
)

# C01
$new = @(Get-ADUser -Filter * -Properties whenCreated | Where-Object { $_.whenCreated.ToUniversalTime() -ge $since })
if ($new.Count -eq 0) { Add-Result 'C01' 'PASS' "no user created since $($since.ToString('u'))" $null }
else { Add-Result 'C01' 'FAIL' "$($new.Count) user(s) created since $($since.ToString('u')) - restore point may contain the attacker" ($new | ForEach-Object { "$($_.SamAccountName) created $($_.whenCreated.ToUniversalTime().ToString('u'))" }) }

# C02
$tier0Groups = 'Domain Admins', 'Enterprise Admins', 'Schema Admins', 'Administrators', 'Account Operators', 'Backup Operators',
               'Server Operators', 'Print Operators', 'DnsAdmins', 'Group Policy Creator Owners'
$found = @()
foreach ($g in $tier0Groups) {
    $grp = Get-ADGroup -Filter "Name -eq '$g'" -ErrorAction SilentlyContinue
    if (-not $grp) { continue }
    foreach ($m in @(Get-ADGroupMember $grp -Recursive -ErrorAction SilentlyContinue | Where-Object objectClass -eq 'user')) {
        $found += [pscustomobject]@{ Group = $g; Member = $m.SamAccountName }
    }
}
$unexpected = @($found | Where-Object { $ExpectedTier0 -notcontains $_.Member })
if ($unexpected.Count -eq 0) { Add-Result 'C02' 'PASS' "Tier 0 groups contain only: $($ExpectedTier0 -join ', ')" $null }
else { Add-Result 'C02' 'FAIL' 'unexpected Tier 0 members' ($unexpected | ForEach-Object { "$($_.Member) in $($_.Group)" }) }

# C03
$protected = @($found.Member | Select-Object -Unique)
$orphan = @(Get-ADUser -Filter 'adminCount -eq 1' -Properties adminCount | Where-Object { $protected -notcontains $_.SamAccountName -and $_.SamAccountName -ne 'krbtgt' })
if ($orphan.Count -eq 0) { Add-Result 'C03' 'PASS' 'no adminCount=1 accounts outside protected groups' $null }
else { Add-Result 'C03' 'REVIEW' 'adminCount=1 but not in a protected group (former admin, or hidden one)' ($orphan.SamAccountName) }

# C04 replication rights on the domain root
$replGuids = @{ '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2' = 'Get-Changes'; '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2' = 'Get-Changes-All';
                '89e95b76-444d-4c62-991a-0facbeda640c' = 'Get-Changes-In-Filtered-Set' }
$acl = Get-Acl -Path "AD:$dn"
$repl = @($acl.Access | Where-Object { $_.ActiveDirectoryRights -match 'ExtendedRight' -and $replGuids.ContainsKey($_.ObjectType.ToString()) -and
          $_.AccessControlType -eq 'Allow' -and $okPrincipals -notcontains $_.IdentityReference.ToString() })
if ($repl.Count -eq 0) { Add-Result 'C04' 'PASS' 'no non-default principal holds replication rights on the domain root' $null }
else { Add-Result 'C04' 'FAIL' 'replication rights for non-default principals (DCSync backdoor?)' ($repl | ForEach-Object { "$($_.IdentityReference) : $($replGuids[$_.ObjectType.ToString()])" }) }

# C05 AdminSDHolder
$ash = Get-Acl -Path "AD:CN=AdminSDHolder,CN=System,$dn"
$w = @($ash.Access | Where-Object { $_.AccessControlType -eq 'Allow' -and $_.ActiveDirectoryRights -match 'GenericAll|GenericWrite|WriteDacl|WriteOwner|WriteProperty' -and
        $okPrincipals -notcontains $_.IdentityReference.ToString() })
if ($w.Count -eq 0) { Add-Result 'C05' 'PASS' 'AdminSDHolder: no write rights for non-default principals' $null }
else { Add-Result 'C05' 'FAIL' 'AdminSDHolder grants write to non-default principals' ($w | ForEach-Object { "$($_.IdentityReference) : $($_.ActiveDirectoryRights)" }) }

# C06 GPOs
$gpos = @(Get-GPO -All)
$changed = @($gpos | Where-Object { $_.ModificationTime.ToUniversalTime() -ge $since })
$tasks = @($gpos | Where-Object { Test-Path "$sysvol\Policies\{$($_.Id)}\Machine\Preferences\ScheduledTasks\ScheduledTasks.xml" -or
                                  Test-Path "$sysvol\Policies\{$($_.Id)}\User\Preferences\ScheduledTasks\ScheduledTasks.xml" })
$detail = @($changed | ForEach-Object { "changed : $($_.DisplayName) {$($_.Id)} $($_.ModificationTime.ToUniversalTime().ToString('u'))" }) +
          @($tasks | ForEach-Object { "has scheduled-task preference : $($_.DisplayName) {$($_.Id)}" })
if ($changed.Count -eq 0 -and $tasks.Count -eq 0) { Add-Result 'C06' 'PASS' "$($gpos.Count) GPOs, none changed since the suspect date, none with task preferences" $null }
else { Add-Result 'C06' 'REVIEW' 'GPOs to read line by line (Get-GPOReport -Guid <id> -ReportType Html)' $detail }

# C07 binaries in SYSVOL
$bins = @(Get-ChildItem -Path $sysvol -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Extension -match '^\.(exe|dll|msi|scr|com)$' })
if ($bins.Count -eq 0) { Add-Result 'C07' 'PASS' 'no executables under SYSVOL/NETLOGON' $null }
else { Add-Result 'C07' 'FAIL' 'executables under SYSVOL/NETLOGON' ($bins | ForEach-Object { "$($_.FullName)  $($_.LastWriteTimeUtc.ToString('u'))  $((Get-FileHash $_.FullName -Algorithm SHA256).Hash)" }) }

# C08 sIDHistory
$sh = @(Get-ADObject -LDAPFilter '(sIDHistory=*)' -Properties sIDHistory)
if ($sh.Count -eq 0) { Add-Result 'C08' 'PASS' 'no object with sIDHistory' $null }
else { Add-Result 'C08' 'REVIEW' 'objects with sIDHistory (normal only after a migration)' ($sh.DistinguishedName) }

# C09 unconstrained delegation on non-DCs
$dcNames = @(Get-ADDomainController -Filter * | Select-Object -ExpandProperty Name)
$ud = @(Get-ADComputer -Filter 'TrustedForDelegation -eq $true' | Where-Object { $dcNames -notcontains $_.Name })
if ($ud.Count -eq 0) { Add-Result 'C09' 'PASS' 'no non-DC computer with unconstrained delegation' $null }
else { Add-Result 'C09' 'FAIL' 'non-DC computers with unconstrained delegation' ($ud.Name) }

# C10 krbtgt
$k = Get-ADUser krbtgt -Properties 'msDS-KeyVersionNumber', pwdLastSet
$kAge = [math]::Round(((Get-Date).ToUniversalTime() - [datetime]::FromFileTimeUtc($k.pwdLastSet)).TotalDays)
Add-Result 'C10' 'REVIEW' "krbtgt KVNO $($k.'msDS-KeyVersionNumber'), pwdLastSet $([datetime]::FromFileTimeUtc($k.pwdLastSet).ToString('u')) ($kAge days)" `
    'If the attacker read ntds.dit after this date, the restored DC holds the stolen key: double reset BEFORE any client connects.'

# C11 scheduled tasks
$st = @(Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' })
if ($st.Count -eq 0) { Add-Result 'C11' 'PASS' 'no non-Microsoft scheduled tasks' $null }
else { Add-Result 'C11' 'REVIEW' 'non-Microsoft scheduled tasks (compare with the L3-01 task inventory baseline)' ($st | ForEach-Object { "$($_.TaskPath)$($_.TaskName) -> $(@($_.Actions | ForEach-Object { $_.Execute }) -join '; ')" }) }

# C12 services
$svc = @(Get-CimInstance Win32_Service | Where-Object { $_.PathName -and
        $_.PathName -notmatch '(?i)^"?(c:\\windows\\|c:\\program files( \(x86\))?\\|c:\\programdata\\microsoft\\)' })
if ($svc.Count -eq 0) { Add-Result 'C12' 'PASS' 'all service binaries in standard locations' $null }
else { Add-Result 'C12' 'REVIEW' 'services outside standard locations' ($svc | ForEach-Object { "$($_.Name) : $($_.PathName)" }) }

if (-not (Test-Path $OutDir)) { New-Item -ItemType Directory -Path $OutDir | Out-Null }
$out = Join-Path $OutDir ('restored-dc-check-{0}.json' -f (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ'))
[pscustomobject]@{ Host = $env:COMPUTERNAME; Utc = (Get-Date).ToUniversalTime().ToString('o'); SuspectSince = $since.ToString('o'); Results = $results } |
    ConvertTo-Json -Depth 5 | Set-Content -Path $out -Encoding UTF8
$fail = @($results | Where-Object Verdict -eq 'FAIL').Count
$rev  = @($results | Where-Object Verdict -eq 'REVIEW').Count
Write-Host ("Summary: {0} FAIL, {1} REVIEW, {2} PASS. Report {3} (SHA256 {4})" -f $fail, $rev, (@($results).Count - $fail - $rev), $out, (Get-FileHash $out -Algorithm SHA256).Hash.Substring(0, 16))
if ($fail -gt 0) { exit 2 } elseif ($rev -gt 0) { exit 1 } else { exit 0 }
