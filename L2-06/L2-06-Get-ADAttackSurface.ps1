<#
.SYNOPSIS
    L2-06: read-only inventory of the AD attack surface that the L2-06 detections depend on, and generation of the
    four Wazuh CDB lists (privileged groups, Tier 0 accounts, service accounts, documented service sources).

.DESCRIPTION
    Read-only. Changes nothing in AD. Run on DC01 or on any domain host with RSAT-AD, as a normal domain user
    (reading the SACL is not needed; reading DACLs is allowed to authenticated users by default).

    What it finds:
      1. Privileged groups: the built-in privileged groups plus every group nested into them at any depth
         (LDAP_MATCHING_RULE_IN_CHAIN). This is how IT-Admins enters the list (rule 102660).
      2. Tier 0 accounts: enabled users that are members of those groups at any depth, PLUS principals that hold a
         control right over one of those groups (GenericAll, GenericWrite, WriteDacl, WriteOwner, or WriteProperty on
         'member'). One hop only. This is how svc-sql enters the list. BloodHound (BASE-03) does the full graph.
      3. Service accounts: enabled users with a servicePrincipalName (krbtgt excluded).
      4. Report-only findings (CSV):
           - Kerberoastable accounts and whether RC4 is still allowed (msDS-SupportedEncryptionTypes empty or bit 0x4)
           - AS-REP roastable accounts (DONT_REQ_PREAUTH)
           - non-default principals with replication rights on the domain head (DCSync backdoor, rule 102630)
           - explicit non-default ACEs on AdminSDHolder (rule 102640)
           - adminCount=1 users that are no longer in any protected group (stale SDProp marks)

    The service-sources list cannot be derived from AD. The script writes the current file back with a reminder:
    the owner of each service account must document where it legitimately logs on from.

.PARAMETER OutDir
    Folder for the list files and the CSV report. Default: .\l206-out

.EXAMPLE
    # DC01 or WS02 (RSAT), PowerShell as any domain user
    .\L2-06-Get-ADAttackSurface.ps1 -OutDir C:\Temp\l206-out
    # then copy l206-priv-groups, l206-tier0-accounts, l206-service-accounts to the manager:
    #   scp C:\Temp\l206-out\l206-* root@10.10.10.50:/var/ossec/etc/lists/l206/
    #   (manager) chown wazuh:wazuh /var/ossec/etc/lists/l206/* ; /var/ossec/bin/wazuh-analysisd -t && systemctl restart wazuh-manager

.NOTES
    Chapter L2-06. PowerShell 5.1 + ActiveDirectory module. Output is CONFIDENTIAL: it is a map of who can become
    Domain Admin. Store it like evidence; do not mail it. Not run by the author (section 10).
#>
[CmdletBinding()]
param(
    [string]$OutDir = '.\l206-out'
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory

$null = New-Item -ItemType Directory -Path $OutDir -Force
$domain    = Get-ADDomain
$domainDn  = $domain.DistinguishedName
$domainSid = $domain.DomainSID.Value
$chain     = '1.2.840.113556.1.4.1941'   # LDAP_MATCHING_RULE_IN_CHAIN

# ---- 1. privileged groups -------------------------------------------------------------------------------
$builtinSids = @("$domainSid-512", "$domainSid-518", 'S-1-5-32-544', 'S-1-5-32-548', 'S-1-5-32-549',
                 'S-1-5-32-550', 'S-1-5-32-551')
# Enterprise Admins lives in the forest root domain; in the single-domain lab it is the same domain.
$ea = Get-ADGroup -Filter "SID -eq '$domainSid-519'" -ErrorAction SilentlyContinue
$roots = @(foreach ($s in $builtinSids) { Get-ADGroup -Identity $s -ErrorAction SilentlyContinue })
if ($ea) { $roots += $ea }
foreach ($n in 'DnsAdmins', 'Group Policy Creator Owners') {
    $g = Get-ADGroup -Filter "Name -eq '$n'" -ErrorAction SilentlyContinue
    if ($g) { $roots += $g }
}

$priv = @{}
foreach ($r in $roots) {
    $priv[$r.SamAccountName] = "built-in or tier-0 group"
    $nested = Get-ADGroup -LDAPFilter "(memberOf:$chain`:=$($r.DistinguishedName))"
    foreach ($n in $nested) {
        if (-not $priv.ContainsKey($n.SamAccountName)) { $priv[$n.SamAccountName] = "nested into $($r.SamAccountName)" }
    }
}

# ---- 2. Tier 0 accounts ---------------------------------------------------------------------------------
$tier0 = @{}
foreach ($r in $roots) {
    $users = Get-ADUser -LDAPFilter "(&(memberOf:$chain`:=$($r.DistinguishedName))(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"
    foreach ($u in $users) {
        if (-not $tier0.ContainsKey($u.SamAccountName)) { $tier0[$u.SamAccountName] = "member of $($r.SamAccountName) (any depth)" }
    }
}

$memberAttr  = [guid]'bf9679c0-0de6-11d0-a285-00aa003049e2'
$controlMask = [System.DirectoryServices.ActiveDirectoryRights]'GenericAll, GenericWrite, WriteDacl, WriteOwner'
# Principals that legitimately hold control over admin groups by default (by SID suffix or well-known SID).
$defaultCtl = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-32-548', 'S-1-3-0', 'S-1-5-10', "$domainSid-512", "$domainSid-519", "$domainSid-517")

function Resolve-Sid([string]$sid) {
    try { return ([System.Security.Principal.SecurityIdentifier]$sid).Translate([System.Security.Principal.NTAccount]).Value }
    catch { return $sid }
}

$findings = New-Object System.Collections.Generic.List[object]
foreach ($gName in @($priv.Keys)) {
    $g   = Get-ADGroup -Identity $gName
    $acl = Get-Acl -Path "AD:\$($g.DistinguishedName)"
    foreach ($ace in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
        if ($ace.AccessControlType -ne 'Allow') { continue }
        $sid = $ace.IdentityReference.Value
        if ($defaultCtl -contains $sid) { continue }
        $rights  = $ace.ActiveDirectoryRights
        $control = (($rights -band $controlMask) -ne 0) -or
                   ((($rights -band [System.DirectoryServices.ActiveDirectoryRights]::WriteProperty) -ne 0) -and
                    ($ace.ObjectType -eq [guid]::Empty -or $ace.ObjectType -eq $memberAttr))
        if (-not $control) { continue }
        $name = Resolve-Sid $sid
        $sam  = ($name -split '\\')[-1]
        $findings.Add([pscustomobject]@{ Type = 'ControlOverPrivGroup'; Object = $gName; Principal = $name; Detail = "$rights" })
        $obj = Get-ADObject -Filter "objectSid -eq '$sid'" -Properties objectClass -ErrorAction SilentlyContinue
        if ($obj -and $obj.objectClass -eq 'user' -and -not $tier0.ContainsKey($sam)) {
            $tier0[$sam] = "control right ($rights) over $gName"
        }
    }
}

# ---- 3. service accounts and roastable accounts ---------------------------------------------------------
$svc = @{}
$spnUsers = Get-ADUser -LDAPFilter '(&(servicePrincipalName=*)(!(sAMAccountName=krbtgt)))' `
            -Properties servicePrincipalName, 'msDS-SupportedEncryptionTypes', Enabled, PasswordLastSet
foreach ($u in $spnUsers) {
    $et = $u.'msDS-SupportedEncryptionTypes'
    $rc4 = if ($null -eq $et -or $et -eq 0) { 'domain default (check DefaultDomainSupportedEncTypes)' }
           elseif ($et -band 0x4) { 'RC4 ALLOWED on the account' } else { 'AES only' }
    if ($u.Enabled) { $svc[$u.SamAccountName] = ('SPN ' + ($u.servicePrincipalName -join ' ')) }
    $findings.Add([pscustomobject]@{ Type = 'Kerberoastable'; Object = $u.SamAccountName; Principal = '-';
        Detail = "enabled=$($u.Enabled); etypes=$et ($rc4); pwdLastSet=$($u.PasswordLastSet)" })
}
foreach ($u in (Get-ADUser -LDAPFilter '(userAccountControl:1.2.840.113556.1.4.803:=4194304)' -Properties Enabled)) {
    $findings.Add([pscustomobject]@{ Type = 'ASREPRoastable'; Object = $u.SamAccountName; Principal = '-'; Detail = "enabled=$($u.Enabled)" })
}

# ---- 4a. replication rights on the domain head ----------------------------------------------------------
$replGuids = @{
    '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2' = 'DS-Replication-Get-Changes'
    '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2' = 'DS-Replication-Get-Changes-All'
    '89e95b76-444d-4c62-991a-0facbeda640c' = 'DS-Replication-Get-Changes-In-Filtered-Set'
}
$defaultRepl = @('S-1-5-9', 'S-1-5-32-544', "$domainSid-516", "$domainSid-498", "$domainSid-521")
$dacl = Get-Acl -Path "AD:\$domainDn"
foreach ($ace in $dacl.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier])) {
    $g = $ace.ObjectType.ToString()
    $full = ($ace.ActiveDirectoryRights -band [System.DirectoryServices.ActiveDirectoryRights]::GenericAll) -ne 0
    if (($replGuids.ContainsKey($g) -or $full) -and $ace.AccessControlType -eq 'Allow' -and $defaultRepl -notcontains $ace.IdentityReference.Value) {
        $right = if ($full) { 'GenericAll on domain head' } else { $replGuids[$g] }
        $findings.Add([pscustomobject]@{ Type = 'ReplicationRight'; Object = $domainDn; Principal = (Resolve-Sid $ace.IdentityReference.Value); Detail = $right })
    }
}

# ---- 4b. AdminSDHolder explicit ACEs --------------------------------------------------------------------
$asd = Get-Acl -Path "AD:\CN=AdminSDHolder,CN=System,$domainDn"
$defaultAsd = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-10', 'S-1-1-0', 'S-1-5-11', 'S-1-5-32-554', 'S-1-5-32-560',
                'S-1-5-32-561', 'S-1-5-9', 'S-1-5-32-579', "$domainSid-512", "$domainSid-519", "$domainSid-517")
foreach ($ace in $asd.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier])) {
    if ($defaultAsd -notcontains $ace.IdentityReference.Value) {
        $findings.Add([pscustomobject]@{ Type = 'AdminSDHolderACE'; Object = 'AdminSDHolder'; Principal = (Resolve-Sid $ace.IdentityReference.Value); Detail = "$($ace.ActiveDirectoryRights)" })
    }
}

# ---- 4c. stale adminCount -------------------------------------------------------------------------------
$protectedDns = @($roots | ForEach-Object { $_.DistinguishedName })
foreach ($u in (Get-ADUser -LDAPFilter '(adminCount=1)')) {
    $still = $false
    foreach ($dn in $protectedDns) {
        if (Get-ADUser -LDAPFilter "(&(sAMAccountName=$($u.SamAccountName))(memberOf:$chain`:=$dn))") { $still = $true; break }
    }
    if (-not $still -and $u.SamAccountName -ne 'krbtgt') {
        $findings.Add([pscustomobject]@{ Type = 'StaleAdminCount'; Object = $u.SamAccountName; Principal = '-'; Detail = 'adminCount=1 but not in a protected group: ACL inheritance still off' })
    }
}

# ---- output ---------------------------------------------------------------------------------------------
function Write-Cdb([hashtable]$h, [string]$file) {
    $lines = foreach ($k in ($h.Keys | Sort-Object)) { '{0}:{1}' -f $k, ($h[$k] -replace '[\r\n:]', ' ') }
    [System.IO.File]::WriteAllLines((Join-Path (Resolve-Path $OutDir) $file), [string[]]$lines)   # UTF-8 without BOM, CRLF line ends (see the note at the end)
}
Write-Cdb $priv  'l206-priv-groups'
Write-Cdb $tier0 'l206-tier0-accounts'
Write-Cdb $svc   'l206-service-accounts'
$findings | Export-Csv -Path (Join-Path $OutDir 'l206-attack-surface.csv') -NoTypeInformation -Encoding UTF8

Write-Host "`nPrivileged groups : $($priv.Count)"   -ForegroundColor Cyan
$priv.GetEnumerator()  | Sort-Object Name | Format-Table -AutoSize | Out-Host
Write-Host "Tier 0 accounts   : $($tier0.Count)"  -ForegroundColor Cyan
$tier0.GetEnumerator() | Sort-Object Name | Format-Table -AutoSize | Out-Host
Write-Host "Service accounts  : $($svc.Count)"    -ForegroundColor Cyan
Write-Host "Findings          : $($findings.Count) -> $(Join-Path $OutDir 'l206-attack-surface.csv')" -ForegroundColor Cyan
$findings | Format-Table Type, Object, Principal, Detail -AutoSize | Out-Host
Write-Host 'Line endings: the files are written with CRLF. On the manager run  sed -i ''s/\r$//'' /var/ossec/etc/lists/l206/*  before restart.' -ForegroundColor Yellow
Write-Host 'l206-service-sources is NOT generated: each service-account owner documents its sources. svc-sql has none (orphaned).' -ForegroundColor Yellow
