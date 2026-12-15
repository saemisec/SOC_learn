<#
.SYNOPSIS
    L2-06: audit additions on the domain controller, on top of BASE-03-Set-DCAuditPolicy.ps1.
    Turns on the events the L2-06 rules need and adds the audit SACLs that make 5136 appear for the AD objects
    attackers change (SPN on users, AdminSDHolder, domain head ACL, GPO objects and links).

.DESCRIPTION
    Run on DC01 (corp.internal), elevated, AFTER BASE-03-Set-DCAuditPolicy.ps1.

    Subcategories (GUIDs from Microsoft "Auditing Constants", identical on every language and build):
      Security System Extension    {0CCE9211-...}  Success          4697 service installed        (rule 102666)
      Other Object Access Events   {0CCE9227-...}  Success          4698/4702 scheduled task      (L1-07 101725)
      Process Creation             {0CCE922B-...}  Success          4688, plus command line        (fallback to Sysmon 1)
    Already on from BASE-03 and only verified here: Logon (4624/4625/4648), User Account Management
    (4723/4724/4725/4738/4780), Directory Service Changes (5136), Directory Service Access (4662).

    Audit SACLs (-AddSacls). Audit ACEs grant NO access; they only decide which writes produce 5136.
      a) Domain head          Everyone  WriteDacl, WriteOwner      this object                  (102630)
      b) AdminSDHolder        Everyone  WriteProperty, WriteDacl   this object                  (102640)
      c) Domain head          Everyone  WriteProperty servicePrincipalName on descendant users (102612)
      d) Domain head          Everyone  WriteProperty gPLink, on this object and all descendants (102652)
      e) CN=Policies,CN=System Everyone WriteProperty, WriteDacl on descendant groupPolicyContainer (102650/102651)
    The default domain SACL may already cover some of these; adding a duplicate audit ACE is harmless.
    Attribute and class schemaIDGUIDs used (from the AD schema; verify with the -VerifyOnly output, which reads them
    from the live schema and refuses to continue if they differ):
      servicePrincipalName  f3a64788-5306-11d1-a9c5-0000f80367c1
      gPLink                f30e3bbe-9ff0-11d1-b603-0000f80367c1
      user (class)          bf967aba-0de6-11d0-a285-00aa003049e2
      groupPolicyContainer  f30e3bc2-9ff0-11d1-b603-0000f80367c1

    VOLUME: (c) and (e) are scoped to one attribute or one class on purpose. Do not replace them with
    "Everyone, Write all properties, all descendants": every password change and many system writes would log 5136.

.PARAMETER VerifyOnly
    Print current state (subcategories, command-line registry value, schema GUIDs, existing L2-06 audit ACEs). Changes nothing.

.PARAMETER AddSacls
    Also add the five audit ACEs above.

.EXAMPLE
    # DC01, elevated PowerShell, folder with the chapter files
    .\L2-06-Set-L206AuditAdditions.ps1 -VerifyOnly
    .\L2-06-Set-L206AuditAdditions.ps1 -WhatIf
    .\L2-06-Set-L206AuditAdditions.ps1 -AddSacls

.NOTES
    Chapter L2-06. PowerShell 5.1, ActiveDirectory module. Needs SeSecurityPrivilege (Domain Admins on a DC have it)
    to read and write SACLs. Not run by the author; first lab run is the test (chapter section 10).
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [switch]$VerifyOnly,
    [switch]$AddSacls
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run from an elevated PowerShell session on the domain controller.'
}
Import-Module ActiveDirectory

$subcats = @(
    @{ Name = 'Security System Extension';  Guid = '{0CCE9211-69AE-11D9-BED3-505054503030}'; Events = '4697' }
    @{ Name = 'Other Object Access Events'; Guid = '{0CCE9227-69AE-11D9-BED3-505054503030}'; Events = '4698, 4702' }
    @{ Name = 'Process Creation';           Guid = '{0CCE922B-69AE-11D9-BED3-505054503030}'; Events = '4688' }
)
$checkOnly = @(
    @{ Name = 'Logon';                       Guid = '{0CCE9215-69AE-11D9-BED3-505054503030}'; Events = '4624, 4625, 4648' }
    @{ Name = 'User Account Management';     Guid = '{0CCE9235-69AE-11D9-BED3-505054503030}'; Events = '4723-4725, 4738, 4780' }
    @{ Name = 'Directory Service Changes';   Guid = '{0CCE923C-69AE-11D9-BED3-505054503030}'; Events = '5136' }
    @{ Name = 'Directory Service Access';    Guid = '{0CCE923B-69AE-11D9-BED3-505054503030}'; Events = '4662' }
)
$cmdKey  = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
$cmdName = 'ProcessCreationIncludeCmdLine_Enabled'

$expectedGuids = @{
    'servicePrincipalName' = 'f3a64788-5306-11d1-a9c5-0000f80367c1'
    'gPLink'               = 'f30e3bbe-9ff0-11d1-b603-0000f80367c1'
    'user'                 = 'bf967aba-0de6-11d0-a285-00aa003049e2'
    'groupPolicyContainer' = 'f30e3bc2-9ff0-11d1-b603-0000f80367c1'
}

$domainDn   = (Get-ADDomain).DistinguishedName
$schemaDn   = (Get-ADRootDSE).schemaNamingContext
$adminSdDn  = "CN=AdminSDHolder,CN=System,$domainDn"
$policiesDn = "CN=Policies,CN=System,$domainDn"

function Get-SchemaGuid([string]$ldapName) {
    $o = Get-ADObject -SearchBase $schemaDn -LDAPFilter "(lDAPDisplayName=$ldapName)" -Properties schemaIDGUID
    if (-not $o) { throw "Schema object $ldapName not found" }
    return ([guid]$o.schemaIDGUID).ToString()
}

function Show-State {
    Write-Host "`n=== Subcategories ===" -ForegroundColor Cyan
    foreach ($s in ($subcats + $checkOnly)) {
        $row = (& auditpol.exe /get "/subcategory:$($s.Guid)" /r | Where-Object { $_ -and $_ -notmatch '^Machine Name' } |
                ConvertFrom-Csv -Header 'Machine','Target','Subcategory','Guid','Inclusion','Exclusion' | Select-Object -First 1)
        '{0,-30} {1,-22} {2}' -f $row.Subcategory, $row.Inclusion, $s.Events | Write-Host
    }
    $v = (Get-ItemProperty -Path $cmdKey -Name $cmdName -ErrorAction SilentlyContinue)
    Write-Host ("Command line in 4688 ({0}) = {1} (want 1)" -f $cmdName, $(if ($v) { $v.$cmdName } else { 'not set' })) -ForegroundColor Cyan

    Write-Host "`n=== Schema GUIDs (live schema vs expected) ===" -ForegroundColor Cyan
    $ok = $true
    foreach ($k in $expectedGuids.Keys) {
        $live = Get-SchemaGuid $k
        $flag = if ($live -eq $expectedGuids[$k]) { 'OK' } else { $ok = $false; 'DIFFERENT' }
        '{0,-22} {1}  {2}' -f $k, $live, $flag | Write-Host
    }

    Write-Host "`n=== Audit ACEs for Everyone on the L2-06 objects ===" -ForegroundColor Cyan
    foreach ($dn in @($domainDn, $adminSdDn, $policiesDn)) {
        $sacl = Get-Acl -Path "AD:\$dn" -Audit
        $rules = $sacl.GetAuditRules($true, $false, [System.Security.Principal.NTAccount]) |
                 Where-Object { $_.IdentityReference -match 'Everyone' }
        Write-Host "-- $dn : $(@($rules).Count) explicit audit ACE(s) for Everyone"
        $rules | Select-Object ActiveDirectoryRights, AuditFlags, ObjectType, InheritanceType, InheritedObjectType |
                 Format-Table -AutoSize | Out-Host
    }
    return $ok
}

$guidsOk = Show-State
if ($VerifyOnly) { return }
if (-not $guidsOk) { throw 'Schema GUIDs differ from the expected values. Fix the script before adding SACLs.' }

# 1. Subcategories, success only
foreach ($s in $subcats) {
    if ($PSCmdlet.ShouldProcess("$($s.Name) $($s.Guid)", 'auditpol /set success:enable')) {
        & auditpol.exe /set "/subcategory:$($s.Guid)" /success:enable | Out-Null
        if ($LASTEXITCODE -ne 0) { Write-Warning "auditpol failed for $($s.Name)" }
    }
}

# 2. Command line in 4688
if ($PSCmdlet.ShouldProcess("$cmdKey\$cmdName", 'Set DWORD 1')) {
    if (-not (Test-Path $cmdKey)) { New-Item -Path $cmdKey -Force | Out-Null }
    New-ItemProperty -Path $cmdKey -Name $cmdName -PropertyType DWord -Value 1 -Force | Out-Null
}

# 3. Audit SACLs
if ($AddSacls) {
    $everyone = New-Object System.Security.Principal.SecurityIdentifier('S-1-1-0')
    $succ     = [System.Security.AccessControl.AuditFlags]::Success
    $R        = [System.DirectoryServices.ActiveDirectoryRights]
    $I        = [System.DirectoryServices.ActiveDirectorySecurityInheritance]
    $empty    = [guid]::Empty
    $plan = @(
        @{ Dn = $domainDn;   Why = 'a) domain head ACL/owner';
           Rule = New-Object System.DirectoryServices.ActiveDirectoryAuditRule($everyone, ($R::WriteDacl -bor $R::WriteOwner), $succ, $empty, $I::None, $empty) }
        @{ Dn = $adminSdDn;  Why = 'b) AdminSDHolder';
           Rule = New-Object System.DirectoryServices.ActiveDirectoryAuditRule($everyone, ($R::WriteProperty -bor $R::WriteDacl -bor $R::WriteOwner), $succ, $empty, $I::None, $empty) }
        @{ Dn = $domainDn;   Why = 'c) SPN on users';
           Rule = New-Object System.DirectoryServices.ActiveDirectoryAuditRule($everyone, $R::WriteProperty, $succ, [guid]$expectedGuids['servicePrincipalName'], $I::Descendents, [guid]$expectedGuids['user']) }
        @{ Dn = $domainDn;   Why = 'd) gPLink everywhere';
           Rule = New-Object System.DirectoryServices.ActiveDirectoryAuditRule($everyone, $R::WriteProperty, $succ, [guid]$expectedGuids['gPLink'], $I::All, $empty) }
        @{ Dn = $policiesDn; Why = 'e) GPO objects';
           Rule = New-Object System.DirectoryServices.ActiveDirectoryAuditRule($everyone, ($R::WriteProperty -bor $R::WriteDacl), $succ, $empty, $I::Descendents, [guid]$expectedGuids['groupPolicyContainer']) }
    )
    foreach ($p in $plan) {
        if ($PSCmdlet.ShouldProcess($p.Dn, "add audit ACE $($p.Why)")) {
            $acl = Get-Acl -Path "AD:\$($p.Dn)" -Audit
            $acl.AddAuditRule($p.Rule)
            Set-Acl -Path "AD:\$($p.Dn)" -AclObject $acl
            Write-Host "added: $($p.Why) on $($p.Dn)"
        }
    }
    Write-Host 'NOTE: these SACL writes are themselves changes of nTSecurityDescriptor and will show up as 5136 (and may fire 102630/102640). That is your first positive test; record it as a planned change.' -ForegroundColor Yellow
}

[void](Show-State)
Write-Host "`nDone. Test: Set-ADUser it.admin -ServicePrincipalNames @{Add='HTTP/l206-test.corp.internal'} ; then look for 5136 and rule 102612; then remove the SPN." -ForegroundColor Green
