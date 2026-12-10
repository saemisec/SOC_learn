<#
.SYNOPSIS
    BASE-03: apply the Active Directory audit baseline on a domain controller so that the
    attacks in chapter BASE-03 (Kerberoasting, AS-REP roasting, DCSync, group changes,
    NTLM) actually land in the Security log.

.DESCRIPTION
    Run this on DC01 (corp.internal) in the lab, or push the same subcategories through a
    Default Domain Controllers Policy GPO in production. The script sets subcategories by GUID,
    because GUIDs are identical on every language and build of Windows while names are not.

    What it turns on (DC-relevant subcategories):
      Account Logon:
        Kerberos Authentication Service        4768              (AS-REQ: logon, AS-REP roasting)
        Kerberos Service Ticket Operations     4769, 4770        (TGS: Kerberoasting)
        Credential Validation                  4776              (NTLM validation on the DC)
      Account Management:
        User Account Management                4720, 4722, 4738, 4781, 4767, 4723, 4724
        Computer Account Management            4741, 4742, 4743
        Security Group Management              4727/4728, 4731/4732, 4754/4756, 4735, 4737, 4755
      DS Access:
        Directory Service Access               4662              (DCSync: replication extended rights)
        Directory Service Changes              5136, 5137, 5141  (object/attribute changes, incl. GPO)
      Logon/Logoff:
        Logon                                  4624, 4625
        Special Logon                          4672              (privileged logon)
      Policy Change:
        Audit Policy Change                    4719
        Authentication Policy Change           4713, 4716, 4717, 4739

    DCSync note (verify step 2 below): event 4662 for DCSync only appears when
    "Directory Service Access" auditing is ON *and* the SACL of the domain head object audits the
    replication extended rights. The default SACL on the domainDNS object audits "Everyone" for
    those rights, so in a default domain this works once auditing is on. Some hardened environments
    strip that ACE. The script can re-add an audit ACE for Everyone on the two replication rights
    with -AddDCSyncSacl (uses dsacls.exe). This is an AUDIT ACE only; it grants no access.

    VOLUME WARNING: "Directory Service Access" (4662) can be very noisy on a busy DC. In the lab it
    is fine. In production, scope it, or forward only 4662 events whose Properties reference the
    replication GUIDs, and size the Security log accordingly.

.PARAMETER VerifyOnly
    Only print current state. Changes nothing.

.PARAMETER AddDCSyncSacl
    Add an audit SACL ACE (Everyone, Success+Fail) for the DS-Replication-Get-Changes and
    DS-Replication-Get-Changes-All extended rights on the domain head, so DCSync reliably logs 4662.

.PARAMETER SecurityLogMaxBytes
    Security log maximum size in bytes. Default 1073741824 (1 GB) because a DC is chatty.

.EXAMPLE
    # DC01, elevated PowerShell
    .\BASE-03-Set-DCAuditPolicy.ps1 -WhatIf
    .\BASE-03-Set-DCAuditPolicy.ps1
    .\BASE-03-Set-DCAuditPolicy.ps1 -AddDCSyncSacl
    .\BASE-03-Set-DCAuditPolicy.ps1 -VerifyOnly

.NOTES
    Chapter: BASE-03 Active Directory from the attacker's view.
    Verified Dec 2026: subcategory GUIDs from Microsoft "Auditing Constants"; replication extended-right
    GUIDs 1131f6ad / 1131f6aa from the AD schema. Requires an elevated session on a DC. PowerShell 5.1.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [switch]$VerifyOnly,
    [switch]$AddDCSyncSacl,
    [long]$SecurityLogMaxBytes = 1073741824
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script from an elevated PowerShell session on the domain controller.'
}

# Subcategory GUIDs are fixed across Windows versions and languages (Microsoft "Auditing Constants").
$baseline = @(
    @{ Name = 'Kerberos Authentication Service';    Guid = '{0CCE9242-69AE-11D9-BED3-505054503030}'; Success = $true; Failure = $true;  Events = '4768' }
    @{ Name = 'Kerberos Service Ticket Operations'; Guid = '{0CCE9240-69AE-11D9-BED3-505054503030}'; Success = $true; Failure = $true;  Events = '4769, 4770' }
    @{ Name = 'Credential Validation';              Guid = '{0CCE923F-69AE-11D9-BED3-505054503030}'; Success = $true; Failure = $true;  Events = '4776' }
    @{ Name = 'User Account Management';            Guid = '{0CCE9235-69AE-11D9-BED3-505054503030}'; Success = $true; Failure = $true;  Events = '4720, 4722, 4738, 4781, 4767' }
    @{ Name = 'Computer Account Management';        Guid = '{0CCE9236-69AE-11D9-BED3-505054503030}'; Success = $true; Failure = $false; Events = '4741, 4742, 4743' }
    @{ Name = 'Security Group Management';          Guid = '{0CCE9237-69AE-11D9-BED3-505054503030}'; Success = $true; Failure = $false; Events = '4728, 4732, 4756, 4735, 4737' }
    @{ Name = 'Directory Service Access';           Guid = '{0CCE923B-69AE-11D9-BED3-505054503030}'; Success = $true; Failure = $true;  Events = '4662 (DCSync)' }
    @{ Name = 'Directory Service Changes';          Guid = '{0CCE923C-69AE-11D9-BED3-505054503030}'; Success = $true; Failure = $false; Events = '5136, 5137, 5141' }
    @{ Name = 'Logon';                              Guid = '{0CCE9215-69AE-11D9-BED3-505054503030}'; Success = $true; Failure = $true;  Events = '4624, 4625' }
    @{ Name = 'Special Logon';                      Guid = '{0CCE921B-69AE-11D9-BED3-505054503030}'; Success = $true; Failure = $false; Events = '4672' }
    @{ Name = 'Audit Policy Change';                Guid = '{0CCE922F-69AE-11D9-BED3-505054503030}'; Success = $true; Failure = $false; Events = '4719' }
    @{ Name = 'Authentication Policy Change';       Guid = '{0CCE9230-69AE-11D9-BED3-505054503030}'; Success = $true; Failure = $false; Events = '4713, 4716, 4739' }
)

$lsaKey   = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
$lsaValue = 'SCENoApplyLegacyAuditPolicy'

function Set-RegDword([string]$Path, [string]$Name, [int]$Value) {
    if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null }
    New-ItemProperty -Path $Path -Name $Name -PropertyType DWord -Value $Value -Force | Out-Null
}

function Show-State {
    Write-Host ''
    Write-Host '=== Advanced audit policy (auditpol /get, by GUID) ===' -ForegroundColor Cyan
    $rows = foreach ($s in $baseline) {
        $csv = & auditpol.exe /get "/subcategory:$($s.Guid)" /r | Where-Object { $_ -and $_ -notmatch '^Machine Name' }
        $row = $csv | ConvertFrom-Csv -Header 'Machine','Target','Subcategory','Guid','Inclusion','Exclusion' | Select-Object -First 1
        $want = @()
        if ($s.Success) { $want += 'Success' }
        if ($s.Failure) { $want += 'Failure' }
        [pscustomobject]@{ Subcategory = $row.Subcategory; Current = $row.Inclusion; Baseline = ($want -join ' and '); Events = $s.Events }
    }
    $rows | Format-Table -AutoSize | Out-Host

    $sec = Get-WinEvent -ListLog Security
    Write-Host "Security log MaximumSizeInBytes: $($sec.MaximumSizeInBytes) (baseline $SecurityLogMaxBytes)" -ForegroundColor Cyan
    Write-Host "SCENoApplyLegacyAuditPolicy    : $((Get-ItemProperty $lsaKey -Name $lsaValue -ErrorAction SilentlyContinue).$lsaValue) (want 1)" -ForegroundColor Cyan
}

if ($VerifyOnly) { Show-State; return }

# 1. Backup current policy
$stamp  = Get-Date -Format 'yyyyMMdd-HHmmss'
$backup = Join-Path $env:WINDIR "Temp\BASE03-auditpol-backup-$stamp.csv"
if ($PSCmdlet.ShouldProcess($backup, 'auditpol /backup')) {
    & auditpol.exe /backup "/file:$backup" | Out-Null
    Write-Host "Backup: $backup  (restore with: auditpol /restore /file:$backup)"
}

# 2. Force subcategory settings
if ($PSCmdlet.ShouldProcess("$lsaKey\$lsaValue", 'Set DWORD 1')) { Set-RegDword $lsaKey $lsaValue 1 }

# 3. Subcategories
foreach ($s in $baseline) {
    $succ = if ($s.Success) { 'enable' } else { 'disable' }
    $fail = if ($s.Failure) { 'enable' } else { 'disable' }
    if ($PSCmdlet.ShouldProcess("$($s.Name) $($s.Guid)", "auditpol /set success:$succ failure:$fail")) {
        & auditpol.exe /set "/subcategory:$($s.Guid)" "/success:$succ" "/failure:$fail" | Out-Null
        if ($LASTEXITCODE -ne 0) { Write-Warning "auditpol failed for $($s.Name) ($($s.Guid)), exit $LASTEXITCODE" }
    }
}

# 4. Security log size
if ($PSCmdlet.ShouldProcess('Security log', "MaximumSizeInBytes=$SecurityLogMaxBytes")) {
    & wevtutil.exe sl Security "/ms:$SecurityLogMaxBytes"
}

# 5. Optional: audit SACL so DCSync reliably logs 4662
if ($AddDCSyncSacl) {
    Import-Module ActiveDirectory
    $dn = (Get-ADDomain).DistinguishedName
    # Audit ACEs for the two replication control-access rights, Everyone, Success+Failure.
    $getChanges    = '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'  # DS-Replication-Get-Changes
    $getChangesAll = '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2'  # DS-Replication-Get-Changes-All
    foreach ($g in @($getChanges, $getChangesAll)) {
        if ($PSCmdlet.ShouldProcess("$dn SACL", "dsacls audit Everyone CA $g")) {
            & dsacls.exe $dn /AI:S "/G:Everyone:CA;$g" 2>&1 | Out-Null
            # /AI:S = add audit ACE, success and failure; CA = control access (extended right) by GUID.
        }
    }
    Write-Host 'DCSync audit SACL ensured on the domain head. 4662 will fire on replication reads.'
}

Show-State
Write-Host ''
Write-Host 'Done. Confirm with the chapter: run a Kerberoasting request and look for 4769 with Ticket Encryption Type 0x17.' -ForegroundColor Green
