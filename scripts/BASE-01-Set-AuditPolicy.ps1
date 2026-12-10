<#
.SYNOPSIS
    BASE-01: apply the lab audit baseline on ONE Windows host (process creation with command line,
    service and task auditing, logon, policy change) and print the result.

.DESCRIPTION
    Use this on a standalone or test machine. In the corp.internal domain use the GPO described in
    chapter BASE-01 (section 3.3): if a GPO defines advanced audit policy, local auditpol changes can be
    replaced at the next Group Policy refresh.

    What it does:
      1. Backs up the current advanced audit policy with "auditpol /backup".
      2. Enables "Audit: Force audit policy subcategory settings ..." (SCENoApplyLegacyAuditPolicy = 1).
      3. Sets the subcategories below by GUID (GUIDs work on non-English Windows, names do not).
      4. Enables "Include command line in process creation events" (ProcessCreationIncludeCmdLine_Enabled = 1).
      5. Optionally enables PowerShell script block logging (4104).
      6. Sets the Security log maximum size.
      7. Prints the effective state.

    SENSITIVE DATA: command-line logging can record passwords and secrets that users or scripts pass
    as arguments. Tell the client before enabling it and restrict access to the collected logs.

.PARAMETER VerifyOnly
    Only print the current state. Changes nothing.

.PARAMETER SecurityLogMaxBytes
    Maximum size of the Security log in bytes. Default 536870912 (512 MB).

.PARAMETER SkipScriptBlockLogging
    Do not touch the PowerShell script block logging policy.

.EXAMPLE
    # WS01, elevated PowerShell
    .\BASE-01-Set-AuditPolicy.ps1 -WhatIf
    .\BASE-01-Set-AuditPolicy.ps1
    .\BASE-01-Set-AuditPolicy.ps1 -VerifyOnly

.NOTES
    Chapter: BASE-01 Windows internals for defenders. Tested logic for Windows 10/11 and Server 2016+.
    Requires an elevated session. PowerShell 5.1 compatible.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [switch]$VerifyOnly,
    [long]$SecurityLogMaxBytes = 536870912,
    [switch]$SkipScriptBlockLogging
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script from an elevated PowerShell session.'
}

# Subcategory GUIDs are fixed across Windows versions and languages.
# Success / Failure: $true = enable, $false = disable.
$baseline = @(
    @{ Name = 'Process Creation';              Guid = '{0CCE922B-69AE-11D9-BED3-505054503030}'; Success = $true; Failure = $false; Events = '4688' }
    @{ Name = 'Process Termination';           Guid = '{0CCE922C-69AE-11D9-BED3-505054503030}'; Success = $true; Failure = $false; Events = '4689' }
    @{ Name = 'Security System Extension';     Guid = '{0CCE9211-69AE-11D9-BED3-505054503030}'; Success = $true; Failure = $false; Events = '4697' }
    @{ Name = 'Security State Change';         Guid = '{0CCE9210-69AE-11D9-BED3-505054503030}'; Success = $true; Failure = $false; Events = '4608, 4616' }
    @{ Name = 'System Integrity';              Guid = '{0CCE9212-69AE-11D9-BED3-505054503030}'; Success = $true; Failure = $true;  Events = '4612, 5038, ...' }
    @{ Name = 'Other Object Access Events';    Guid = '{0CCE9227-69AE-11D9-BED3-505054503030}'; Success = $true; Failure = $true;  Events = '4698-4702' }
    @{ Name = 'Logon';                         Guid = '{0CCE9215-69AE-11D9-BED3-505054503030}'; Success = $true; Failure = $true;  Events = '4624, 4625' }
    @{ Name = 'Special Logon';                 Guid = '{0CCE921B-69AE-11D9-BED3-505054503030}'; Success = $true; Failure = $false; Events = '4672' }
    @{ Name = 'Audit Policy Change';           Guid = '{0CCE922F-69AE-11D9-BED3-505054503030}'; Success = $true; Failure = $false; Events = '4719' }
    @{ Name = 'User Account Management';       Guid = '{0CCE9235-69AE-11D9-BED3-505054503030}'; Success = $true; Failure = $true;  Events = '4720, 4722, 4724, 4738, ...' }
    @{ Name = 'Security Group Management';     Guid = '{0CCE9237-69AE-11D9-BED3-505054503030}'; Success = $true; Failure = $false; Events = '4728, 4732, 4756, ...' }
)

$cmdLineKey   = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
$cmdLineValue = 'ProcessCreationIncludeCmdLine_Enabled'
$lsaKey       = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
$lsaValue     = 'SCENoApplyLegacyAuditPolicy'
$sblKey       = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
$sblValue     = 'EnableScriptBlockLogging'

function Get-RegDword([string]$Path, [string]$Name) {
    $item = Get-ItemProperty -Path $Path -Name $Name -ErrorAction SilentlyContinue
    if ($null -eq $item) { return '<not set>' }
    return $item.$Name
}

function Set-RegDword([string]$Path, [string]$Name, [int]$Value) {
    if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null }
    New-ItemProperty -Path $Path -Name $Name -PropertyType DWord -Value $Value -Force | Out-Null
}

function Show-State {
    Write-Host ''
    Write-Host '=== Advanced audit policy (auditpol /get, by GUID) ===' -ForegroundColor Cyan
    $rows = foreach ($s in $baseline) {
        # /r gives CSV: Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting
        $csv = & auditpol.exe /get "/subcategory:$($s.Guid)" /r | Where-Object { $_ -and $_ -notmatch '^Machine Name' }
        $row = $csv | ConvertFrom-Csv -Header 'Machine','Target','Subcategory','Guid','Inclusion','Exclusion' | Select-Object -First 1
        $want = @()
        if ($s.Success) { $want += 'Success' }
        if ($s.Failure) { $want += 'Failure' }
        [pscustomobject]@{
            Subcategory = $row.Subcategory
            Current     = $row.Inclusion
            Baseline    = ($want -join ' and ')
            Events      = $s.Events
        }
    }
    $rows | Format-Table -AutoSize | Out-Host

    Write-Host '=== Registry-based settings and log size ===' -ForegroundColor Cyan
    $sec = Get-WinEvent -ListLog Security
    $reg = @(
        [pscustomobject]@{ Setting = 'Force subcategory settings (SCENoApplyLegacyAuditPolicy)'; Value = (Get-RegDword $lsaKey $lsaValue); Want = 1 }
        [pscustomobject]@{ Setting = 'Include command line in 4688';                            Value = (Get-RegDword $cmdLineKey $cmdLineValue); Want = 1 }
        [pscustomobject]@{ Setting = 'PowerShell script block logging (4104)';                  Value = (Get-RegDword $sblKey $sblValue); Want = 1 }
        [pscustomobject]@{ Setting = 'Security log MaximumSizeInBytes';                          Value = $sec.MaximumSizeInBytes; Want = $SecurityLogMaxBytes }
    )
    $reg | Format-Table -AutoSize | Out-Host
}

if ($VerifyOnly) {
    Show-State
    return
}

# 1. Backup
$stamp  = Get-Date -Format 'yyyyMMdd-HHmmss'
$backup = Join-Path $env:WINDIR "Temp\BASE01-auditpol-backup-$stamp.csv"
if ($PSCmdlet.ShouldProcess($backup, 'auditpol /backup')) {
    & auditpol.exe /backup "/file:$backup" | Out-Null
    Write-Host "Backup of current audit policy: $backup (restore with: auditpol /restore /file:$backup)"
}

# 2. Force subcategory settings
if ($PSCmdlet.ShouldProcess("$lsaKey\$lsaValue", 'Set DWORD 1')) {
    Set-RegDword -Path $lsaKey -Name $lsaValue -Value 1
}

# 3. Subcategories
foreach ($s in $baseline) {
    $succ = if ($s.Success) { 'enable' } else { 'disable' }
    $fail = if ($s.Failure) { 'enable' } else { 'disable' }
    if ($PSCmdlet.ShouldProcess("$($s.Name) $($s.Guid)", "auditpol /set success:$succ failure:$fail")) {
        & auditpol.exe /set "/subcategory:$($s.Guid)" "/success:$succ" "/failure:$fail" | Out-Null
        if ($LASTEXITCODE -ne 0) { Write-Warning "auditpol failed for $($s.Name) ($($s.Guid)), exit code $LASTEXITCODE" }
    }
}

# 4. Command line in 4688
if ($PSCmdlet.ShouldProcess("$cmdLineKey\$cmdLineValue", 'Set DWORD 1')) {
    Set-RegDword -Path $cmdLineKey -Name $cmdLineValue -Value 1
}

# 5. Script block logging
if (-not $SkipScriptBlockLogging) {
    if ($PSCmdlet.ShouldProcess("$sblKey\$sblValue", 'Set DWORD 1')) {
        Set-RegDword -Path $sblKey -Name $sblValue -Value 1
    }
}

# 6. Security log size
if ($PSCmdlet.ShouldProcess('Security log', "Set maximum size to $SecurityLogMaxBytes bytes")) {
    & wevtutil.exe sl Security "/ms:$SecurityLogMaxBytes"
    if ($LASTEXITCODE -ne 0) { Write-Warning 'wevtutil could not set the Security log size (a GPO may control it).' }
}

# 7. Result
Show-State
Write-Host ''
Write-Host 'Quick test: run "whoami /priv", then:' -ForegroundColor Cyan
Write-Host "  Get-WinEvent -FilterHashtable @{LogName='Security';Id=4688;StartTime=(Get-Date).AddMinutes(-2)} | Where-Object { `$_.Message -match 'whoami' } | Select-Object -First 1 -ExpandProperty Message"
