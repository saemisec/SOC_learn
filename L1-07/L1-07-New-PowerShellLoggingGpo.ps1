<#
.SYNOPSIS
    L1-07: create the GPO "L1-07-PowerShell-Logging" for corp.internal: module logging and transcription for
    Windows PowerShell 5.1 and PowerShell 7, optional ASR rule "Block all Office applications from creating child
    processes" in AUDIT mode. Script block logging is checked, not set (BASE01-Audit-Baseline already sets it).

.DESCRIPTION
    Run on DC01 as CORP\t0.admin (Domain Admin), elevated Windows PowerShell 5.1, GroupPolicy module.

    Registry values written into the GPO (Computer Configuration, policy keys):
      Windows PowerShell 5.1
        HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging            EnableModuleLogging = 1
        HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames  "*" = "*"
        HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription             EnableTranscripting = 1
                                                                                       EnableInvocationHeader = 1
                                                                                       OutputDirectory = <-TranscriptDir>
      PowerShell 7 (separate policy root; the Windows PowerShell keys are NOT read by pwsh unless told so)
        HKLM\SOFTWARE\Policies\Microsoft\PowerShellCore\ScriptBlockLogging            EnableScriptBlockLogging = 1
        HKLM\SOFTWARE\Policies\Microsoft\PowerShellCore\ModuleLogging                 EnableModuleLogging = 1
        HKLM\SOFTWARE\Policies\Microsoft\PowerShellCore\ModuleLogging\ModuleNames      "*" = "*"
        HKLM\SOFTWARE\Policies\Microsoft\PowerShellCore\Transcription                 same three values as above
      Optional (-AsrAudit), Microsoft Defender ASR:
        HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR   ExploitGuard_ASR_Rules = 1
        ...\ASR\Rules   "d4f940ab-401b-4efc-aadc-ad5f3c50688a" = "2"   (2 = audit -> Defender event 1122)
      The ASR registry layout is the one the "Configure Attack Surface Reduction rules" ADMX writes; verify it on
      your build with gpresult and Get-MpPreference (chapter section 10.4).

    Links the GPO to OU=Workstations and OU=Domain Controllers (same targets as L1-03-Sysmon-Deploy).

    SENSITIVE DATA:
      - Module logging and transcripts record parameter VALUES: passwords typed into scripts, API keys, connection
        strings. Tell the client before enabling, restrict who can read PowerShell/Operational and the transcript
        folder, and keep them out of tickets.
      - Transcripts written to a LOCAL folder can be read and deleted by an attacker on the host. Lab: local folder.
        Production: a write-only network share (users: create files only; analysts: read) - see chapter 10.

.PARAMETER TranscriptDir
    Transcript output directory on each host. Default C:\ProgramData\PSTranscripts.

.PARAMETER AsrAudit
    Also configure the Office child-process ASR rule in audit mode.

.PARAMETER VerifyOnly
    Print what the GPOs currently contain, change nothing.

.EXAMPLE
    # DC01, elevated, as CORP\t0.admin
    .\L1-07-New-PowerShellLoggingGpo.ps1 -WhatIf
    .\L1-07-New-PowerShellLoggingGpo.ps1 -AsrAudit
    .\L1-07-New-PowerShellLoggingGpo.ps1 -VerifyOnly
    # then on WS01:  gpupdate /force ; gpresult /scope computer /r | Select-String L1-07

.NOTES
    Chapter L1-07, section 3.1. Windows PowerShell 5.1, GroupPolicy module (RSAT / DC). Not executed in the
    writing environment; read it before running.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$TranscriptDir = 'C:\ProgramData\PSTranscripts',
    [switch]$AsrAudit,
    [switch]$VerifyOnly
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
Import-Module GroupPolicy

$GpoName    = 'L1-07-PowerShell-Logging'
$Domain     = 'corp.internal'
$LinkTargets = @('OU=Workstations,DC=corp,DC=internal', 'OU=Domain Controllers,DC=corp,DC=internal')
$WinPs      = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
$PsCore     = 'HKLM\SOFTWARE\Policies\Microsoft\PowerShellCore'
$AsrKey     = 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR'
$AsrOfficeChild = 'd4f940ab-401b-4efc-aadc-ad5f3c50688a'

# value list: key, name, type, data
$values = @(
    @("$WinPs\ModuleLogging",                'EnableModuleLogging',      'DWord',  1),
    @("$WinPs\ModuleLogging\ModuleNames",    '*',                        'String', '*'),
    @("$WinPs\Transcription",                'EnableTranscripting',      'DWord',  1),
    @("$WinPs\Transcription",                'EnableInvocationHeader',   'DWord',  1),
    @("$WinPs\Transcription",                'OutputDirectory',          'String', $TranscriptDir),
    @("$PsCore\ScriptBlockLogging",          'EnableScriptBlockLogging', 'DWord',  1),
    @("$PsCore\ModuleLogging",               'EnableModuleLogging',      'DWord',  1),
    @("$PsCore\ModuleLogging\ModuleNames",   '*',                        'String', '*'),
    @("$PsCore\Transcription",               'EnableTranscripting',      'DWord',  1),
    @("$PsCore\Transcription",               'EnableInvocationHeader',   'DWord',  1),
    @("$PsCore\Transcription",               'OutputDirectory',          'String', $TranscriptDir)
)
if ($AsrAudit) {
    $values += ,@($AsrKey,          'ExploitGuard_ASR_Rules', 'DWord',  1)
    $values += ,@("$AsrKey\Rules",  $AsrOfficeChild,          'String', '2')
}

function Show-GpoValues([string]$Name) {
    $g = Get-GPO -Name $Name -ErrorAction SilentlyContinue
    if (-not $g) { Write-Host "GPO '$Name' not found." -ForegroundColor Yellow; return }
    Write-Host "=== $Name ($($g.Id)) ===" -ForegroundColor Cyan
    foreach ($v in $values) {
        $r = Get-GPRegistryValue -Name $Name -Key $v[0] -ValueName $v[1] -ErrorAction SilentlyContinue
        $cur = if ($r) { $r.Value } else { '<not set>' }
        '{0,-70} {1,-26} {2}' -f $v[0], $v[1], $cur | Write-Host
    }
}

function Test-ScriptBlockLogging {
    # BASE-01 put script block logging into BASE01-Audit-Baseline. Check it is there; do not set it twice.
    $r = Get-GPRegistryValue -Name 'BASE01-Audit-Baseline' -Key "$WinPs\ScriptBlockLogging" -ValueName 'EnableScriptBlockLogging' -ErrorAction SilentlyContinue
    if ($r -and $r.Value -eq 1) { Write-Host 'Script block logging (5.1): set in BASE01-Audit-Baseline. OK.' -ForegroundColor Green }
    else { Write-Warning 'Script block logging (5.1) is NOT in BASE01-Audit-Baseline. Fix that GPO (BASE-01 section 3.3) before relying on 4104.' }
}

if ($VerifyOnly) {
    Show-GpoValues $GpoName
    Test-ScriptBlockLogging
    return
}

# 1. GPO
$gpo = Get-GPO -Name $GpoName -ErrorAction SilentlyContinue
if (-not $gpo) {
    if ($PSCmdlet.ShouldProcess($GpoName, 'New-GPO')) {
        $gpo = New-GPO -Name $GpoName -Comment 'L1-07: PowerShell module logging, transcription (5.1 and 7), optional ASR audit. Owner: SOC lab.'
    }
}

# 2. values
foreach ($v in $values) {
    if ($PSCmdlet.ShouldProcess("$($v[0])\$($v[1])", "Set-GPRegistryValue $($v[2]) = $($v[3])")) {
        Set-GPRegistryValue -Name $GpoName -Key $v[0] -ValueName $v[1] -Type $v[2] -Value $v[3] | Out-Null
    }
}

# 3. links
foreach ($ou in $LinkTargets) {
    $linked = (Get-GPInheritance -Target $ou).GpoLinks | Where-Object { $_.DisplayName -eq $GpoName }
    if (-not $linked -and $PSCmdlet.ShouldProcess($ou, "New-GPLink $GpoName")) {
        New-GPLink -Name $GpoName -Target $ou -LinkEnabled Yes | Out-Null
    }
}

# 4. result
Show-GpoValues $GpoName
Test-ScriptBlockLogging
Write-Host ''
Write-Host 'Next, on WS01 (elevated):' -ForegroundColor Cyan
Write-Host '  gpupdate /force'
Write-Host '  Get-ItemProperty HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging, HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription'
Write-Host '  wevtutil sl Microsoft-Windows-PowerShell/Operational /ms:268435456   # 256 MB, see chapter 3.1'
Write-Host '  powershell -NoProfile -Command "Get-Date"; Get-WinEvent -LogName Microsoft-Windows-PowerShell/Operational -MaxEvents 5 | Format-Table TimeCreated, Id'
if ($AsrAudit) { Write-Host '  (Get-MpPreference).AttackSurfaceReductionRules_Ids ; (Get-MpPreference).AttackSurfaceReductionRules_Actions   # expect d4f940ab... and 2' }
