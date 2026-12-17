<#
.SYNOPSIS
    PRO-02: read-only log readiness collection on one Windows host (phase P1 of the capstone engagement).

.DESCRIPTION
    Answers one question per row: "if an incident happened on this host today, would the evidence exist?"
    Nothing is installed or changed. The script only READS:
      1. Advanced audit policy (auditpol /get /category:* /r) for the subcategories an investigation needs.
      2. Registry values: command line in 4688, PowerShell script block and module logging,
         SCENoApplyLegacyAuditPolicy (advanced audit policy wins over the legacy categories).
      3. Event log settings: maximum size, mode, record count, oldest record -> how far back the host
         itself can go (local retention), independent of the SIEM.
      4. Sysmon service state, binary version and the local config hash marker written by
         L1-03-Install-SysmonStartup.ps1 (C:\ProgramData\L1-03\Sysmon\config.sha256).
      5. Wazuh agent service state.
      6. Time offset against the PDC (w32tm /stripchart, one sample).
      7. The OU of the computer object (a host in CN=Computers gets no GPO; L1-03 finding A).
    Each row gets a status:
      OK    the value meets the expectation in the table below
      GAP   evidence would be missing or short; goes to the readiness report
      INFO  recorded for the report, no judgement
    Expectations are the lab baseline (BASE-01 audit baseline, BASE-03 DC audit policy, L1-03 Sysmon).
    At a client, agree the expectations in the kickoff BEFORE running, otherwise every row is an argument.

.PARAMETER Role
    Workstation, Server or DC. DC adds the Kerberos and directory service subcategories.

.PARAMETER PdcName
    Time reference. Default DC01.corp.internal.

.PARAMETER MinSecurityLogMB
    Minimum acceptable maximum size of the Security log. Default 1024 for DC, 256 otherwise
    (lab rule of thumb, not a standard; see chapter section 10.4).

.PARAMETER OutFile
    Optional CSV path. The file contains host configuration: store it with the project evidence.

.EXAMPLE
    # WS01, elevated Windows PowerShell 5.1, run by the client's helpdesk (CORP\hd.ops) with the consultant watching
    .\PRO-02-Get-HostLogReadiness.ps1 -Role Workstation -OutFile C:\ProgramData\PRO-02\readiness-WS01.csv

.EXAMPLE
    # DC01, elevated Windows PowerShell 5.1, run by the client's Tier 0 admin (CORP\t0.n.amini)
    .\PRO-02-Get-HostLogReadiness.ps1 -Role DC -OutFile C:\ProgramData\PRO-02\readiness-DC01.csv

.EXAMPLE
    # EX01 (Exchange), run by the client's Tier 0 admin
    .\PRO-02-Get-HostLogReadiness.ps1 -Role Server -OutFile C:\ProgramData\PRO-02\readiness-EX01.csv

.NOTES
    Chapter PRO-02, section 3.3. Written for Windows 11 24H2 and Windows Server 2022, English UI
    (auditpol prints localized subcategory names on other UI languages; then match by GUID instead).
    Exit code: 0 no GAP, 1 at least one GAP, 2 not elevated or auditpol failed.
    Not executed in the writing environment. First run in your lab is the real test.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Workstation', 'Server', 'DC')][string]$Role,
    [string]$PdcName = 'DC01.corp.internal',
    [int]$MinSecurityLogMB = 0,
    [double]$MaxTimeOffsetSeconds = 1.0,
    [string]$OutFile
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error 'Run elevated: auditpol and the Security log need admin rights.' -ErrorAction Continue
    exit 2
}
if ($MinSecurityLogMB -le 0) { $MinSecurityLogMB = if ($Role -eq 'DC') { 1024 } else { 256 } }

$rows = New-Object System.Collections.Generic.List[object]
function Add-Row([string]$Area, [string]$Check, [string]$Value, [string]$Expected, [string]$Status, [string]$Why) {
    $rows.Add([pscustomobject]@{
        Host = $env:COMPUTERNAME; Role = $Role; Area = $Area; Check = $Check
        Value = $Value; Expected = $Expected; Status = $Status; Why = $Why
    })
}

# ---------------------------------------------------------------- 1. audit policy
# subcategory -> minimum setting, evidence it gives. 'S' = Success, 'SF' = Success and Failure.
$want = [ordered]@{
    'Process Creation'              = @('S',  '4688: what ran')
    'Logon'                         = @('SF', '4624/4625: who logged on, from where')
    'Special Logon'                 = @('S',  '4672: admin logon')
    'Security Group Management'     = @('S',  '4728/4732/4756: group changes')
    'User Account Management'       = @('SF', '4720/4722/4724/4738: account changes')
    'Audit Policy Change'           = @('S',  '4719: someone changed auditing')
    'Other Object Access Events'    = @('S',  '4698/4702: scheduled task created or changed')
}
if ($Role -eq 'DC') {
    $want['Kerberos Service Ticket Operations'] = @('SF', '4769: Kerberoasting, lateral movement')
    $want['Kerberos Authentication Service']    = @('SF', '4768/4771: AS-REP roasting, spraying')
    $want['Directory Service Changes']          = @('S',  '5136: object and ACL changes')
    $want['Directory Service Access']           = @('S',  '4662: DCSync needs this plus a SACL')
}

try {
    $csv = & auditpol.exe /get /category:* /r 2>$null | Where-Object { $_ -and $_.Trim() } | ConvertFrom-Csv
} catch {
    Write-Error "auditpol failed: $_" -ErrorAction Continue
    exit 2
}
if (-not $csv) { Write-Error 'auditpol returned nothing.' -ErrorAction Continue; exit 2 }

foreach ($name in $want.Keys) {
    $need, $why = $want[$name]
    $line = $csv | Where-Object { $_.Subcategory -eq $name } | Select-Object -First 1
    if (-not $line) { Add-Row 'audit' $name 'not found (UI language?)' $need 'GAP' $why; continue }
    $setting = $line.'Inclusion Setting'
    $hasS = $setting -match 'Success'
    $hasF = $setting -match 'Failure'
    $ok = if ($need -eq 'SF') { $hasS -and $hasF } else { $hasS }
    Add-Row 'audit' $name $setting $(if ($need -eq 'SF') { 'Success and Failure' } else { 'Success' }) $(if ($ok) { 'OK' } else { 'GAP' }) $why
}

# ---------------------------------------------------------------- 2. registry
function Get-RegValue([string]$Path, [string]$Name) {
    try { (Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop).$Name } catch { $null }
}
$reg = @(
    @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit', 'ProcessCreationIncludeCmdLine_Enabled', 1, '4688 with command line'),
    @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging', 'EnableScriptBlockLogging', 1, 'PowerShell 4104: decoded script text'),
    @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging', 'EnableModuleLogging', 1, 'PowerShell 4103: pipeline execution'),
    @('HKLM:\SYSTEM\CurrentControlSet\Control\Lsa', 'SCENoApplyLegacyAuditPolicy', 1, 'advanced audit policy is not overwritten by legacy categories')
)
foreach ($r in $reg) {
    $v = Get-RegValue $r[0] $r[1]
    $shown = if ($null -eq $v) { 'not set' } else { [string]$v }
    Add-Row 'registry' $r[1] $shown ([string]$r[2]) $(if ($v -eq $r[2]) { 'OK' } else { 'GAP' }) $r[3]
}

# ---------------------------------------------------------------- 3. event logs
$logs = @(
    @('Security', $MinSecurityLogMB),
    @('System', 64),
    @('Microsoft-Windows-Sysmon/Operational', 256),
    @('Microsoft-Windows-PowerShell/Operational', 64),
    @('Microsoft-Windows-TaskScheduler/Operational', 0)
)
foreach ($l in $logs) {
    $name, $minMb = $l
    $log = Get-WinEvent -ListLog $name -ErrorAction SilentlyContinue
    if (-not $log) { Add-Row 'eventlog' $name 'channel not present' "max >= $minMb MB" 'GAP' 'no local evidence in this channel'; continue }
    $maxMb = [math]::Round($log.MaximumSizeInBytes / 1MB)
    $oldest = Get-WinEvent -LogName $name -Oldest -MaxEvents 1 -ErrorAction SilentlyContinue
    $oldestUtc = if ($oldest) { $oldest.TimeCreated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } else { 'empty' }
    $days = if ($oldest) { [math]::Round(((Get-Date) - $oldest.TimeCreated).TotalDays, 1) } else { 0 }
    $value = "enabled=$($log.IsEnabled) max=${maxMb}MB mode=$($log.LogMode) records=$($log.RecordCount) oldest=$oldestUtc (${days} d)"
    $ok = $log.IsEnabled -and ($maxMb -ge $minMb)
    $status = if ($minMb -eq 0 -and $log.IsEnabled) { 'INFO' } elseif ($ok) { 'OK' } else { 'GAP' }
    Add-Row 'eventlog' $name $value "enabled, max >= $minMb MB" $status 'local retention = how far back the host can answer without the SIEM'
}

# ---------------------------------------------------------------- 4. Sysmon
$svc = Get-Service -Name Sysmon64 -ErrorAction SilentlyContinue
if (-not $svc) {
    Add-Row 'sysmon' 'service Sysmon64' 'not installed' 'Running' 'GAP' 'no process, network, file or registry telemetry from Sysmon'
} else {
    Add-Row 'sysmon' 'service Sysmon64' ([string]$svc.Status) 'Running' $(if ($svc.Status -eq 'Running') { 'OK' } else { 'GAP' }) 'Sysmon telemetry'
    $bin = Join-Path $env:SystemRoot 'Sysmon64.exe'
    if (Test-Path $bin) { Add-Row 'sysmon' 'binary version' (Get-Item $bin).VersionInfo.FileVersion 'as in the as-built' 'INFO' 'compare with as-built table 4' }
    $marker = 'C:\ProgramData\L1-03\Sysmon\config.sha256'
    if (Test-Path $marker) {
        $h = (Get-Content $marker -TotalCount 1).Trim()
        Add-Row 'sysmon' 'config hash marker' $h.Substring(0, [math]::Min(16, $h.Length)) 'same as manifest.sha256 on the deploy share' 'INFO' 'a host with an old config sees less than you think'
    } else {
        Add-Row 'sysmon' 'config hash marker' 'missing' 'present' 'GAP' 'Sysmon was not installed by the GPO script; config unknown'
    }
}

# ---------------------------------------------------------------- 5. Wazuh agent
$wz = Get-Service -Name WazuhSvc -ErrorAction SilentlyContinue
Add-Row 'agent' 'service WazuhSvc' $(if ($wz) { [string]$wz.Status } else { 'not installed' }) 'Running' $(if ($wz -and $wz.Status -eq 'Running') { 'OK' } else { 'GAP' }) 'transport to the SIEM (does NOT prove data arrives; use the canary)'

# ---------------------------------------------------------------- 6. time
try {
    $out = & w32tm.exe /stripchart "/computer:$PdcName" /samples:1 /dataonly 2>&1
    $m = ($out | Select-String -Pattern '([+-]\d+\.\d+)s' | Select-Object -Last 1)
    if ($m) {
        $off = [double]$m.Matches[0].Groups[1].Value
        Add-Row 'time' "offset to $PdcName" ("{0:N4} s" -f $off) "abs < $MaxTimeOffsetSeconds s" $(if ([math]::Abs($off) -lt $MaxTimeOffsetSeconds) { 'OK' } else { 'GAP' }) 'timeline correlation across hosts'
    } else {
        Add-Row 'time' "offset to $PdcName" 'could not parse w32tm output' "abs < $MaxTimeOffsetSeconds s" 'GAP' 'timeline correlation across hosts'
    }
} catch {
    Add-Row 'time' "offset to $PdcName" "w32tm failed: $($_.Exception.Message)" "abs < $MaxTimeOffsetSeconds s" 'GAP' 'timeline correlation across hosts'
}

# ---------------------------------------------------------------- 7. OU
try {
    $searcher = [adsisearcher]"(&(objectCategory=computer)(sAMAccountName=$($env:COMPUTERNAME)`$))"
    $dn = [string]$searcher.FindOne().Properties['distinguishedname'][0]
    $parent = ($dn -split ',', 2)[1]
    $bad = $parent -like 'CN=Computers,*'
    Add-Row 'ad' 'computer object parent' $parent 'an OU with the audit and Sysmon GPOs linked' $(if ($bad) { 'GAP' } else { 'OK' }) 'CN=Computers gets no GPO (L1-03 finding A)'
} catch {
    Add-Row 'ad' 'computer object parent' "lookup failed: $($_.Exception.Message)" 'an OU' 'INFO' 'not domain joined, or no LDAP'
}

# ---------------------------------------------------------------- output
$rows | Format-Table Area, Check, Value, Status -AutoSize -Wrap | Out-Host
$gaps = @($rows | Where-Object Status -eq 'GAP')
Write-Host ("PRO-02 host readiness on {0} ({1}) at {2}: {3} rows, {4} GAP" -f $env:COMPUTERNAME, $Role,
    (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'), $rows.Count, $gaps.Count)
if ($OutFile) {
    $dir = Split-Path -Parent $OutFile
    if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    $rows | Export-Csv -Path $OutFile -NoTypeInformation -Encoding UTF8
    Write-Host "CSV written to $OutFile (host configuration: store with the project evidence)"
}
if ($gaps.Count -gt 0) { exit 1 } else { exit 0 }
