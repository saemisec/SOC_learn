<#
.SYNOPSIS
    L1-02 : SIEM and the log pipeline
    Read-only health check of one Windows log source (Wazuh agent 4.14.x, Sysmon, audit policy, clock).

.DESCRIPTION
    Walks the Windows half of the pipeline in the order used in chapter section 3.9:
      1. Is the event written on the host?      (audit policy, Sysmon service, newest event per channel)
      2. Is the agent configured to read it?    (localfile entries in ossec.conf and shared\agent.conf)
      3. Is the agent running and connected?    (WazuhSvc, TCP 1514 to the manager, errors in ossec.log)
      4. Is the clock right?                    (w32tm offset against DC01)
    It changes nothing. Run it on WS01, WS02 or DC01 from an elevated Windows PowerShell 5.1 or PowerShell 7.

    Sensitive data: ossec.log lines can contain host names, user names and paths. Keep the output
    inside the case folder; do not paste it into public tools.

.PARAMETER Manager
    Wazuh manager address. Default 10.10.10.50 (standard lab).

.PARAMETER TimeSource
    Host to compare the clock with. Default DC01.corp.internal (PDC emulator in the lab).

.PARAMETER Channels
    Event channels to check. Default: Security, System, Sysmon, PowerShell Operational.

.EXAMPLE
    .\L1-02-Test-WazuhWindowsSource.ps1
.EXAMPLE
    .\L1-02-Test-WazuhWindowsSource.ps1 -Channels 'Security','ForwardedEvents'     # on the WEF collector WS02
#>
[CmdletBinding()]
param(
    [string]$Manager    = '10.10.10.50',
    [string]$TimeSource = 'DC01.corp.internal',
    [string[]]$Channels = @('Security', 'System', 'Microsoft-Windows-Sysmon/Operational', 'Microsoft-Windows-PowerShell/Operational')
)

$ErrorActionPreference = 'Continue'
$agentDir = 'C:\Program Files (x86)\ossec-agent'
$results  = New-Object System.Collections.Generic.List[object]

function Add-Result([string]$Step, [string]$Check, [string]$Status, [string]$Detail) {
    $results.Add([pscustomobject]@{ Step = $Step; Check = $Check; Status = $Status; Detail = $Detail })
}

# ---------- 1. Is the event written on the host? ----------
# Subcategory GUIDs are language independent (same list as BASE-01-Set-AuditPolicy.ps1, plus DC/auth items).
$audit = @(
    @{ Name = 'Logon';                            Guid = '{0CCE9215-69AE-11D9-BED3-505054503030}'; Want = 'Success and Failure' }
    @{ Name = 'Logoff';                           Guid = '{0CCE9216-69AE-11D9-BED3-505054503030}'; Want = 'Success' }
    @{ Name = 'Account Lockout';                  Guid = '{0CCE9217-69AE-11D9-BED3-505054503030}'; Want = 'Failure' }
    @{ Name = 'Special Logon';                    Guid = '{0CCE921B-69AE-11D9-BED3-505054503030}'; Want = 'Success' }
    @{ Name = 'Process Creation';                 Guid = '{0CCE922B-69AE-11D9-BED3-505054503030}'; Want = 'Success' }
    @{ Name = 'Credential Validation';            Guid = '{0CCE923F-69AE-11D9-BED3-505054503030}'; Want = 'Success and Failure' }
    @{ Name = 'Kerberos Authentication Service';  Guid = '{0CCE9242-69AE-11D9-BED3-505054503030}'; Want = 'Success and Failure (DC)' }
    @{ Name = 'Kerberos Service Ticket Operations'; Guid = '{0CCE9240-69AE-11D9-BED3-505054503030}'; Want = 'Success and Failure (DC)' }
    @{ Name = 'User Account Management';          Guid = '{0CCE9235-69AE-11D9-BED3-505054503030}'; Want = 'Success and Failure' }
    @{ Name = 'Security Group Management';        Guid = '{0CCE9237-69AE-11D9-BED3-505054503030}'; Want = 'Success' }
    @{ Name = 'Audit Policy Change';              Guid = '{0CCE922F-69AE-11D9-BED3-505054503030}'; Want = 'Success' }
    @{ Name = 'Security System Extension';        Guid = '{0CCE9211-69AE-11D9-BED3-505054503030}'; Want = 'Success' }
    @{ Name = 'Other Object Access Events';       Guid = '{0CCE9227-69AE-11D9-BED3-505054503030}'; Want = 'Success and Failure' }
)
foreach ($a in $audit) {
    $line = & auditpol.exe /get "/subcategory:$($a.Guid)" /r 2>$null | Where-Object { $_ -and $_ -notmatch '^Machine Name' } | Select-Object -First 1
    if ($line) {
        $row = $line | ConvertFrom-Csv -Header 'Machine', 'Target', 'Subcategory', 'Guid', 'Inclusion', 'Exclusion'
        $status = if ($row.Inclusion -match 'No Auditing') { 'FAIL' } else { 'OK' }
        Add-Result '1 written' "audit: $($a.Name)" $status "now: $($row.Inclusion) | baseline: $($a.Want)"
    } else {
        Add-Result '1 written' "audit: $($a.Name)" 'WARN' 'auditpol returned nothing (not elevated?)'
    }
}

$cmdLine = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' -ErrorAction SilentlyContinue).ProcessCreationIncludeCmdLine_Enabled
Add-Result '1 written' '4688 includes command line' ($(if ($cmdLine -eq 1) { 'OK' } else { 'FAIL' })) "ProcessCreationIncludeCmdLine_Enabled = $cmdLine"

$sysmon = Get-Service -Name 'Sysmon64', 'Sysmon' -ErrorAction SilentlyContinue | Select-Object -First 1
if ($sysmon) {
    Add-Result '1 written' 'Sysmon service' ($(if ($sysmon.Status -eq 'Running') { 'OK' } else { 'FAIL' })) "$($sysmon.Name) is $($sysmon.Status)"
} else {
    Add-Result '1 written' 'Sysmon service' 'FAIL' 'no Sysmon or Sysmon64 service (see BASE-01-Install-Sysmon.ps1)'
}

foreach ($ch in $Channels) {
    try {
        $ev = Get-WinEvent -LogName $ch -MaxEvents 1 -ErrorAction Stop
        $age = [int]((Get-Date) - $ev.TimeCreated).TotalMinutes
        $status = if ($age -le 60) { 'OK' } else { 'WARN' }
        Add-Result '1 written' "newest event in $ch" $status ("{0:u} (id {1}, {2} min ago)" -f $ev.TimeCreated.ToUniversalTime(), $ev.Id, $age)
    } catch {
        Add-Result '1 written' "newest event in $ch" 'FAIL' $_.Exception.Message
    }
}

# ---------- 2. Is the agent configured to read it? ----------
$confFiles = @("$agentDir\ossec.conf", "$agentDir\shared\agent.conf")
$locations = @()
foreach ($f in $confFiles) {
    if (Test-Path $f) {
        $text = Get-Content -Raw -Path $f
        $locations += [regex]::Matches($text, '<location>([^<]+)</location>') | ForEach-Object { $_.Groups[1].Value.Trim() }
    }
}
foreach ($ch in $Channels) {
    $found = $locations -contains $ch
    Add-Result '2 configured' "localfile for $ch" ($(if ($found) { 'OK' } else { 'FAIL' })) ($(if ($found) { 'present' } else { 'not in ossec.conf nor shared\agent.conf: check the agent groups on the manager' }))
}

# ---------- 3. Is the agent running and connected? ----------
$svc = Get-Service -Name 'WazuhSvc' -ErrorAction SilentlyContinue
Add-Result '3 shipped' 'WazuhSvc' ($(if ($svc -and $svc.Status -eq 'Running') { 'OK' } else { 'FAIL' })) ($(if ($svc) { "$($svc.Status)" } else { 'service not found' }))

$tcp = Test-NetConnection -ComputerName $Manager -Port 1514 -WarningAction SilentlyContinue
Add-Result '3 shipped' "TCP 1514 to $Manager" ($(if ($tcp.TcpTestSucceeded) { 'OK' } else { 'FAIL' })) "TcpTestSucceeded = $($tcp.TcpTestSucceeded)"

$log = "$agentDir\ossec.log"
if (Test-Path $log) {
    $bad = Get-Content -Path $log -Tail 300 | Where-Object { $_ -match 'ERROR|WARNING|CRITICAL' } | Select-Object -Last 5
    if ($bad) {
        Add-Result '3 shipped' 'ossec.log (last 300 lines)' 'WARN' ($bad -join ' || ')
    } else {
        Add-Result '3 shipped' 'ossec.log (last 300 lines)' 'OK' 'no ERROR/WARNING/CRITICAL'
    }
    $conn = Get-Content -Path $log -Tail 2000 | Where-Object { $_ -match 'Connected to the server' } | Select-Object -Last 1
    Add-Result '3 shipped' 'last "Connected to the server"' ($(if ($conn) { 'OK' } else { 'WARN' })) ($(if ($conn) { $conn } else { 'not in the last 2000 lines' }))
} else {
    Add-Result '3 shipped' 'ossec.log' 'FAIL' "$log not found"
}

# ---------- 4. Is the clock right? ----------
$w32 = & w32tm.exe /stripchart "/computer:$TimeSource" /samples:1 /dataonly 2>&1 | Select-Object -Last 1
$offset = $null
if ($w32 -match ',\s*([+-]?\d+(\.\d+)?)s') { $offset = [double]$Matches[1] }
if ($null -ne $offset) {
    $status = if ([math]::Abs($offset) -lt 2) { 'OK' } elseif ([math]::Abs($offset) -lt 60) { 'WARN' } else { 'FAIL' }
    Add-Result '4 clock' "offset to $TimeSource" $status "$offset s (Kerberos tolerance is 5 min by default; timelines need < 2 s)"
} else {
    Add-Result '4 clock' "offset to $TimeSource" 'WARN' "could not parse: $w32"
}
$src = & w32tm.exe /query /source 2>&1 | Select-Object -First 1
Add-Result '4 clock' 'w32tm time source' 'INFO' "$src"

# ---------- Output ----------
$results | Format-Table -AutoSize -Wrap
$fails = ($results | Where-Object Status -eq 'FAIL').Count
Write-Host ''
Write-Host ("Host {0}: {1} FAIL, {2} WARN. The first FAIL in step order is where the pipeline breaks." -f $env:COMPUTERNAME, $fails, ($results | Where-Object Status -eq 'WARN').Count)
