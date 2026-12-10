<#
.SYNOPSIS
    BASE-01: read Security 4688 and Sysmon event 1 for the same time window and return them in one
    normalized shape, so the two sources can be compared side by side.

.DESCRIPTION
    Field mapping used (see chapter BASE-01, section 3.7):
      4688 NewProcessName      -> Image          Sysmon Image
      4688 NewProcessId (hex)  -> PID (decimal)  Sysmon ProcessId
      4688 ProcessId (hex)     -> PPID           Sysmon ParentProcessId   (4688 "ProcessId" is the CREATOR)
      4688 ParentProcessName   -> ParentImage    Sysmon ParentImage
      4688 CommandLine         -> CommandLine    Sysmon CommandLine
      4688 Subject* / Target*  -> User           Sysmon User
      4688 MandatoryLabel      -> Integrity      Sysmon IntegrityLevel
    For 4688 the User column holds TargetUserName when it is set, otherwise SubjectUserName (the creator's
    account). UserSource says which one was used. Treat the creator's account with care: for a process
    started by services.exe it is the computer account (for example CORP\WS01$), not the service account.

    SENSITIVE DATA: command lines can contain secrets. Keep exported output with the case files only.

.PARAMETER ImageName
    Optional file name filter, for example svchost.exe. Matches the end of Image (case-insensitive).

.PARAMETER StartTime
    Start of the window, local time of the machine. Default: one hour ago.

.PARAMETER EndTime
    End of the window, local time of the machine. Default: now.

.PARAMETER MaxEvents
    Upper limit per source. Default 20000.

.EXAMPLE
    # WS01, elevated PowerShell
    .\BASE-01-Get-ProcessCreation.ps1 -ImageName svchost.exe -StartTime '2026-12-08 10:40' -EndTime '2026-12-08 11:05' |
        Sort-Object TimeUtc, Source | Format-Table TimeUtc, Source, PID, PPID, Image, ParentImage, User, CommandLine -AutoSize -Wrap

.EXAMPLE
    # find processes seen by only one source (telemetry gap)
    $r = .\BASE-01-Get-ProcessCreation.ps1 -StartTime (Get-Date).AddMinutes(-30)
    $r | Group-Object PID, Image | Where-Object Count -eq 1 | ForEach-Object { $_.Group } | Format-Table TimeUtc, Source, PID, Image

.NOTES
    Chapter: BASE-01 Windows internals for defenders. PowerShell 5.1 compatible. Requires elevation (Security log).
#>
[CmdletBinding()]
param(
    [string]$ImageName,
    [datetime]$StartTime = (Get-Date).AddHours(-1),
    [datetime]$EndTime   = (Get-Date),
    [int]$MaxEvents      = 20000
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$integrityMap = @{
    'S-1-16-0'     = 'Untrusted'
    'S-1-16-4096'  = 'Low'
    'S-1-16-8192'  = 'Medium'
    'S-1-16-8448'  = 'MediumPlus'
    'S-1-16-12288' = 'High'
    'S-1-16-16384' = 'System'
}

function ConvertTo-DataTable($evt) {
    $d = @{}
    foreach ($n in ([xml]$evt.ToXml()).Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
    return $d
}

function ConvertFrom-Hex([string]$v) {
    if ([string]::IsNullOrEmpty($v)) { return $null }
    return [Convert]::ToInt64($v, 16)   # accepts the 0x prefix
}

function Test-ImageName([string]$image) {
    if ([string]::IsNullOrEmpty($ImageName)) { return $true }
    if ([string]::IsNullOrEmpty($image))     { return $false }
    return $image.ToLowerInvariant().EndsWith('\' + $ImageName.ToLowerInvariant())
}

$results = New-Object System.Collections.Generic.List[object]

# --- Security 4688 ---
try {
    $sec = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4688; StartTime = $StartTime; EndTime = $EndTime } -MaxEvents $MaxEvents -ErrorAction Stop)
} catch {
    Write-Warning "Security 4688: $($_.Exception.Message)"
    $sec = @()
}
foreach ($e in $sec) {
    $d = ConvertTo-DataTable $e
    if (-not (Test-ImageName $d['NewProcessName'])) { continue }
    $targetSet = ($d['TargetUserName'] -and $d['TargetUserName'] -ne '-')
    $label = $d['MandatoryLabel']
    $results.Add([pscustomobject]@{
        TimeUtc          = $e.TimeCreated.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss.fff')
        Source           = 'Security 4688'
        Computer         = $e.MachineName
        PID              = ConvertFrom-Hex $d['NewProcessId']
        PPID             = ConvertFrom-Hex $d['ProcessId']
        Image            = $d['NewProcessName']
        ParentImage      = $d['ParentProcessName']
        CommandLine      = $d['CommandLine']
        User             = $(if ($targetSet) { "$($d['TargetDomainName'])\$($d['TargetUserName'])" } else { "$($d['SubjectDomainName'])\$($d['SubjectUserName'])" })
        UserSource       = $(if ($targetSet) { 'Target' } else { 'Subject (creator)' })
        LogonId          = $(if ($targetSet) { $d['TargetLogonId'] } else { $d['SubjectLogonId'] })
        Integrity        = $(if ($label -and $integrityMap.ContainsKey($label)) { $integrityMap[$label] } else { $label })
        TokenElevation   = $d['TokenElevationType']
        OriginalFileName = $null
        ProcessGuid      = $null
    })
}

# --- Sysmon event 1 ---
try {
    $sys = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 1; StartTime = $StartTime; EndTime = $EndTime } -MaxEvents $MaxEvents -ErrorAction Stop)
} catch {
    Write-Warning "Sysmon event 1: $($_.Exception.Message)"
    $sys = @()
}
foreach ($e in $sys) {
    $d = ConvertTo-DataTable $e
    if (-not (Test-ImageName $d['Image'])) { continue }
    $results.Add([pscustomobject]@{
        TimeUtc          = $d['UtcTime']
        Source           = 'Sysmon 1'
        Computer         = $e.MachineName
        PID              = [int64]$d['ProcessId']
        PPID             = [int64]$d['ParentProcessId']
        Image            = $d['Image']
        ParentImage      = $d['ParentImage']
        CommandLine      = $d['CommandLine']
        User             = $d['User']
        UserSource       = 'Process token'
        LogonId          = $d['LogonId']
        Integrity        = $d['IntegrityLevel']
        TokenElevation   = $null
        OriginalFileName = $d['OriginalFileName']
        ProcessGuid      = $d['ProcessGuid']
    })
}

if ($sec.Count -eq 0) { Write-Warning 'No 4688 events in the window. Is "Audit Process Creation" enabled?' }
if ($sys.Count -eq 0) { Write-Warning 'No Sysmon event 1 in the window. Is Sysmon installed and is ProcessCreate logged by the config?' }

$results
