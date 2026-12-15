<#
.SYNOPSIS
    L1-07: reassemble PowerShell script blocks from event 4104 (script block logging). Large scripts are split
    into several 4104 events with the same ScriptBlockId and MessageNumber 1..MessageTotal; this script joins
    them in order, reports missing parts, and saves each block to a case folder with its SHA256.

.DESCRIPTION
    Event 4104 EventData fields (Microsoft-Windows-PowerShell/Operational):
      MessageNumber, MessageTotal, ScriptBlockText, ScriptBlockId, Path
    Level: Verbose for normal logging; Warning when PowerShell itself flags the block as suspicious.
    Works the same for PowerShell 7 with -LogName 'PowerShellCore/Operational'.

    The script NEVER runs the text it extracts. Files are written with a .txt extension.

    SENSITIVE DATA: script blocks can contain credentials and client data. Save only into the case folder,
    restrict access, do not paste full blocks into tickets (put the hash and a short excerpt).

.PARAMETER ScriptBlockId
    One ScriptBlockId (GUID). Optional.

.PARAMETER Contains
    Regex. Keep only blocks whose joined text matches. Optional.

.PARAMETER StartTime / EndTime
    Window, local time. Default: last 2 hours.

.PARAMETER Path
    Exported .evtx instead of the live channel.

.PARAMETER LogName
    Default Microsoft-Windows-PowerShell/Operational.

.PARAMETER OutDir
    Where to save the blocks. Default .\scriptblocks

.EXAMPLE
    # WS01, elevated
    .\L1-07-Get-ScriptBlock.ps1 -StartTime '2026-12-18 07:52' -EndTime '2026-12-18 07:54' -OutDir C:\Cases\T-1070\sb
    .\L1-07-Get-ScriptBlock.ps1 -Contains 'DownloadString|AmsiUtils' -StartTime (Get-Date).AddDays(-1)

.NOTES
    Chapter L1-07, sections 2.5 and 4. Windows PowerShell 5.1. Not executed in the writing environment.
#>
[CmdletBinding()]
param(
    [string]$ScriptBlockId,
    [string]$Contains,
    [datetime]$StartTime = (Get-Date).AddHours(-2),
    [datetime]$EndTime   = (Get-Date),
    [string]$Path,
    [string]$LogName = 'Microsoft-Windows-PowerShell/Operational',
    [string]$OutDir = '.\scriptblocks'
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$filter = @{ Id = 4104; StartTime = $StartTime; EndTime = $EndTime }
if ($Path) { $filter['Path'] = $Path } else { $filter['LogName'] = $LogName }
try { $events = @(Get-WinEvent -FilterHashtable $filter -ErrorAction Stop) }
catch { if ($_.Exception.Message -match 'No events were found') { $events = @() } else { throw } }
if ($events.Count -eq 0) { Write-Warning 'No 4104 events in the window. Is script block logging on? (BASE-01, GPO BASE01-Audit-Baseline)'; return }

$parts = foreach ($e in $events) {
    $xml = [xml]$e.ToXml()
    $d = @{}
    foreach ($n in $xml.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
    [pscustomobject]@{
        TimeCreated   = $e.TimeCreated
        Level         = $e.LevelDisplayName
        ProcessId     = $e.ProcessId
        UserId        = $e.UserId
        ScriptBlockId = $d['ScriptBlockId']
        MessageNumber = [int]$d['MessageNumber']
        MessageTotal  = [int]$d['MessageTotal']
        Text          = [string]$d['ScriptBlockText']
        ScriptPath    = [string]$d['Path']
    }
}
if ($ScriptBlockId) { $parts = $parts | Where-Object { $_.ScriptBlockId -eq $ScriptBlockId.Trim('{}') -or $_.ScriptBlockId -eq $ScriptBlockId } }

if (-not (Test-Path $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }
$sha = [Security.Cryptography.SHA256]::Create()

foreach ($g in ($parts | Group-Object ScriptBlockId)) {
    $ordered = $g.Group | Sort-Object MessageNumber -Unique
    $total   = ($g.Group | Select-Object -First 1).MessageTotal
    $have    = @($ordered | ForEach-Object { $_.MessageNumber })
    $missing = @(1..$total | Where-Object { $have -notcontains $_ })
    $text    = ($ordered | ForEach-Object { $_.Text }) -join ''
    if ($Contains -and $text -notmatch $Contains) { continue }

    $first = $ordered | Sort-Object TimeCreated | Select-Object -First 1
    $hash  = ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($text)))).Replace('-', '').ToLower()
    $file  = Join-Path $OutDir ('{0}_{1}.txt' -f $first.TimeCreated.ToUniversalTime().ToString('yyyyMMddTHHmmssZ'), $g.Name)
    Set-Content -Path $file -Value $text -Encoding UTF8

    [pscustomobject]@{
        FirstSeenUtc  = $first.TimeCreated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        Level         = ($ordered | ForEach-Object { $_.Level } | Sort-Object -Unique) -join ','
        PID           = $first.ProcessId
        User          = $first.UserId
        ScriptBlockId = $g.Name
        Parts         = '{0}/{1}' -f $have.Count, $total
        Missing       = if ($missing.Count) { $missing -join ',' } else { '-' }
        Chars         = $text.Length
        SHA256        = $hash
        ScriptPath    = if ($first.ScriptPath) { $first.ScriptPath } else { '(interactive / -Command / -EncodedCommand / IEX)' }
        SavedTo       = $file
        Excerpt       = ($text -replace '\s+', ' ').Substring(0, [Math]::Min(120, ($text -replace '\s+', ' ').Length))
    }
}
