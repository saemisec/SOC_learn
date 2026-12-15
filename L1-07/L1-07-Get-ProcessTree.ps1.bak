<#
.SYNOPSIS
    L1-07: rebuild a process tree from Sysmon event 1 around one process (ancestors + descendants), with an
    optional summary of what each process did (Sysmon 3 network, 11 file, 13 registry, 22 DNS).

.DESCRIPTION
    Sysmon ProcessGuid is unique per process; PID is reused by Windows. The tree is built on ProcessGuid and
    ParentProcessGuid, so it does not break when a PID is recycled. PID is printed for reading only.

    Source: the live Sysmon channel of this host, or an exported .evtx (-Path) for offline work on a case copy.
    Ancestors whose Sysmon 1 is outside the window (or older than the log) are printed as "<not in window>"
    with the parent data that the child event carries (ParentImage, ParentProcessId, ParentCommandLine).

    SENSITIVE DATA: command lines can contain secrets. Keep the output with the case files.

.PARAMETER ProcessGuid
    Sysmon ProcessGuid of the process of interest, e.g. {7b2e4c1a-5bf3-6763-6e1c-000000002a00}.

.PARAMETER ProcessId
    Alternative to -ProcessGuid: a PID. The newest Sysmon 1 with this PID inside the window is used.

.PARAMETER StartTime / EndTime
    Window, local time of the machine. Default: last 2 hours.

.PARAMETER Path
    Exported Sysmon .evtx to read instead of the live channel.

.PARAMETER WithActivity
    Also read Sysmon 3, 11, 13 and 22 for every process in the tree and print counts and first values.

.EXAMPLE
    # WS01, elevated (Sysmon channel needs admin)
    .\L1-07-Get-ProcessTree.ps1 -ProcessId 7716 -StartTime '2026-12-18 07:40' -EndTime '2026-12-18 08:10' -WithActivity

.EXAMPLE
    # offline, on SRV-LNX01 with PowerShell 7 on Linux is NOT supported (Get-WinEvent is Windows-only).
    # Use a Windows analysis host:  .\L1-07-Get-ProcessTree.ps1 -Path D:\cases\T-1070\WS01-Sysmon.evtx -ProcessId 7716 -StartTime '2026-12-18 07:40' -EndTime '2026-12-18 08:10'

.NOTES
    Chapter L1-07, section 3.3. Windows PowerShell 5.1. Not executed in the writing environment.
#>
[CmdletBinding(DefaultParameterSetName = 'Pid')]
param(
    [Parameter(ParameterSetName = 'Guid', Mandatory = $true)][string]$ProcessGuid,
    [Parameter(ParameterSetName = 'Pid',  Mandatory = $true)][int]$ProcessId,
    [datetime]$StartTime = (Get-Date).AddHours(-2),
    [datetime]$EndTime   = (Get-Date),
    [string]$Path,
    [switch]$WithActivity
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

function Get-SysmonEvents([int[]]$Ids) {
    $filter = @{ Id = $Ids; StartTime = $StartTime; EndTime = $EndTime }
    if ($Path) { $filter['Path'] = $Path } else { $filter['LogName'] = 'Microsoft-Windows-Sysmon/Operational' }
    try { Get-WinEvent -FilterHashtable $filter -ErrorAction Stop } catch [Exception] {
        if ($_.Exception.Message -match 'No events were found') { @() } else { throw }
    }
}

function ConvertFrom-SysmonEvent($e) {
    # Sysmon EventData -> hashtable of Name = value
    $xml = [xml]$e.ToXml()
    $h = @{ EventId = $e.Id; TimeCreated = $e.TimeCreated }
    foreach ($d in $xml.Event.EventData.Data) { $h[$d.Name] = $d.'#text' }
    return $h
}

Write-Host ('Reading Sysmon 1 from {0} ({1} .. {2})' -f $(if ($Path) { $Path } else { 'live channel' }), $StartTime, $EndTime) -ForegroundColor Cyan
$procs = @{}
foreach ($e in (Get-SysmonEvents 1)) {
    $p = ConvertFrom-SysmonEvent $e
    $procs[$p.ProcessGuid] = $p
}
if ($procs.Count -eq 0) { throw 'No Sysmon 1 events in the window. Widen the window or check Sysmon (L1-03 canary).' }

if ($PSCmdlet.ParameterSetName -eq 'Pid') {
    $match = $procs.Values | Where-Object { [int]$_.ProcessId -eq $ProcessId } | Sort-Object { [datetime]$_.UtcTime } | Select-Object -Last 1
    if (-not $match) { throw "No Sysmon 1 with ProcessId $ProcessId in the window." }
    $ProcessGuid = $match.ProcessGuid
}
if (-not $procs.ContainsKey($ProcessGuid)) { throw "ProcessGuid $ProcessGuid not found in the window." }

# children index
$children = @{}
foreach ($p in $procs.Values) {
    if (-not $children.ContainsKey($p.ParentProcessGuid)) { $children[$p.ParentProcessGuid] = New-Object System.Collections.ArrayList }
    [void]$children[$p.ParentProcessGuid].Add($p)
}

function Format-Proc($p, [string]$prefix) {
    $cmd = [string]$p.CommandLine
    if ($cmd.Length -gt 160) { $cmd = $cmd.Substring(0, 157) + '...' }
    '{0}{1}  PID {2}  {3}  [{4}, {5}]' -f $prefix, (Split-Path -Leaf $p.Image), $p.ProcessId, $p.UtcTime, $p.User, $p.IntegrityLevel
    '{0}    Image : {1}' -f $prefix, $p.Image
    '{0}    Cmd   : {1}' -f $prefix, $cmd
    if ($p.ContainsKey('OriginalFileName') -and $p.OriginalFileName -and ($p.Image -notmatch [regex]::Escape($p.OriginalFileName))) {
        '{0}    !! OriginalFileName {1} differs from the image name' -f $prefix, $p.OriginalFileName
    }
}

# ancestors
$chain = New-Object System.Collections.ArrayList
$cur = $procs[$ProcessGuid]
[void]$chain.Add($cur)
while ($cur -and $procs.ContainsKey($cur.ParentProcessGuid)) {
    $cur = $procs[$cur.ParentProcessGuid]
    [void]$chain.Insert(0, $cur)
    if ($chain.Count -gt 30) { break }
}
$top = $chain[0]
Write-Host ''
Write-Host '=== ancestors (oldest first) ===' -ForegroundColor Yellow
'<not in window>  {0}  PID {1}  Cmd: {2}' -f $top.ParentImage, $top.ParentProcessId, $top.ParentCommandLine
$indent = ''
foreach ($a in $chain) { Format-Proc $a ($indent + '└─ '); $indent += '   ' }

# descendants
Write-Host ''
Write-Host '=== descendants of the process of interest ===' -ForegroundColor Yellow
$tree = New-Object System.Collections.ArrayList
function Walk($guid, [string]$prefix, [int]$depth) {
    if ($depth -gt 20 -or -not $children.ContainsKey($guid)) { return }
    foreach ($c in ($children[$guid] | Sort-Object { [datetime]$_.UtcTime })) {
        Format-Proc $c ($prefix + '└─ ')
        [void]$tree.Add($c.ProcessGuid)
        Walk $c.ProcessGuid ($prefix + '   ') ($depth + 1)
    }
}
Format-Proc $procs[$ProcessGuid] ''
[void]$tree.Add($ProcessGuid)
Walk $ProcessGuid '' 0
if ($tree.Count -eq 1) { '(no child processes in the window)' }

if ($WithActivity) {
    Write-Host ''
    Write-Host '=== activity per process (Sysmon 3, 11, 13, 22) ===' -ForegroundColor Yellow
    $act = @(Get-SysmonEvents 3, 11, 13, 22 | ForEach-Object { ConvertFrom-SysmonEvent $_ })
    foreach ($g in $tree) {
        $mine = @($act | Where-Object { $_.ProcessGuid -eq $g })
        if ($mine.Count -eq 0) { continue }
        '{0} (PID {1})' -f (Split-Path -Leaf $procs[$g].Image), $procs[$g].ProcessId
        foreach ($grp in ($mine | Group-Object EventId)) {
            $first = $grp.Group | Sort-Object { [datetime]$_.UtcTime } | Select-Object -First 3
            $vals = switch ([int]$grp.Name) {
                3  { $first | ForEach-Object { '{0}:{1} ({2})' -f $_.DestinationIp, $_.DestinationPort, $_.DestinationHostname } }
                11 { $first | ForEach-Object { $_.TargetFilename } }
                13 { $first | ForEach-Object { '{0} = {1}' -f $_.TargetObject, $_.Details } }
                22 { $first | ForEach-Object { '{0} -> {1}' -f $_.QueryName, $_.QueryResults } }
            }
            '   Sysmon {0,-3} x{1,-4} {2}' -f $grp.Name, $grp.Count, ($vals -join ' | ')
        }
    }
    'Note: work done by OTHER processes on behalf of this one (Task Scheduler writing a task file, WmiPrvSE running a consumer) is not attributed here. Check svchost.exe -s Schedule and WmiPrvSE.exe separately (chapter 2.1).'
}
