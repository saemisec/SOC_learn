<#
.SYNOPSIS
    L3-01: scheduled task inventory from THREE sources (Task Scheduler API, task XML files, TaskCache registry),
    one row per task, ready for stacking with L3-01-hunt-stack.py (hunt H-2027-001).

.DESCRIPTION
    Why three sources: a task whose SD value was removed from
      HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\<path>
    still runs but is not returned by Get-ScheduledTask or schtasks /query (Tarrask, Microsoft, April 2022).
    The columns InApi / InFile / InReg / SdPresent show such mismatches. A mismatch is a finding, not noise.

    Columns: Host, FullPath, TaskPath, TaskName, InApi, InFile, InReg, SdPresent, State, Hidden, RunAs, RunLevel,
             Author, RegDate, FileCreatedUtc, FileWrittenUtc, Execute, Arguments, WorkingDir, ComHandler, Repeat,
             Triggers, ExecSigner, ExecSha256, CollectedUtc

    Author and RegDate come from the task XML and are set by whoever creates the task: do not trust them alone.
    FileCreatedUtc is the creation time of the XML file in C:\Windows\System32\Tasks (harder, not impossible, to fake).

    READ-ONLY: nothing is changed, no task is started. Needs an ELEVATED session: without it SYSTEM tasks and the
    TaskCache keys are read only partially and the script cannot tell you.
    SENSITIVE DATA: task paths and arguments may contain user names and internal paths. Keep the CSV with the hunt.

.PARAMETER ComputerName
    Optional. Collect remotely over WinRM (Invoke-Command). WinRM on the lab workstations is not set up by any earlier
    chapter; local execution on each host is the default.

.PARAMETER OutCsv
    Output CSV (UTF-8). Default: .\tasks-<COMPUTERNAME>.csv

.PARAMETER NoHash
    Skip the SHA256 of action files (faster on servers with many tasks).

.EXAMPLE
    # WS02, elevated Windows PowerShell 5.1
    .\L3-01-Get-TaskInventory.ps1 -OutCsv C:\Hunt\H-2027-001\tasks-WS02.csv
.EXAMPLE
    # from DC01, only if WinRM works on the targets
    .\L3-01-Get-TaskInventory.ps1 -ComputerName WS01,WS02,DC01 -OutCsv C:\Hunt\H-2027-001\tasks-all.csv

.NOTES
    Chapter L3-01, section 3.3. Windows PowerShell 5.1. Not executed in the writing environment.
#>
[CmdletBinding()]
param(
    [string[]]$ComputerName,
    [string]$OutCsv,
    [switch]$NoHash
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$collect = {
    param([bool]$NoHash)
    $ErrorActionPreference = 'Continue'
    $now = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    $scriptExt = '(?i)\.(cmd|bat|vbs|vbe|js|jse|wsf|wsh|hta|ps1)$'
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) { Write-Warning "$env:COMPUTERNAME : not elevated - inventory will be INCOMPLETE" }

    $rows = @{}
    function Get-Row([string]$full) {
        $k = $full.ToLowerInvariant()
        if (-not $rows.ContainsKey($k)) {
            $i = $full.LastIndexOf('\')
            $rows[$k] = [ordered]@{
                Host = $env:COMPUTERNAME; FullPath = $full
                TaskPath = $full.Substring(0, $i + 1); TaskName = $full.Substring($i + 1)
                InApi = $false; InFile = $false; InReg = $false; SdPresent = $false
                State = ''; Hidden = ''; RunAs = ''; RunLevel = ''; Author = ''; RegDate = ''
                FileCreatedUtc = ''; FileWrittenUtc = ''; Execute = ''; Arguments = ''; WorkingDir = ''; ComHandler = ''
                Repeat = ''; Triggers = ''; ExecSigner = ''; ExecSha256 = ''; CollectedUtc = $now
            }
        }
        return $rows[$k]
    }
    function Get-ShortestInterval($intervals) {
        $best = $null; $bestTs = $null
        foreach ($s in $intervals) {
            if (-not $s) { continue }
            try { $ts = [System.Xml.XmlConvert]::ToTimeSpan([string]$s) } catch { continue }
            if (-not $bestTs -or $ts -lt $bestTs) { $bestTs = $ts; $best = [string]$s }
        }
        if ($best) { return $best } else { return '' }
    }

    # 1. Task Scheduler API
    foreach ($t in @(Get-ScheduledTask -ErrorAction SilentlyContinue)) {
        $r = Get-Row ($t.TaskPath + $t.TaskName)
        $r.InApi = $true
        $r.State = [string]$t.State
        $r.Hidden = [string]$t.Settings.Hidden
        $r.RunAs = [string]$t.Principal.UserId
        if (-not $r.RunAs) { $r.RunAs = [string]$t.Principal.GroupId }
        $r.RunLevel = [string]$t.Principal.RunLevel
        $r.Author = [string]$t.Author
        $r.RegDate = [string]$t.Date
        $exec = @($t.Actions | Where-Object { $_.CimClass.CimClassName -eq 'MSFT_TaskExecAction' })
        $com = @($t.Actions | Where-Object { $_.CimClass.CimClassName -eq 'MSFT_TaskComHandlerAction' })
        if ($exec.Count -gt 0) {
            $r.Execute = ($exec | ForEach-Object { $_.Execute }) -join ' | '
            $r.Arguments = ($exec | ForEach-Object { $_.Arguments }) -join ' | '
            $r.WorkingDir = ($exec | ForEach-Object { $_.WorkingDirectory }) -join ' | '
        }
        if ($com.Count -gt 0) { $r.ComHandler = ($com | ForEach-Object { $_.ClassId }) -join ' | ' }
        $r.Repeat = Get-ShortestInterval @($t.Triggers | ForEach-Object { if ($_.Repetition) { $_.Repetition.Interval } })
        $r.Triggers = (@($t.Triggers | ForEach-Object { $_.CimClass.CimClassName -replace '^MSFT_Task', '' -replace 'Trigger$', '' }) | Sort-Object -Unique) -join ','
    }

    # 2. XML files under System32\Tasks
    $root = Join-Path $env:SystemRoot 'System32\Tasks'
    foreach ($f in @(Get-ChildItem -LiteralPath $root -Recurse -File -Force -ErrorAction SilentlyContinue)) {
        $full = $f.FullName.Substring($root.Length)
        $r = Get-Row $full
        $r.InFile = $true
        $r.FileCreatedUtc = $f.CreationTimeUtc.ToString('yyyy-MM-ddTHH:mm:ss')
        $r.FileWrittenUtc = $f.LastWriteTimeUtc.ToString('yyyy-MM-ddTHH:mm:ss')
        if (-not $r.InApi) {
            # the API did not return it: read what the file says
            try {
                [xml]$x = Get-Content -LiteralPath $f.FullName -Raw -ErrorAction Stop
                $task = $x.Task
                if ($task.RegistrationInfo) { $r.Author = [string]$task.RegistrationInfo.Author; $r.RegDate = [string]$task.RegistrationInfo.Date }
                if ($task.Principals) { $r.RunAs = [string]$task.Principals.Principal.UserId; $r.RunLevel = [string]$task.Principals.Principal.RunLevel }
                if ($task.Settings) { $r.Hidden = [string]$task.Settings.Hidden }
                if ($task.Actions.Exec) {
                    $r.Execute = (@($task.Actions.Exec) | ForEach-Object { $_.Command }) -join ' | '
                    $r.Arguments = (@($task.Actions.Exec) | ForEach-Object { $_.Arguments }) -join ' | '
                }
                if ($task.Actions.ComHandler) { $r.ComHandler = (@($task.Actions.ComHandler) | ForEach-Object { $_.ClassId }) -join ' | ' }
                $iv = @($x.SelectNodes("//*[local-name()='Interval']") | ForEach-Object { $_.InnerText })
                $r.Repeat = Get-ShortestInterval $iv
                $r.State = '(not in API)'
            } catch { $r.State = '(not in API, XML unreadable)' }
        }
    }

    # 3. TaskCache\Tree in the registry: a task key has an Id value; folders do not
    $treeRoot = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree'
    foreach ($k in @(Get-ChildItem -LiteralPath $treeRoot -Recurse -ErrorAction SilentlyContinue)) {
        $p = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue
        if (-not $p -or -not ($p.PSObject.Properties.Name -contains 'Id')) { continue }
        $full = '\' + ($k.Name -replace '^.*?\\TaskCache\\Tree\\', '')
        $r = Get-Row $full
        $r.InReg = $true
        $r.SdPresent = ($p.PSObject.Properties.Name -contains 'SD')
    }

    # signer and hash of the first Exec action
    foreach ($r in $rows.Values) {
        if (-not $r.Execute) { if ($r.ComHandler) { $r.ExecSigner = '(com handler)' }; continue }
        $first = ($r.Execute -split ' \| ')[0].Trim('"')
        $path = [Environment]::ExpandEnvironmentVariables($first)
        if ($path -notmatch '\\') {
            $cmd = Get-Command $path -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($cmd) { $path = $cmd.Source }
        }
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { $r.ExecSigner = '(file missing)'; continue }
        if ($path -match $scriptExt) { $r.ExecSigner = '(script)' }
        else {
            $sig = Get-AuthenticodeSignature -FilePath $path -ErrorAction SilentlyContinue
            if ($sig -and $sig.Status -eq 'Valid') { $r.ExecSigner = ($sig.SignerCertificate.Subject -replace '^CN=([^,]+).*$', '$1') }
            else { $r.ExecSigner = 'UNSIGNED/' + $(if ($sig) { $sig.Status } else { 'error' }) }
        }
        if (-not $NoHash) {
            try { $r.ExecSha256 = (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash } catch { $r.ExecSha256 = '' }
        }
    }

    foreach ($r in $rows.Values) { [pscustomobject]$r }
}

if (-not $OutCsv) { $OutCsv = Join-Path (Get-Location) ("tasks-{0}.csv" -f $env:COMPUTERNAME) }

if ($ComputerName) {
    $all = Invoke-Command -ComputerName $ComputerName -ScriptBlock $collect -ArgumentList ([bool]$NoHash) -ErrorAction Continue |
        Select-Object -Property * -ExcludeProperty PSComputerName, RunspaceId, PSShowComputerName
} else {
    $all = & $collect ([bool]$NoHash)
}

$all = @($all | Sort-Object Host, FullPath)
$all | Export-Csv -LiteralPath $OutCsv -NoTypeInformation -Encoding UTF8

$mismatch = @($all | Where-Object { -not ($_.InApi -and $_.InFile -and $_.InReg) })
$noSd = @($all | Where-Object { $_.InReg -and -not $_.SdPresent })
Write-Host ("{0} tasks written to {1}" -f $all.Count, $OutCsv)
Write-Host ("source mismatches (InApi/InFile/InReg not all True): {0}" -f $mismatch.Count)
Write-Host ("SD missing in TaskCache\Tree (Tarrask pattern): {0}" -f $noSd.Count)
if ($mismatch.Count -gt 0) { $mismatch | Format-Table Host, FullPath, InApi, InFile, InReg, SdPresent -AutoSize | Out-String | Write-Host }
