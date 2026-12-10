<#
.SYNOPSIS
    BASE-04 : Scripting for analysts - collect and summarize failed logons (4625, optional 4771/4776)
    for one day, per user and per source IP. Exports a CSV that BASE-04-failed-logon-summary.py reads.

.DESCRIPTION
    Read-only. Uses Get-WinEvent -FilterHashtable (server-side filtering by ID and time), then turns
    each event into an object with named EventData fields by reading the event XML (ToXml()).
    Why XML and not .Properties[n] or the Message text: Properties are positional and Message is
    localized text; the XML field names (TargetUserName, IpAddress ...) are stable across languages.

    Works in Windows PowerShell 5.1 and PowerShell 7.x (tested parse logic and -FromCsv on 7.7.1;
    Get-WinEvent itself only exists on Windows).

    SENSITIVE DATA: the output holds usernames and IPs from the client's logs. Write it only to the
    case folder (for example C:\IR\<case>\), not to a share or a personal cloud folder.

.PARAMETER Date
    UTC day to collect, yyyy-MM-dd. Default: yesterday (UTC).
.PARAMETER ComputerName
    Remote host. Uses the Event Log RPC interface: needs the "Remote Event Log Management" firewall
    rules on the target and an account in Event Log Readers (or admin). Default: local computer.
.PARAMETER Path
    Read an exported .evtx file instead of a live log (a copy of the evidence).
.PARAMETER IncludeDcEvents
    Also collect 4771 (Kerberos pre-auth failed) and 4776 (NTLM validation). Run this against DC01.
.PARAMETER IncludeSuccess
    Also collect 4624 (except logon type 5), so "success after failures" can be checked.
.PARAMETER ExportCsv
    Write the event rows to this CSV (UTF-8). Columns match BASE-04-sample-failed-logons-2026-12-12.csv.
.PARAMETER FromCsv
    Skip collection; summarize an existing CSV (works on any OS with PowerShell 7).

.EXAMPLE
    # WS01, elevated PowerShell: yesterday's failures on this host
    .\BASE-04-Get-FailedLogonReport.ps1 -ExportCsv C:\IR\C031\ws01-4625.csv
.EXAMPLE
    # analyst workstation, domain admin context: DC-side failures of 2026-12-12 on DC01
    .\BASE-04-Get-FailedLogonReport.ps1 -ComputerName DC01 -Date 2026-12-12 -IncludeDcEvents -ExportCsv C:\IR\C031\dc01.csv
.EXAMPLE
    # offline: an exported Security.evtx copy
    .\BASE-04-Get-FailedLogonReport.ps1 -Path D:\cases\C031\WS01-Security.evtx -Date 2026-12-12 -IncludeSuccess
.EXAMPLE
    # any OS with pwsh: summarize the chapter's sample CSV
    pwsh ./BASE-04-Get-FailedLogonReport.ps1 -FromCsv ./BASE-04-sample-failed-logons-2026-12-12.csv
#>
[CmdletBinding(DefaultParameterSetName = 'Live')]
param(
    [Parameter(ParameterSetName = 'Live')][Parameter(ParameterSetName = 'File')]
    [string]$Date = (Get-Date).ToUniversalTime().AddDays(-1).ToString('yyyy-MM-dd'),
    [Parameter(ParameterSetName = 'Live')][string]$ComputerName,
    [Parameter(ParameterSetName = 'File', Mandatory = $true)][string]$Path,
    [Parameter(ParameterSetName = 'Live')][Parameter(ParameterSetName = 'File')][switch]$IncludeDcEvents,
    [Parameter(ParameterSetName = 'Live')][Parameter(ParameterSetName = 'File')][switch]$IncludeSuccess,
    [Parameter(ParameterSetName = 'Live')][Parameter(ParameterSetName = 'File')][string]$ExportCsv,
    [Parameter(ParameterSetName = 'Csv', Mandatory = $true)][string]$FromCsv,
    [int]$Top = 20,
    [int]$SprayUsers = 10
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

$Columns = 'TimeCreatedUtc', 'Computer', 'EventId', 'TargetUserName', 'TargetDomainName', 'LogonType',
           'Status', 'SubStatus', 'IpAddress', 'IpPort', 'WorkstationName', 'AuthenticationPackageName',
           'LogonProcessName'

$SubStatusText = @{
    '0xc0000064' = 'user does not exist'; '0xc000006a' = 'bad password'; '0xc0000072' = 'account disabled'
    '0xc0000234' = 'account locked out';  '0xc000006f' = 'outside allowed hours'; '0xc0000070' = 'workstation restriction'
    '0xc0000071' = 'password expired';    '0xc0000193' = 'account expired'; '0xc000015b' = 'logon type not granted'
    '0x18' = 'Kerberos bad password (4771)'; '0x0' = 'success'
}

function ConvertFrom-EventXml {
    <# Turn one event's XML into a flat object with the CSV columns. Input: the string from $e.ToXml(). #>
    param([Parameter(Mandatory = $true)][string]$Xml)
    $x = [xml]$Xml
    $d = @{}
    foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = [string]$n.'#text' }
    # <EventID> is a plain string, or an XmlElement when it carries a Qualifiers attribute
    # (classic/System events, and some exporters). Handle both.
    $eid = $x.Event.System.EventID
    if ($eid -is [System.Xml.XmlElement]) { $eid = $eid.'#text' }
    $id = [int]$eid
    $get = { param($k) if ($d.ContainsKey($k) -and $d[$k]) { $d[$k].Trim() } else { '-' } }
    $ip = & $get 'IpAddress'
    if ($ip -like '::ffff:*') { $ip = $ip.Substring(7) }            # 4771 writes ::ffff:10.10.10.21
    $ws = & $get 'WorkstationName'
    if ($id -eq 4776) { $ws = & $get 'Workstation' }                 # 4776 has Workstation, no IP
    [pscustomobject]@{
        TimeCreatedUtc            = ([datetime]$x.Event.System.TimeCreated.SystemTime).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffffff') + 'Z'
        Computer                  = [string]$x.Event.System.Computer
        EventId                   = $id
        TargetUserName            = & $get 'TargetUserName'
        TargetDomainName          = & $get 'TargetDomainName'
        LogonType                 = & $get 'LogonType'
        Status                    = (& $get 'Status').ToLower()
        SubStatus                 = (& $get 'SubStatus').ToLower()
        IpAddress                 = $ip
        IpPort                    = & $get 'IpPort'
        WorkstationName           = $ws
        AuthenticationPackageName = & $get 'AuthenticationPackageName'
        LogonProcessName          = & $get 'LogonProcessName'
    }
}

function Get-LogonRows {
    $ids = @(4625)
    if ($IncludeDcEvents) { $ids += 4771, 4776 }
    if ($IncludeSuccess)  { $ids += 4624 }
    # StartTime/EndTime are DateTime; build them as UTC so the day is the same on every analyst PC
    $start = [datetime]::SpecifyKind([datetime]::ParseExact($Date, 'yyyy-MM-dd', $null), 'Utc')
    $filter = @{ Id = $ids; StartTime = $start.ToLocalTime(); EndTime = $start.AddDays(1).ToLocalTime() }
    if ($Path) { $filter['Path'] = (Resolve-Path $Path).Path } else { $filter['LogName'] = 'Security' }
    $gwe = @{ FilterHashtable = $filter; ErrorAction = 'SilentlyContinue' }
    if ($ComputerName) { $gwe['ComputerName'] = $ComputerName }
    Write-Verbose ("Get-WinEvent filter: " + ($filter | Out-String))
    $events = @(Get-WinEvent @gwe)
    if (-not $events.Count) {
        Write-Warning "No events. Check: elevated shell? Audit Logon (Failure) enabled? Date is UTC? Log already rotated?"
        return @()
    }
    foreach ($e in $events) {
        $row = ConvertFrom-EventXml -Xml $e.ToXml()
        # 4771/4776 success (0x0) is not a failure; 4624 type 5 is service noise
        if ($row.EventId -in 4771, 4776 -and $row.Status -eq '0x0') { continue }
        if ($row.EventId -eq 4624 -and $row.LogonType -eq '5') { continue }
        $row
    }
}

function Show-Summary {
    param([object[]]$Rows)
    $fails = @($Rows | Where-Object { $_.EventId -ne 4624 -and $_.EventId -ne '4624' })
    $succ  = @($Rows | Where-Object { $_.EventId -eq 4624 -or $_.EventId -eq '4624' })
    if (-not $fails.Count) { Write-Host 'No failed logons.'; return }
    $first = ($fails | Sort-Object TimeCreatedUtc | Select-Object -First 1).TimeCreatedUtc
    $last  = ($fails | Sort-Object TimeCreatedUtc | Select-Object -Last 1).TimeCreatedUtc
    Write-Host ("Failed logons: {0}   window {1} -> {2} (UTC; Tehran = UTC+03:30)" -f $fails.Count, $first, $last)
    $fails | Group-Object EventId | ForEach-Object { Write-Host ("  EventID {0}: {1}" -f $_.Name, $_.Count) }

    Write-Host "`n[1] per user + source IP"
    $fails | Group-Object { $_.TargetUserName.ToLower() }, IpAddress |
        Sort-Object Count -Descending | Select-Object -First $Top |
        ForEach-Object {
            $g = $_.Group | Sort-Object TimeCreatedUtc
            $why = ($g | Group-Object { if ($_.SubStatus -ne '-') { $_.SubStatus } else { $_.Status } } |
                    ForEach-Object { $t = $SubStatusText[$_.Name]; if (-not $t) { $t = $_.Name }; "$t x$($_.Count)" }) -join '; '
            [pscustomobject]@{
                User   = $g[0].TargetUserName
                Source = $g[0].IpAddress
                Count  = $_.Count
                First  = $g[0].TimeCreatedUtc.Substring(11, 8)
                Last   = $g[-1].TimeCreatedUtc.Substring(11, 8)
                Types  = (($g.LogonType | Sort-Object -Unique) -join ',')
                Hosts  = (($g | ForEach-Object { $_.Computer.Split('.')[0] } | Sort-Object -Unique) -join ',')
                Reason = $why
            }
        } | Format-Table -AutoSize | Out-String -Width 200 | Write-Host

    Write-Host "[2] per source IP"
    $fails | Where-Object { $_.IpAddress -notin '-', '127.0.0.1', '::1' } | Group-Object IpAddress |
        Sort-Object Count -Descending | ForEach-Object {
            $users = @($_.Group | ForEach-Object { $_.TargetUserName.ToLower() } | Sort-Object -Unique)
            $noUser = @($_.Group | Where-Object { $_.SubStatus -eq '0xc0000064' }).Count
            $ip = $_.Name
            $hits = @($succ | Where-Object { $_.IpAddress -eq $ip })
            $hint = if ($users.Count -ge $SprayUsers) { 'PASSWORD SPRAY?' } elseif ($_.Count -ge 20) { 'BRUTE FORCE?' } else { 'check context' }
            if ($hits.Count) { $hint += ' | SUCCESS from this IP: ' + (($hits | ForEach-Object { "$($_.TargetUserName)@$($_.TimeCreatedUtc.Substring(11,8))" }) -join ', ') }
            [pscustomobject]@{ Source = $ip; Fails = $_.Count; Users = $users.Count; NoSuchUser = $noUser; Hint = $hint }
        } | Format-Table -AutoSize | Out-String -Width 200 | Write-Host
}

# ---------------------------------------------------------------- main
if ($FromCsv) {
    # Import-Csv reads UTF-8 with or without BOM in PS 7; in 5.1 pass -Encoding UTF8 for non-ASCII names
    $rows = @(Import-Csv -Path $FromCsv -Encoding UTF8)
} else {
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
                [Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin -and -not $Path -and -not $ComputerName) {
        Write-Warning 'Not elevated: reading the local Security log needs admin (or Event Log Readers).'
    }
    $rows = @(Get-LogonRows)
    if ($ExportCsv -and $rows.Count) {
        # -NoTypeInformation is needed in 5.1 (default in 7). UTF8 explicit: 5.1 default for Export-Csv is ASCII.
        $rows | Select-Object $Columns | Export-Csv -Path $ExportCsv -NoTypeInformation -Encoding UTF8
        Write-Host "CSV written: $ExportCsv  (client data: keep it in the case folder)"
    }
}
Show-Summary -Rows $rows
