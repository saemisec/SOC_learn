<#
L3-08 : SOC engineering and architecture
Measure how many events a Windows host writes per channel, and roughly how large they are.
This is the pilot measurement that replaces the assumptions in L3-08-log-source-matrix.csv (chapter 3.4).

Where to run : on the host you measure (WS01, WS02, DC01, or 10 pilot hosts at a client), PowerShell as
               administrator (the Security log needs it). Windows PowerShell 5.1 or PowerShell 7.
How to run   : .\L3-08-Measure-EventVolume.ps1
               .\L3-08-Measure-EventVolume.ps1 -Hours 168 -CsvPath C:\Tools\L3-08\WS01-volume.csv
               .\L3-08-Measure-EventVolume.ps1 -Channels 'Security','Microsoft-Windows-Sysmon/Operational'
Parameters   : -Hours       length of the window ending now (default 24). Use 168 for a client pilot.
               -Channels    channels to measure. Default: the channels the "windows" agent group collects.
               -SampleSize  events per channel whose XML length is measured (default 200).
               -CsvPath     optional: write the table to a CSV file.
Output       : per channel: events, average XML bytes of the sample, estimated MB, average EPS, top 5 event IDs.

Read the result with care:
  - It counts what the host WROTE, not what the agent SENT. An agent.conf query that filters events
    (BASE-01) sends less. Compare with the manager side (L3-08-volume-by-source.py).
  - If the channel is smaller than the window (log wrapped), the count is too low. The script warns when
    the oldest record is newer than the start of the window.
  - XML bytes on the host are not bytes in the indexer. Use the result for the EVENT COUNT and for a
    first size guess; take the stored size from the index (store.size / docs.count).
  - A quiet lab host writes far less than a real user's machine. Lab numbers are a floor, not a design value.
Sensitive data: the output holds counts and event IDs only, no event content. The CSV still names the host:
keep it in the project folder.
The script only reads event logs. It changes nothing on the host.
#>
[CmdletBinding()]
param(
    [int]$Hours = 24,
    [string[]]$Channels = @(
        'Security',
        'Microsoft-Windows-Sysmon/Operational',
        'Microsoft-Windows-PowerShell/Operational',
        'System',
        'Application'
    ),
    [int]$SampleSize = 200,
    [string]$CsvPath
)

$ErrorActionPreference = 'Stop'
$end = (Get-Date).ToUniversalTime()
$start = $end.AddHours(-$Hours)
$seconds = $Hours * 3600
$result = New-Object System.Collections.Generic.List[object]

Write-Host ("Host {0}  window {1:yyyy-MM-ddTHH:mm:ssZ} .. {2:yyyy-MM-ddTHH:mm:ssZ} ({3} h)" -f $env:COMPUTERNAME, $start, $end, $Hours)

foreach ($channel in $Channels) {
    $count = 0
    $sampleBytes = 0
    $sampled = 0
    $ids = @{}
    $warning = ''
    try {
        $log = Get-WinEvent -ListLog $channel -ErrorAction Stop
    } catch {
        Write-Warning "channel not found or not readable: $channel"
        continue
    }
    try {
        # Oldest record: if it is newer than the window start, the log has wrapped and the count is too low.
        $oldest = Get-WinEvent -LogName $channel -Oldest -MaxEvents 1 -ErrorAction Stop
        if ($oldest.TimeCreated.ToUniversalTime() -gt $start -and $log.RecordCount -gt 0) {
            $warning = 'LOG WRAPPED OR YOUNGER THAN WINDOW'
        }
    } catch {
        $warning = 'EMPTY'
    }
    try {
        Get-WinEvent -FilterHashtable @{ LogName = $channel; StartTime = $start.ToLocalTime() } -ErrorAction Stop |
            ForEach-Object {
                $count++
                $key = [string]$_.Id
                if ($ids.ContainsKey($key)) { $ids[$key]++ } else { $ids[$key] = 1 }
                if ($sampled -lt $SampleSize) {
                    $sampleBytes += [System.Text.Encoding]::UTF8.GetByteCount($_.ToXml())
                    $sampled++
                }
            }
    } catch {
        # Get-WinEvent throws when no event matches the filter. That is a valid result: zero.
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
    }
    $avg = if ($sampled -gt 0) { [math]::Round($sampleBytes / $sampled) } else { 0 }
    $top = ($ids.GetEnumerator() | Sort-Object -Property Value -Descending | Select-Object -First 5 |
        ForEach-Object { '{0}:{1}' -f $_.Key, $_.Value }) -join ' '
    $result.Add([pscustomobject]@{
        Channel     = $channel
        Events      = $count
        AvgXmlBytes = $avg
        EstMB       = [math]::Round($count * $avg / 1e6, 2)
        EPS         = [math]::Round($count / $seconds, 3)
        TopIds      = $top
        Note        = $warning
    })
}

$result | Format-Table -AutoSize Channel, Events, AvgXmlBytes, EstMB, EPS, TopIds, Note

$totalEvents = ($result | Measure-Object -Property Events -Sum).Sum
$totalMB = ($result | Measure-Object -Property EstMB -Sum).Sum
Write-Host ("TOTAL events {0}  est {1} MB  avg EPS {2}  events per day {3}" -f `
    $totalEvents, [math]::Round($totalMB, 2), [math]::Round($totalEvents / $seconds, 3), [math]::Round($totalEvents / $Hours * 24))

if ($CsvPath) {
    $result | Select-Object @{ n = 'Host'; e = { $env:COMPUTERNAME } }, @{ n = 'WindowHours'; e = { $Hours } }, * |
        Export-Csv -Path $CsvPath -NoTypeInformation -Encoding UTF8
    Write-Host "written: $CsvPath"
}
