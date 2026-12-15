<#
.SYNOPSIS
    L2-06: reconstruct a "Kerberoasting -> service account use -> privilege change -> lateral movement to the DC" chain
    from exported DC logs (evtx working copies), and write a timeline CSV in the L2-10 format.

.DESCRIPTION
    Read-only on the input files. Works on COPIES in the case work folder, never on the originals (L2-01 section 2.9).
    Logic, in the order an analyst would pivot (chapter L2-06 section 4):
      1. Roast   : 4769, success, ticket etype 0x17 (or 0xE refusals), service name not ending in $.
      2. Use     : for each roasted account, its 4768 / 4624 AFTER the roast; the gap is the cracking window.
      3. Session : logon IDs of those 4624s.
      4. Actions : every event whose SubjectLogonId is one of those logon IDs (4728/4732/4756/5136/4720/4724/4697/4698/4738).
      5. Privilege: 4672 for the same logon IDs (admin-level logon).
      6. Movement: System 7045 and Sysmon 1 (parent services.exe) in the window.
      7. Negative checks: 4662 with replication GUIDs (DCSync), 4720 (new account), 4698 (task). Printed even when empty.
    Output: timeline CSV (time_utc,lane,host,actor,event,source,evidence,confidence,attack_id), sorted by time.

.PARAMETER CaseDir
    Case folder. Defaults to C:\Cases\INC-2027-006. Files are read from <CaseDir>\work.

.PARAMETER SourceIp
    Optional: restrict roast/use events to this client address (both 10.10.99.5 and ::ffff:10.10.99.5 match).

.EXAMPLE
    # WS02 (analyst workstation in INC-2027-006), PowerShell as CORP\it.admin
    .\L2-06-Get-ADAttackChain.ps1 -CaseDir C:\Cases\INC-2027-006 -Start '2027-02-09T09:00:00Z' -End '2027-02-09T10:20:00Z'

.NOTES
    Chapter L2-06. PowerShell 5.1. Field names are the EventData names of the Security channel (TargetUserName,
    ServiceName, TicketEncryptionType, IpAddress, SubjectLogonId, TargetLogonId). Times are converted to UTC.
    Accessing evidence copies is a custody event: add an ACCESSED row in the evidence log. Not run by the author.
#>
[CmdletBinding()]
param(
    [string]$CaseDir = 'C:\Cases\INC-2027-006',
    [Parameter(Mandatory = $true)][datetime]$Start,
    [Parameter(Mandatory = $true)][datetime]$End,
    [string]$SourceIp,
    [string]$SecurityFile = 'DC01-Security-20270209T100230Z.evtx',
    [string]$SystemFile   = 'DC01-System-20270209T100238Z.evtx',
    [string]$SysmonFile   = 'DC01-Sysmon-20270209T100246Z.evtx',
    [string]$OutCsv
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$work = Join-Path $CaseDir 'work'
$sec  = Join-Path $work $SecurityFile
$sys  = Join-Path $work $SystemFile
$smon = Join-Path $work $SysmonFile
if (-not $OutCsv) { $OutCsv = Join-Path $work 'L2-06-chain-timeline.csv' }
foreach ($f in $sec, $sys, $smon) { if (-not (Test-Path $f)) { Write-Warning "missing: $f (that lane will be empty)" } }

$startU = $Start.ToUniversalTime(); $endU = $End.ToUniversalTime()
$evidence = @{ $sec = 'E-003'; $sys = 'E-004'; $smon = 'E-005' }

function Get-Events([string]$path, [string]$xpath) {
    if (-not (Test-Path $path)) { return @() }
    try { $ev = Get-WinEvent -Path $path -FilterXPath $xpath -ErrorAction Stop }
    catch [System.Exception] { if ($_.Exception.Message -match 'No events were found') { return @() } else { throw } }
    foreach ($e in $ev) {
        $t = $e.TimeCreated.ToUniversalTime()
        if ($t -lt $startU -or $t -gt $endU) { continue }
        $x = [xml]$e.ToXml()
        $d = @{}
        foreach ($n in $x.Event.EventData.Data) { if ($n.Name) { $d[$n.Name] = $n.'#text' } }
        [pscustomobject]@{ Time = $t; Id = $e.Id; Record = $e.RecordId; Host = ($e.MachineName -split '\.')[0]; Data = $d; Path = $path }
    }
}
function Test-Ip([string]$ip) { if (-not $SourceIp) { return $true }; return ($ip -replace '^::ffff:', '') -eq $SourceIp }

$rows = New-Object System.Collections.Generic.List[object]
function Add-Row($e, [string]$lane, [string]$actor, [string]$text, [string]$attack, [string]$conf = 'confirmed') {
    $src = switch -Wildcard ($e.Path) { '*Security*' { 'DC01 Security' } '*System*' { 'DC01 System' } default { 'DC01 Sysmon' } }
    $rows.Add([pscustomobject]@{
        time_utc = $e.Time.ToString('yyyy-MM-ddTHH:mm:ss.fffZ'); lane = $lane; host = $e.Host; actor = $actor
        event = "$text. Record $($e.Record)"; source = $src; evidence = $evidence[$e.Path]; confidence = $conf; attack_id = $attack })
}

# 1. roast
$roast = @(Get-Events $sec "*[System[(EventID=4769)]]" | Where-Object {
    $_.Data['ServiceName'] -notmatch '\$$' -and $_.Data['ServiceName'] -ne 'krbtgt' -and (Test-Ip $_.Data['IpAddress']) -and
    (($_.Data['Status'] -eq '0x0' -and $_.Data['TicketEncryptionType'] -eq '0x17') -or $_.Data['Status'] -eq '0xe') })
foreach ($r in $roast) {
    Add-Row $r 'attacker' $r.Data['TargetUserName'] ("4769 service ticket for {0}, etype {1}, status {2}, client {3}:{4}" -f
        $r.Data['ServiceName'], $r.Data['TicketEncryptionType'], $r.Data['Status'], $r.Data['IpAddress'], $r.Data['IpPort']) 'T1558.003'
}
$roasted = @($roast | ForEach-Object { $_.Data['ServiceName'] } | Sort-Object -Unique)
Write-Host "Roasted service accounts: $($roasted -join ', ')" -ForegroundColor Cyan

# 2+3. use of the roasted accounts
$logonIds = @{}
foreach ($acct in $roasted) {
    $firstRoast = ($roast | Where-Object { $_.Data['ServiceName'] -eq $acct } | Sort-Object Time | Select-Object -First 1).Time
    $use = @(Get-Events $sec "*[System[(EventID=4768 or EventID=4624)]] and *[EventData[Data[@Name='TargetUserName']='$acct']]" |
             Where-Object { $_.Time -gt $firstRoast } | Sort-Object Time)
    if ($use.Count -gt 0) {
        $gap = $use[0].Time - $firstRoast
        Write-Host ("{0}: first use {1:HH:mm:ss}Z, {2:N0} s after the roast (cracking window)" -f $acct, $use[0].Time, $gap.TotalSeconds) -ForegroundColor Yellow
    }
    foreach ($u in $use) {
        if ($u.Id -eq 4768) {
            Add-Row $u 'attacker' $acct ("4768 TGT for {0} from {1}, status {2}" -f $acct, $u.Data['IpAddress'], $u.Data['Status']) 'T1078.002'
        } else {
            $logonIds[$u.Data['TargetLogonId']] = $acct
            Add-Row $u 'attacker' $acct ("4624 type {0} for {1} from {2}, auth {3}, logon ID {4}" -f
                $u.Data['LogonType'], $acct, $u.Data['IpAddress'], $u.Data['AuthenticationPackageName'], $u.Data['TargetLogonId']) 'T1078.002'
        }
    }
}

# 4+5. what those sessions did
if ($logonIds.Count -gt 0) {
    $acts = Get-Events $sec "*[System[(EventID=4728 or EventID=4732 or EventID=4756 or EventID=5136 or EventID=4720 or EventID=4724 or EventID=4738 or EventID=4697 or EventID=4698 or EventID=4672)]]"
    foreach ($a in $acts) {
        $lid = $a.Data['SubjectLogonId']
        if (-not $logonIds.ContainsKey($lid)) { continue }
        $who = $logonIds[$lid]
        switch ($a.Id) {
            4672    { Add-Row $a 'attacker' $who "4672 special privileges for logon ID $lid" 'T1078.002' }
            { $_ -in 4728, 4732, 4756 } { Add-Row $a 'attacker' $who ("{0} member {1} added to {2}" -f $a.Id, $a.Data['MemberName'], $a.Data['TargetUserName']) 'T1098.007' }
            5136    { Add-Row $a 'attacker' $who ("5136 {0} on {1} ({2})" -f $a.Data['AttributeLDAPDisplayName'], $a.Data['ObjectDN'], $a.Data['OperationType']) 'T1098' }
            4697    { Add-Row $a 'attacker' $who ("4697 service {0} installed: {1}" -f $a.Data['ServiceName'], $a.Data['ServiceFileName']) 'T1543.003' }
            default { Add-Row $a 'attacker' $who ("{0} by session {1}" -f $a.Id, $lid) '' }
        }
    }
}

# 6. movement on the DC
foreach ($s in (Get-Events $sys "*[System[(EventID=7045)]]")) {
    Add-Row $s 'attacker' 'SYSTEM' ("7045 service {0}, start {1}, account {2}, image {3}" -f
        $s.Data['ServiceName'], $s.Data['StartType'], $s.Data['AccountName'], $s.Data['ImagePath']) 'T1569.002'
}
foreach ($p in (Get-Events $smon "*[System[(EventID=1)]]" | Where-Object { $_.Data['ParentImage'] -match '\\services\.exe$' -and $_.Data['Image'] -match '\\cmd\.exe$' })) {
    Add-Row $p 'attacker' $p.Data['User'] ("Sysmon 1 cmd.exe from services.exe: {0}" -f $p.Data['CommandLine']) 'T1569.002'
}

# 7. negative checks
$neg = [ordered]@{
    'DCSync (4662 with replication GUIDs)' = @(Get-Events $sec "*[System[(EventID=4662)]]" | Where-Object { $_.Data['Properties'] -match '1131f6a[ad]-9c07-11d1-f79f-00c04fc2dcd2|89e95b76-444d-4c62-991a-0facbeda640c' -and $_.Data['SubjectUserName'] -notmatch '\$$' }).Count
    'New accounts (4720)'                  = @(Get-Events $sec "*[System[(EventID=4720)]]").Count
    'Scheduled tasks (4698)'               = @(Get-Events $sec "*[System[(EventID=4698)]]").Count
}
Write-Host "`nNegative checks in $($startU.ToString('o')) .. $($endU.ToString('o')):" -ForegroundColor Cyan
$neg.GetEnumerator() | ForEach-Object { '{0,-40} {1}' -f $_.Key, $_.Value | Write-Host }
Write-Host 'A zero means "not seen in this file", not "did not happen": check that the audit for that event was on.' -ForegroundColor Yellow

$rows | Sort-Object time_utc | Export-Csv -Path $OutCsv -NoTypeInformation -Encoding UTF8
Write-Host "`n$($rows.Count) rows -> $OutCsv" -ForegroundColor Green
$rows | Sort-Object time_utc | Format-Table time_utc, actor, event -AutoSize -Wrap | Out-Host
