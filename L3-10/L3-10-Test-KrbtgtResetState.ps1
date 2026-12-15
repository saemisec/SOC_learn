<#
.SYNOPSIS
    L3-10 (ticket T-2312): READ-ONLY daily check that a krbtgt double reset is really complete on EVERY writable DC.

.DESCRIPTION
    A change ticket that says "done" is not evidence. This script reads the sources of truth:
      1. the state file written by L3-09-Invoke-KrbtgtReset.ps1
         (Incident, Reset1 {Utc, KvnoBefore, KvnoAfter, By}, Reset2 {...} or null, MinWaitHours)
      2. msDS-KeyVersionNumber and pwdLastSet of krbtgt on each writable DC
      3. the replication metadata of unicodePwd on krbtgt (version and originating time) on each writable DC
      4. repadmin /replsummary (failures)
    Results:
      PASS  Reset2 recorded, every DC shows KVNO = KvnoBefore + 2 (or more), same unicodePwd version everywhere
      WARN  Reset2 not yet due (less than MinWaitHours since Reset1), or no state file and krbtgt older than 180 days
      FAIL  Reset2 overdue by more than -GraceHours, KVNO or unicodePwd version differs between DCs,
            KVNO lower than the state file expects, or replication failures
    It changes NOTHING. With -WriteEvent it writes one Application event (source L310Krbtgt, ID 310 PASS / 311 WARN /
    312 FAIL) so the Wazuh agent forwards it; the source is created on first use (needs admin, one-time).

.PARAMETER StateFile
    Default C:\ProgramData\L309IR\krbtgt-state.json (L3-09 default).

.PARAMETER GraceHours
    Hours after the Reset2 due time before a missing Reset2 is FAIL. Default 24.

.PARAMETER WriteEvent
    Write the result to the Application log (see above).

.EXAMPLE
    # D-DC01, elevated Windows PowerShell 5.1, Tier 0 account, with the client's written approval
    .\L3-10-Test-KrbtgtResetState.ps1 -StateFile C:\ProgramData\L309IR\krbtgt-state.json

.EXAMPLE
    # daily at 07:00 as a scheduled task on the PDC (create it in the change, not ad hoc):
    powershell.exe -NoProfile -File C:\Tools\L3-10-Test-KrbtgtResetState.ps1 -WriteEvent

.NOTES
    Chapter L3-10. Not executed in the writing environment. Needs the ActiveDirectory module (RSAT or a DC).
    Exit code: 0 PASS, 1 FAIL, 2 WARN. The output lists krbtgt metadata: treat it as sensitive.
    Expected for T-2312 (Client D, 2028-01-11): FAIL, "Reset2 overdue since 2027-12-08", KVNO 3 on both DCs.
#>
[CmdletBinding()]
param(
    [string]$StateFile = 'C:\ProgramData\L309IR\krbtgt-state.json',
    [double]$GraceHours = 24,
    [switch]$WriteEvent
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory

$now      = (Get-Date).ToUniversalTime()
$findings = New-Object System.Collections.Generic.List[object]
function Add-Finding([string]$Level, [string]$Text) { $findings.Add([pscustomobject]@{ Level = $Level; Text = $Text }) }

# --- 1. DCs and krbtgt per DC ---
$dcs = @(Get-ADDomainController -Filter { IsReadOnly -eq $false } | Select-Object -ExpandProperty HostName)
$krbtgtDn = (Get-ADUser -Identity krbtgt).DistinguishedName
$perDc = foreach ($dc in $dcs) {
    try {
        $u = Get-ADUser -Identity krbtgt -Server $dc -Properties 'msDS-KeyVersionNumber', 'pwdLastSet'
        $meta = Get-ADReplicationAttributeMetadata -Object $krbtgtDn -Server $dc -Properties unicodePwd |
                Where-Object { $_.AttributeName -eq 'unicodePwd' } | Select-Object -First 1
        [pscustomobject]@{
            DC          = $dc
            KVNO        = [int]$u.'msDS-KeyVersionNumber'
            PwdLastSet  = [datetime]::FromFileTimeUtc($u.pwdLastSet)
            PwdVersion  = $(if ($meta) { [int]$meta.Version } else { -1 })
            PwdOrigTime = $(if ($meta) { $meta.LastOriginatingChangeTime.ToUniversalTime() } else { $null })
            PwdOrigDsa  = $(if ($meta) { [string]$meta.LastOriginatingChangeDirectoryServerIdentity } else { '' })
        }
    } catch {
        Add-Finding 'FAIL' "cannot read krbtgt on ${dc}: $($_.Exception.Message)"
    }
}
$perDc = @($perDc)
$maxKvno = -1; $minKvno = -1
$perDc | Format-Table DC, KVNO, PwdLastSet, PwdVersion, PwdOrigTime -AutoSize | Out-Host

if ($perDc.Count -gt 0) {
    $kvnos = @($perDc | Select-Object -ExpandProperty KVNO -Unique)
    $vers  = @($perDc | Select-Object -ExpandProperty PwdVersion -Unique)
    if ($kvnos.Count -gt 1) { Add-Finding 'FAIL' "KVNO differs between DCs ($($kvnos -join ', ')): replication not converged" }
    if ($vers.Count -gt 1)  { Add-Finding 'FAIL' "unicodePwd metadata version differs between DCs ($($vers -join ', '))" }
    $maxKvno = ($perDc | Measure-Object -Property KVNO -Maximum).Maximum
    $minKvno = ($perDc | Measure-Object -Property KVNO -Minimum).Minimum
}

# --- 2. state file ---
$state = $null
if (Test-Path $StateFile) {
    $state = Get-Content $StateFile -Raw | ConvertFrom-Json
    Write-Host "State file: $StateFile"
    $state | ConvertTo-Json -Depth 4 | Out-Host
} else {
    Add-Finding 'WARN' "no state file at $StateFile (no L3-09 reset recorded on this DC; check the other DCs)"
    if ($perDc.Count -gt 0) {
        $age = ($now - ($perDc | Sort-Object PwdLastSet | Select-Object -First 1).PwdLastSet).TotalDays
        if ($age -gt 180) { Add-Finding 'WARN' ("krbtgt password is {0:N0} days old: any old ntds.dit copy holds the current key" -f $age) }
    }
}

if ($state -and $state.Reset1) {
    $r1 = [datetime]::Parse($state.Reset1.Utc).ToUniversalTime()
    $wait = if ($state.PSObject.Properties['MinWaitHours'] -and $state.MinWaitHours) { [double]$state.MinWaitHours } else { 10.5 }
    $due = $r1.AddHours($wait)
    $before = [int]$state.Reset1.KvnoBefore
    if (-not $state.Reset2) {
        if ($now -lt $due) {
            Add-Finding 'WARN' ("Reset2 not yet due (due {0:u})" -f $due)
        } elseif ($now -gt $due.AddHours($GraceHours)) {
            Add-Finding 'FAIL' ("Reset2 OVERDUE since {0:u}: the pre-incident krbtgt key is still valid as the previous key (golden tickets forged with it still work)" -f $due)
        } else {
            Add-Finding 'WARN' ("Reset2 due since {0:u}, within the {1} h grace" -f $due, $GraceHours)
        }
        if ($perDc.Count -gt 0 -and $minKvno -lt [int]$state.Reset1.KvnoAfter) {
            Add-Finding 'FAIL' "a DC shows KVNO $minKvno, lower than Reset1 KvnoAfter $($state.Reset1.KvnoAfter)"
        }
    } else {
        if ($perDc.Count -eq 0) {
            Add-Finding 'FAIL' 'Reset2 recorded but no DC could be read to confirm the KVNO'
        } elseif ($minKvno -lt ($before + 2)) {
            Add-Finding 'FAIL' "Reset2 recorded but a DC shows KVNO $minKvno (expected at least $($before + 2))"
        } else {
            Add-Finding 'PASS' ("double reset complete: Reset1 {0}, Reset2 {1}, KVNO {2} on all DCs" -f $state.Reset1.Utc, $state.Reset2.Utc, $maxKvno)
        }
    }
}

# --- 3. replication ---
try {
    $rs = & repadmin.exe /replsummary 2>&1 | Out-String
    Write-Host $rs
    # Lines "  <DC>   <largest delta>   <fails>/<total>  <%%>  <error>": any fails > 0 is a problem.
    $failLines = @($rs -split "`r?`n" | Where-Object { $_ -match '^\s*\S+\s+.*\s(\d+)\s*/\s*\d+\s' -and [int]$Matches[1] -gt 0 })
    if ($failLines.Count -gt 0) { Add-Finding 'FAIL' "repadmin /replsummary reports replication failures: $($failLines -join ' | ')" }
} catch {
    Add-Finding 'WARN' "repadmin not available: $($_.Exception.Message)"
}

# --- result ---
$overall = if ($findings | Where-Object Level -eq 'FAIL') { 'FAIL' } elseif ($findings | Where-Object Level -eq 'WARN') { 'WARN' } else { 'PASS' }
$findings | Format-Table Level, Text -AutoSize -Wrap | Out-Host
Write-Host "RESULT: $overall"

if ($WriteEvent) {
    $src = 'L310Krbtgt'
    if (-not [Diagnostics.EventLog]::SourceExists($src)) { New-EventLog -LogName Application -Source $src }
    $id   = @{ PASS = 310; WARN = 311; FAIL = 312 }[$overall]
    $type = @{ PASS = 'Information'; WARN = 'Warning'; FAIL = 'Error' }[$overall]
    $msg  = "L3-10 krbtgt reset state: $overall. " + (($findings | ForEach-Object { "[$($_.Level)] $($_.Text)" }) -join ' ')
    Write-EventLog -LogName Application -Source $src -EventId $id -EntryType $type -Message $msg
}

switch ($overall) { 'PASS' { exit 0 } 'FAIL' { exit 1 } default { exit 2 } }
