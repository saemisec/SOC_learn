<#
.SYNOPSIS
    L3-09: phased double reset of the krbtgt account for the SINGLE-DC lab domain corp.internal, with state recording,
    KVNO checks and an enforced wait between the two resets unless an emergency decision is logged.

.DESCRIPTION
    Why twice (L2-06 section 2.10, chapter 2.8): the KDC accepts tickets encrypted with the current krbtgt key and with
    the previous one (password history of 2). After one reset, tickets made with the stolen key are still valid as
    "previous". After the second reset the stolen key is gone.

    Why wait between the two: the wait is NOT what removes the attacker. It protects LEGITIMATE tickets and, in a
    multi-DC domain, gives replication time. If the second reset comes before every DC has the first one, or before
    tickets issued after the first reset have expired, users and services get Kerberos failures. Microsoft's forest
    recovery page asks for 10 hours between the resets (the default maximum user ticket lifetime); CISA CM0050 says
    the wait should exceed the configured maximum ticket lifetime. In a clean room with one DC and no clients the
    business reason disappears; the decision to go faster is a logged trade-off (-Emergency -DecisionId).

    Phases:
      Check   read-only: writable DCs, replication summary, krbtgt KVNO and pwdLastSet, last reset state
      Reset1  first reset; records KVNO and time in C:\ProgramData\L309IR\krbtgt-state.json
      Reset2  second reset; refuses if less than -MinWaitHours since Reset1, unless -Emergency -DecisionId D-xx
      Status  prints the state file and the current KVNO

    Scope: written and reasoned for ONE writable DC. With more than one writable DC it stops unless -AllowMultiDc,
    and even then it only checks KVNO on each DC; it does not force replication. For production use the maintained
    tools: Microsoft's krbtgt reset script (the original New-KrbtgtKeys.ps1 repository was archived in March 2024)
    or the community script Reset-KrbTgt-Password-For-RWDCs-And-RODCs.ps1 (zjorz/Public-AD-Scripts) with its
    simulation modes first. RODC krbtgt_<n> accounts are NOT handled here.

    The password value given here does not matter: Microsoft documents that for krbtgt the system generates a strong
    password independently of the one supplied (forest recovery guide; verify on your build, chapter 10.4).

.EXAMPLE
    # DC01 (restored, clean room, chapter 4), CORP\Administrator, elevated Windows PowerShell 5.1
    .\L3-09-Invoke-KrbtgtReset.ps1 -Phase Check
    .\L3-09-Invoke-KrbtgtReset.ps1 -Phase Reset1 -Incident INC-2027-012
    .\L3-09-Invoke-KrbtgtReset.ps1 -Phase Reset2 -Incident INC-2027-012
    .\L3-09-Invoke-KrbtgtReset.ps1 -Phase Reset2 -Incident INC-2027-012 -Emergency -DecisionId D-10

.NOTES
    Chapter L3-09, sections 2.8, 3.7.3 and 4. Not executed in the writing environment.
    Expected telemetry per reset on DC01: Security 4724 (target krbtgt) -> Wazuh L2-06 102618; two within 10 h -> 103914.
    In the clean room the Wazuh agent is not connected: export the Security log afterwards as evidence.
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][ValidateSet('Check', 'Reset1', 'Reset2', 'Status')][string]$Phase,
    [ValidatePattern('^INC-\d{4}-\d{3}$')][string]$Incident = 'INC-0000-000',
    [double]$MinWaitHours = 10.5,
    [switch]$Emergency,
    [ValidatePattern('^D-\d{2}$')][string]$DecisionId,
    [switch]$AllowMultiDc,
    [string]$StateFile = 'C:\ProgramData\L309IR\krbtgt-state.json'
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory

function Get-Utc { (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss') + 'Z' }
function Get-Krbtgt([string]$Server) {
    $p = @{ Identity = 'krbtgt'; Properties = 'msDS-KeyVersionNumber', 'pwdLastSet', 'whenChanged' }
    if ($Server) { $p.Server = $Server }
    $u = Get-ADUser @p
    [pscustomobject]@{
        Server = $(if ($Server) { $Server } else { $env:COMPUTERNAME })
        KVNO = [int]$u.'msDS-KeyVersionNumber'
        PwdLastSetUtc = [datetime]::FromFileTimeUtc($u.pwdLastSet)
    }
}
function Get-WritableDcs { @(Get-ADDomainController -Filter { IsReadOnly -eq $false } | Select-Object -ExpandProperty HostName) }
function Read-State { if (Test-Path $StateFile) { Get-Content $StateFile -Raw | ConvertFrom-Json } else { $null } }
function Write-State($o) {
    $dir = Split-Path $StateFile
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir | Out-Null }
    $o | ConvertTo-Json -Depth 4 | Set-Content -Path $StateFile -Encoding UTF8
}
function New-RandomSecret {
    $b = New-Object byte[] 48; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
    ConvertTo-SecureString ([Convert]::ToBase64String($b) + 'aZ9!') -AsPlainText -Force
}
function Assert-Scope {
    $dcs = Get-WritableDcs
    if ($dcs.Count -gt 1 -and -not $AllowMultiDc) {
        throw "Refusing: $($dcs.Count) writable DCs ($($dcs -join ', ')). Use the maintained multi-DC script (see help) or -AllowMultiDc after checking replication yourself."
    }
    return $dcs
}
function Invoke-Reset([string]$Label) {
    $dcs = Assert-Scope
    $pre = Get-Krbtgt
    if ($PSCmdlet.ShouldProcess('krbtgt', "$Label password reset")) {
        Set-ADAccountPassword -Identity 'krbtgt' -Reset -NewPassword (New-RandomSecret)
        Start-Sleep -Seconds 3
        $post = Get-Krbtgt
        if ($post.KVNO -le $pre.KVNO) { throw "KVNO did not increase ($($pre.KVNO) -> $($post.KVNO)). Stop and investigate." }
        Write-Host "[$(Get-Utc)] $Label done on $($post.Server): KVNO $($pre.KVNO) -> $($post.KVNO), pwdLastSet $($post.PwdLastSetUtc.ToString('u'))"
        if ($dcs.Count -gt 1) {
            foreach ($dc in $dcs) { $k = Get-Krbtgt -Server $dc; Write-Host ("  {0,-30} KVNO {1}" -f $dc, $k.KVNO) }
            Write-Host '  Every writable DC must show the new KVNO before the next step.'
        }
        return [pscustomobject]@{ Utc = (Get-Utc); KvnoBefore = $pre.KVNO; KvnoAfter = $post.KVNO; By = "$env:USERDOMAIN\$env:USERNAME" }
    }
}

switch ($Phase) {

'Check' {
    $dcs = Get-WritableDcs
    Write-Host "Writable DCs : $($dcs -join ', ')"
    $k = Get-Krbtgt
    Write-Host "krbtgt       : KVNO $($k.KVNO), pwdLastSet $($k.PwdLastSetUtc.ToString('u'))"
    $age = ((Get-Date).ToUniversalTime() - $k.PwdLastSetUtc).TotalDays
    Write-Host ("krbtgt age   : {0:N0} days{1}" -f $age, $(if ($age -gt 180) { '  (never or rarely rotated: assume any old ntds.dit copy contains the current key)' } else { '' }))
    Write-Host 'Replication  :'
    & repadmin.exe /replsummary | Out-Host
    $s = Read-State
    if ($s) { Write-Host "State file   : $StateFile"; $s | Format-List | Out-Host }
    Write-Host 'Kerberos policy: confirm "Maximum lifetime for user ticket" in the Default Domain Policy (default 10 h) before choosing -MinWaitHours.'
}

'Reset1' {
    $s = Read-State
    if ($s -and $s.Reset1 -and -not $s.Reset2) { throw "Reset1 already done at $($s.Reset1.Utc) and Reset2 is pending. Run -Phase Reset2 or delete the state file deliberately." }
    $r = Invoke-Reset 'Reset 1 of 2'
    if ($r) {
        Write-State ([pscustomobject]@{ Incident = $Incident; Reset1 = $r; Reset2 = $null; MinWaitHours = $MinWaitHours })
        $due = ([datetime]$r.Utc).AddHours($MinWaitHours)
        Write-Host ("Second reset not before {0:yyyy-MM-ddTHH:mm}Z (MinWaitHours {1}). Log the decision and the time in the decision log." -f $due, $MinWaitHours)
    }
}

'Reset2' {
    $s = Read-State
    if (-not $s -or -not $s.Reset1) { throw 'No Reset1 recorded. Run -Phase Reset1 first.' }
    if ($s.Reset2) { throw "Reset2 already done at $($s.Reset2.Utc)." }
    $elapsed = ((Get-Date).ToUniversalTime() - ([datetime]::Parse($s.Reset1.Utc).ToUniversalTime())).TotalHours
    if ($elapsed -lt $MinWaitHours) {
        if (-not ($Emergency -and $DecisionId)) {
            throw ("Only {0:N1} h since Reset1 (minimum {1} h). For a deliberate early second reset use -Emergency -DecisionId D-xx." -f $elapsed, $MinWaitHours)
        }
        Write-Warning ("EMERGENCY second reset after {0:N1} h, decision {1}. Every TGT issued before Reset1 AND after it becomes invalid now; expect re-logons and service errors on connected machines." -f $elapsed, $DecisionId)
    }
    $r = Invoke-Reset 'Reset 2 of 2'
    if ($r) {
        $s.Reset2 = $r
        if ($Emergency) { $s | Add-Member -NotePropertyName EmergencyDecision -NotePropertyValue $DecisionId -Force }
        Write-State $s
        Write-Host 'Double reset complete. From now on 4768/4769 failures with status 0x1F from old hosts mean stale or forged tickets (L2-06 102613).'
    }
}

'Status' {
    $s = Read-State
    if ($s) { $s | ConvertTo-Json -Depth 4 } else { Write-Host 'No state file.' }
    Get-Krbtgt | Format-List
}
}
