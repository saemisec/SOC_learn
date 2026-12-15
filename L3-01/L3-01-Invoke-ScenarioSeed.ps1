<#
.SYNOPSIS
    L3-01 scenario (chapter section 4): leave the *traces* of a safe subset of behaviours from a public intrusion
    report in the lab, so the IOC-free hunts H-2027-004..008 have something to find.

.DESCRIPTION
    !!! ISOLATED LAB ONLY (corp.internal, chapter L1-03). Refuses to run anywhere else. !!!

    What it does (all with built-in Windows tools, no attack tooling, no payload):
      Target    WS02, CORP\it.admin, elevated   temporarily enables the firewall groups
                                               "Windows Management Instrumentation (WMI)" and
                                               "Remote Scheduled Tasks Management" (records which rules it changed)
      Operator  WS01, CORP\it.admin, elevated   1) six discovery commands with human-like pauses
                                               2) one remote process over WMI (CimSession, DCOM) on the target:
                                                  cmd.exe /Q /c hostname 1> \\127.0.0.1\ADMIN$\__<epoch>.<nn> 2>&1
                                               3) one remote scheduled task with schtasks /s: random 8-letter name,
                                                  cmd.exe /C whoami /all > C:\Windows\Temp\<name>.tmp 2>&1, run as
                                                  SYSTEM, started, deleted about 11 s after creation
      Domain    DC01, CORP\t0.admin            net user <svc-like name> * /add /dom (password typed interactively)
                                               and net group "Domain Admins" <name> /add /dom
      Decoy     WS01, CORP\it.admin            normal troubleshooting for ticket T-2081 (4 commands)
      Reveal    any                            print what was done on this host, with exact times
      Remove    any                            undo what this host recorded (see below)

    The command-line *shapes* in Operator imitate what public detection write-ups describe for wmiexec/atexec;
    Impacket itself is not used and not needed. Deliberately NOT simulated: LSASS dump, ntds.dit copy, malware,
    real SSH tunnel, RMM install (chapter section 4.2).

    State: C:\ProgramData\L301Seed\scenario.json (Administrators and SYSTEM only).
    Remove on WS02 restores only the firewall rules Target enabled, and deletes only output files of the exact
    seed shape (C:\Windows\__<10 digits>.<1-2 digits> and C:\Windows\Temp\<8 letters>.tmp holding whoami /all
    output) created after Part Target ran; it records what it deleted before deleting.
    Remove on DC01 deletes only the accounts Part Domain recorded. Snapshot first.

.EXAMPLE
    # WS02, elevated
    .\L3-01-Invoke-ScenarioSeed.ps1 -Part Target
    # WS01, elevated
    .\L3-01-Invoke-ScenarioSeed.ps1 -Part Operator -Target WS02
    # DC01, CORP\t0.admin
    .\L3-01-Invoke-ScenarioSeed.ps1 -Part Domain
    .\L3-01-Invoke-ScenarioSeed.ps1 -Part Domain -AccountName svc_sqlbkp.tmp     # detection re-test
    # WS01, next day
    .\L3-01-Invoke-ScenarioSeed.ps1 -Part Decoy
    # after the hunt, on WS01, WS02 and DC01
    .\L3-01-Invoke-ScenarioSeed.ps1 -Part Reveal
    .\L3-01-Invoke-ScenarioSeed.ps1 -Part Remove

.NOTES
    Chapter L3-01, section 4.3 step 4. Windows PowerShell 5.1. Not executed in the writing environment.
    -Fast shortens all pauses (for detection re-tests; the 10-minute discovery burst still fits).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Target', 'Operator', 'Domain', 'Decoy', 'Reveal', 'Remove')][string]$Part,
    [ValidateSet('WS01', 'WS02')][string]$Target = 'WS02',
    [ValidatePattern('^(svc|sa|bkp)_[a-z0-9._-]{3,15}$')][string]$AccountName = 'svc_veeam.bkp',
    [ValidateRange(0, 30)][int]$GapMinutes = 12,
    [switch]$Fast
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$Domain   = 'corp.internal'
$StateDir = 'C:\ProgramData\L301Seed'
$State    = Join-Path $StateDir 'scenario.json'
$FwGroups = @('Windows Management Instrumentation (WMI)', 'Remote Scheduled Tasks Management')

function Assert-Lab([string[]]$ExpectedHosts) {
    $cs = Get-CimInstance Win32_ComputerSystem
    if ($cs.Domain -ne $Domain) { throw "Refusing: this host is in '$($cs.Domain)', not $Domain. LAB ONLY." }
    if ($ExpectedHosts -and $ExpectedHosts -notcontains $env:COMPUTERNAME) {
        throw "Refusing: this part runs on $($ExpectedHosts -join '/'), this is $env:COMPUTERNAME."
    }
}

function Assert-Elevated {
    $p = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run elevated.' }
}

function Get-Utc { (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss') + 'Z' }

function Add-State($obj) {
    if (-not (Test-Path $StateDir)) {
        New-Item -ItemType Directory -Path $StateDir | Out-Null
        & icacls.exe $StateDir /inheritance:r /grant:r 'BUILTIN\Administrators:(OI)(CI)F' 'NT AUTHORITY\SYSTEM:(OI)(CI)F' | Out-Null
    }
    $all = @(Get-State)
    $all += $obj
    ConvertTo-Json -InputObject @($all) -Depth 5 | Set-Content -Path $State -Encoding UTF8
}

function Get-State {
    if (-not (Test-Path $State)) { return @() }
    return @(Get-Content $State -Raw | ConvertFrom-Json)
}

function Wait-Human([int]$Min, [int]$Max) {
    if ($Fast) { Start-Sleep -Seconds 3; return }
    Start-Sleep -Seconds (Get-Random -Minimum $Min -Maximum ($Max + 1))
}

function Invoke-Logged([string]$Exe, [string[]]$Arguments) {
    $t = Get-Utc
    Write-Host "[$t] $Exe $($Arguments -join ' ')"
    try { & $Exe @Arguments 2>&1 | Out-Null } catch { Write-Host "  (ignored: $($_.Exception.Message))" }
    return [pscustomobject]@{ Utc = $t; Command = "$Exe $($Arguments -join ' ')"; Exit = $LASTEXITCODE }
}

switch ($Part) {

    'Target' {
        Assert-Lab @('WS02', 'WS01'); Assert-Elevated
        $changed = @()
        foreach ($g in $FwGroups) {
            foreach ($r in @(Get-NetFirewallRule -DisplayGroup $g -Direction Inbound -ErrorAction SilentlyContinue)) {
                if ($r.Enabled -eq 'False') { $changed += $r.Name }
            }
            Enable-NetFirewallRule -DisplayGroup $g
        }
        Add-State ([pscustomobject]@{ Part = 'Target'; Host = $env:COMPUTERNAME; Utc = (Get-Utc); FirewallRulesEnabled = $changed })
        Write-Host "Enabled inbound groups: $($FwGroups -join ', ') ($($changed.Count) rules changed). Part Remove restores them."
    }

    'Operator' {
        Assert-Lab @('WS01', 'WS02'); Assert-Elevated
        if ($Target -eq $env:COMPUTERNAME) { throw 'Target must be the other workstation.' }
        $fqdn = "$Target.$Domain"
        $ip = (Resolve-DnsName -Name $fqdn -Type A -DnsOnly | Where-Object { $_.Type -eq 'A' } | Select-Object -First 1).IPAddress
        if ($ip -notmatch '^10\.10\.10\.\d{1,3}$') { throw "Refusing: $fqdn resolves to '$ip', not the lab LAN." }
        $log = @()

        # 1) discovery burst, same tools and order as the report's discovery phase
        $log += Invoke-Logged 'systeminfo.exe' @();                              Wait-Human 20 40
        $log += Invoke-Logged 'nltest.exe' @("/dclist:$Domain");                 Wait-Human 15 30
        $log += Invoke-Logged 'whoami.exe' @('/groups');                         Wait-Human 20 35
        $log += Invoke-Logged 'nltest.exe' @('/domain_trusts');                  Wait-Human 35 55
        $log += Invoke-Logged 'net.exe' @('group', 'domain admins', '/dom');     Wait-Human 70 100
        $log += Invoke-Logged 'quser.exe' @('/server:DC01')

        if (-not $Fast -and $GapMinutes -gt 0) {
            Write-Host "Pausing $GapMinutes min before remote execution (report: discovery, then lateral movement)."
            Start-Sleep -Seconds ($GapMinutes * 60)
        }

        # 2) remote process over WMI (DCOM). Output goes to the target's own ADMIN$ share, named after the epoch.
        $opt = New-CimSessionOption -Protocol Dcom
        $cim = New-CimSession -ComputerName $Target -SessionOption $opt
        try {
            $epoch = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()   # Get-Date -UFormat %s is local-time based in 5.1
            $outName = '__{0}.{1:D2}' -f $epoch, (Get-Random -Minimum 0 -Maximum 100)
            $cmd = "cmd.exe /Q /c hostname 1> \\127.0.0.1\ADMIN`$\$outName 2>&1"
            $t = Get-Utc
            $r = Invoke-CimMethod -CimSession $cim -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = $cmd }
            Write-Host "[$t] WMI on ${Target}: $cmd  (ReturnValue $($r.ReturnValue), PID $($r.ProcessId))"
            $log += [pscustomobject]@{ Utc = $t; Command = "WMI Win32_Process.Create on $Target : $cmd"; Exit = $r.ReturnValue; OutputFile = "C:\Windows\$outName" }
        } finally { Remove-CimSession $cim }

        Wait-Human 180 220

        # 3) remote scheduled task, created, started and deleted within seconds
        $chars = [char[]]'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ'
        $tn = -join (1..8 | ForEach-Object { $chars[(Get-Random -Maximum $chars.Length)] })
        $tr = "cmd.exe /C whoami /all > C:\Windows\Temp\$tn.tmp 2>&1"
        $st = (Get-Date).AddHours(1).ToString('HH:mm')
        $log += Invoke-Logged 'schtasks.exe' @('/create', '/s', $Target, '/tn', "\$tn", '/tr', $tr, '/sc', 'once', '/st', $st, '/ru', 'SYSTEM', '/f')
        Start-Sleep -Seconds 1
        $log += Invoke-Logged 'schtasks.exe' @('/run', '/s', $Target, '/tn', "\$tn")
        Start-Sleep -Seconds 10
        $log += Invoke-Logged 'schtasks.exe' @('/delete', '/s', $Target, '/tn', "\$tn", '/f')

        Add-State ([pscustomobject]@{
            Part = 'Operator'; Host = $env:COMPUTERNAME; Target = $Target; User = "$env:USERDOMAIN\$env:USERNAME"
            TaskName = "\$tn"; TaskOutput = "C:\Windows\Temp\$tn.tmp"; Steps = $log
            Attack = 'T1082, T1482, T1033, T1069.002, T1047, T1053.005, T1021 (ATT&CK v20.1)'
        })
        Write-Host "Done. Output files stay on $Target until Part Remove runs there."
    }

    'Domain' {
        Assert-Lab @('DC01')
        Import-Module ActiveDirectory
        if (Get-ADUser -Filter "SamAccountName -eq '$AccountName'" -ErrorAction SilentlyContinue) { throw "$AccountName already exists." }
        Write-Host 'net.exe will ask for a password twice (it is not put on the command line). Use a lab-only password.'
        $t1 = Get-Utc
        & net.exe user $AccountName * /add /dom
        if ($LASTEXITCODE -ne 0) { throw "net user failed ($LASTEXITCODE)" }
        Start-Sleep -Seconds ($(if ($Fast) { 3 } else { 25 }))
        $t2 = Get-Utc
        & net.exe group 'Domain Admins' $AccountName /add /dom
        if ($LASTEXITCODE -ne 0) { throw "net group failed ($LASTEXITCODE)" }
        Add-State ([pscustomobject]@{
            Part = 'Domain'; Host = $env:COMPUTERNAME; Account = $AccountName
            Steps = @(
                [pscustomobject]@{ Utc = $t1; Command = "net user $AccountName * /add /dom" },
                [pscustomobject]@{ Utc = $t2; Command = "net group ""Domain Admins"" $AccountName /add /dom" })
            Attack = 'T1136.002, T1098.007 (ATT&CK v20.1)'
        })
        Write-Host "Created $AccountName and added it to Domain Admins. This is a live Tier 0 account: run Part Remove after the hunt."
    }

    'Decoy' {
        Assert-Lab @('WS01')
        $log = @()
        $log += Invoke-Logged 'nltest.exe' @("/dsgetdc:$Domain");          Wait-Human 30 45
        $log += Invoke-Logged 'whoami.exe' @('/groups');                   Wait-Human 80 100
        $log += Invoke-Logged 'net.exe' @('user', 'm.ahmadi', '/dom');     Wait-Human 45 60
        $log += Invoke-Logged 'quser.exe' @()
        Add-State ([pscustomobject]@{ Part = 'Decoy'; Host = $env:COMPUTERNAME; Ticket = 'T-2081'; Steps = $log; Note = 'benign: GPO not applied for m.ahmadi' })
    }

    'Reveal' {
        $s = Get-State
        if (-not $s) { Write-Host "Nothing recorded on $env:COMPUTERNAME."; break }
        ConvertTo-Json -InputObject @($s) -Depth 5
    }

    'Remove' {
        Assert-Lab $null; Assert-Elevated
        $s = Get-State
        foreach ($e in $s) {
            switch ($e.Part) {
                'Target' {
                    foreach ($n in @($e.FirewallRulesEnabled)) { if ($n) { Disable-NetFirewallRule -Name $n } }
                    $since = [datetime]::Parse($e.Utc).ToUniversalTime()
                    $files = @()
                    $files += Get-ChildItem 'C:\Windows' -File -Filter '__*' -ErrorAction SilentlyContinue |
                        Where-Object { $_.Name -match '^__\d{10}\.\d{1,2}$' -and $_.CreationTimeUtc -ge $since }
                    $files += Get-ChildItem 'C:\Windows\Temp' -File -Filter '*.tmp' -ErrorAction SilentlyContinue |
                        Where-Object { $_.Name -cmatch '^[A-Za-z]{8}\.tmp$' -and $_.CreationTimeUtc -ge $since -and
                                       (Select-String -Path $_.FullName -Pattern 'USER INFORMATION' -SimpleMatch -Quiet -Encoding Default) }
                    if ($files) {
                        Add-State ([pscustomobject]@{ Part = 'RemoveLog'; Host = $env:COMPUTERNAME; Utc = (Get-Utc); Deleted = @($files.FullName) })
                        $files | Remove-Item -Force
                    }
                    Write-Host "Firewall rules restored; $($files.Count) seed output file(s) deleted."
                }
                'Domain' {
                    Import-Module ActiveDirectory
                    $u = Get-ADUser -Filter "SamAccountName -eq '$($e.Account)'" -ErrorAction SilentlyContinue
                    if ($u) { Remove-ADUser -Identity $u -Confirm:$false; Write-Host "Deleted account $($e.Account)." }
                }
                'Operator' {
                    # the task deletes itself; make sure it is gone on the target
                    & schtasks.exe /query /s $e.Target /tn $e.TaskName 2>$null | Out-Null
                    if ($LASTEXITCODE -eq 0) { & schtasks.exe /delete /s $e.Target /tn $e.TaskName /f | Out-Host }
                    Write-Host "Run Part Remove on $($e.Target) too (output files, firewall)."
                }
            }
        }
        if (Test-Path $StateDir) {
            Copy-Item $State "$env:TEMP\L301-scenario-$env:COMPUTERNAME.json" -ErrorAction SilentlyContinue
            Remove-Item -LiteralPath $StateDir -Recurse -Force
            Write-Host "State removed; a copy for the hunt record is at $env:TEMP\L301-scenario-$env:COMPUTERNAME.json"
        }
    }
}
