<#
.SYNOPSIS
    BASE-04 : Scripting for analysts - live triage collector for one Windows host.
    Collects volatile and near-volatile state (processes, network, services, tasks, autoruns,
    local admins, sessions, DNS cache, recent key events) into CSV/JSON, then hashes and zips it.

.DESCRIPTION
    Read-only on the system: it only reads, and writes to -OutputPath. It does NOT kill, block,
    delete or "fix" anything. Containment is a separate, deliberate decision.

    What running it changes (say this in your report): it starts powershell.exe (Sysmon 1 / 4688),
    PowerShell script block logging records the script (4104, if enabled), it touches the files it
    hashes (no write), and it creates the output folder. Run it from a trusted path (USB or a read-only
    share), not from a folder the attacker can write to.

    Order: most volatile first (processes, network) and the event logs last.
    Compatible with Windows PowerShell 5.1 (built into Windows 10/11, Server 2016+) and PowerShell 7.x.
    Run elevated; without admin the Security log, some command lines and some owners are missing.

    SENSITIVE DATA: output contains usernames, command lines (which can hold passwords), DNS history and
    internal IPs. Keep the zip in the case folder, hash it (the script writes the SHA-256 next to it),
    and log who received it (chain of custody).

.PARAMETER OutputPath
    Root folder for the collection. A subfolder <COMPUTER>_<yyyyMMddTHHmmssZ> is created inside.
.PARAMETER Hours
    How far back to read event logs. Default 24.
.PARAMETER MaxEvents
    Upper limit per event query, so a noisy log cannot fill the disk. Default 5000.
.PARAMETER HashExecutables
    Also compute SHA-256 of every running executable (slower; reads each file once).
.PARAMETER NoZip
    Leave the folder unzipped.

.EXAMPLE
    # WS01, elevated Windows PowerShell 5.1, collector copied to E:\ir (USB)
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File E:\ir\BASE-04-Invoke-TriageCollector.ps1 -OutputPath E:\ir\out -Hours 24 -HashExecutables
.EXAMPLE
    # remote, from an admin workstation over WinRM (WinRM must be enabled on the target)
    Invoke-Command -ComputerName WS01 -FilePath .\BASE-04-Invoke-TriageCollector.ps1 -ArgumentList 'C:\IR\out', 24
#>
[CmdletBinding()]
param(
    [string]$OutputPath = 'C:\IR\triage',
    [int]$Hours = 24,
    [int]$MaxEvents = 5000,
    [switch]$HashExecutables,
    [switch]$NoZip
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Continue'   # one failed section must not stop the collection

# $IsWindows does not exist in 5.1 (and StrictMode would throw on it), so ask .NET instead
if ([System.Environment]::OSVersion.Platform -ne 'Win32NT') {
    Write-Error 'This collector runs on Windows only (CIM, event logs, NetTCPIP cmdlets).'
    exit 1
}

$start  = (Get-Date).ToUniversalTime()
$stamp  = $start.ToString('yyyyMMddTHHmmssZ')
$outDir = Join-Path $OutputPath ("{0}_{1}" -f $env:COMPUTERNAME, $stamp)
New-Item -ItemType Directory -Path $outDir -Force | Out-Null
$log = Join-Path $outDir 'collector.log'

function Write-Log([string]$msg) {
    $line = "{0}  {1}" -f (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ'), $msg
    Add-Content -Path $log -Value $line -Encoding UTF8
    Write-Host $line
}

function Save-Data {
    <# Save objects as CSV (for Excel/pandas) and record the count. Explicit UTF8: 5.1 defaults to ASCII. #>
    param([string]$Name, [object[]]$Data)
    $file = Join-Path $outDir "$Name.csv"
    if ($Data -and $Data.Count) {
        $Data | Export-Csv -Path $file -NoTypeInformation -Encoding UTF8
    } else {
        Set-Content -Path $file -Value '"no data"' -Encoding UTF8
    }
    Write-Log ("{0,-22} {1,6} rows" -f $Name, @($Data).Count)
}

function Invoke-Section([string]$Name, [scriptblock]$Block) {
    try { Save-Data -Name $Name -Data @(& $Block) }
    catch { Write-Log "$Name FAILED: $($_.Exception.Message)" }
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator)
Write-Log "BASE-04 triage collector start. Host=$env:COMPUTERNAME User=$env:USERDOMAIN\$env:USERNAME Admin=$isAdmin PS=$($PSVersionTable.PSVersion)"
if (-not $isAdmin) { Write-Log 'WARNING: not elevated. Security log and some process details will be missing.' }

# ---------------------------------------------------------------- 1. system context
Invoke-Section '00_system' {
    $os = Get-CimInstance Win32_OperatingSystem
    $cs = Get-CimInstance Win32_ComputerSystem
    [pscustomobject]@{
        Computer       = $env:COMPUTERNAME
        Domain         = $cs.Domain
        OS             = $os.Caption
        Build          = $os.BuildNumber
        InstallDateUtc = $os.InstallDate.ToUniversalTime().ToString('o')
        LastBootUtc    = $os.LastBootUpTime.ToUniversalTime().ToString('o')
        TimeZone       = (Get-TimeZone).Id
        CollectedUtc   = $start.ToString('o')
        CollectorPS    = $PSVersionTable.PSVersion.ToString()
    }
}

# ---------------------------------------------------------------- 2. processes (most volatile)
$procs = @(Get-CimInstance Win32_Process)
$byPid = @{}
foreach ($p in $procs) { $byPid[[int]$p.ProcessId] = $p }
Invoke-Section '01_processes' {
    foreach ($p in $procs) {
        $owner = '-'
        try {
            $o = Invoke-CimMethod -InputObject $p -MethodName GetOwner -ErrorAction Stop
            if ($o.User) { $owner = "$($o.Domain)\$($o.User)" }
        } catch { }
        $parent = $byPid[[int]$p.ParentProcessId]
        [pscustomobject]@{
            ProcessId       = $p.ProcessId
            Name            = $p.Name
            ParentProcessId = $p.ParentProcessId
            # PIDs are reused: a parent "found" by PID may be a newer process. Compare creation times.
            ParentName      = if ($parent -and $parent.CreationDate -le $p.CreationDate) { $parent.Name } else { '<exited or PID reused>' }
            CreatedUtc      = if ($p.CreationDate) { $p.CreationDate.ToUniversalTime().ToString('o') } else { '-' }
            Owner           = $owner
            ExecutablePath  = $p.ExecutablePath
            CommandLine     = $p.CommandLine
        }
    }
}

if ($HashExecutables) {
    Invoke-Section '02_process_hashes' {
        $procs | Where-Object { $_.ExecutablePath } | Select-Object -ExpandProperty ExecutablePath -Unique |
            ForEach-Object {
                $h = Get-FileHash -Algorithm SHA256 -Path $_ -ErrorAction SilentlyContinue
                $sig = Get-AuthenticodeSignature -FilePath $_ -ErrorAction SilentlyContinue
                [pscustomobject]@{
                    Path      = $_
                    SHA256    = if ($h) { $h.Hash } else { '-' }
                    Signature = if ($sig) { $sig.Status } else { '-' }
                    Signer    = if ($sig -and $sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { '-' }
                }
            }
    }
}

# ---------------------------------------------------------------- 3. network
Invoke-Section '03_tcp' {
    Get-NetTCPConnection | ForEach-Object {
        $p = $byPid[[int]$_.OwningProcess]
        [pscustomobject]@{
            State = $_.State; LocalAddress = $_.LocalAddress; LocalPort = $_.LocalPort
            RemoteAddress = $_.RemoteAddress; RemotePort = $_.RemotePort
            OwningProcess = $_.OwningProcess; ProcessName = if ($p) { $p.Name } else { '-' }
            CreationTimeUtc = if ($_.CreationTime) { $_.CreationTime.ToUniversalTime().ToString('o') } else { '-' }
        }
    }
}
Invoke-Section '04_udp' {
    Get-NetUDPEndpoint | ForEach-Object {
        $p = $byPid[[int]$_.OwningProcess]
        [pscustomobject]@{ LocalAddress = $_.LocalAddress; LocalPort = $_.LocalPort; OwningProcess = $_.OwningProcess
                           ProcessName = if ($p) { $p.Name } else { '-' } }
    }
}
Invoke-Section '05_dns_cache' {
    Get-DnsClientCache | Select-Object Entry, Name, Type, Status, TimeToLive, Data
}

# ---------------------------------------------------------------- 4. sessions and accounts
Invoke-Section '06_sessions' {
    # quser exists on Pro/Enterprise/Server; it writes text, so parse it with a regex
    $raw = & quser.exe 2>$null
    foreach ($line in ($raw | Select-Object -Skip 1)) {
        if ($line -match '^\s*>?(?<user>\S+)\s+(?<session>\S+)?\s+(?<id>\d+)\s+(?<state>\S+)\s+(?<idle>\S+)\s+(?<logon>.+)$') {
            [pscustomobject]@{ User = $Matches.user; Session = $Matches.session; Id = $Matches.id
                               State = $Matches.state; Idle = $Matches.idle; LogonTime = $Matches.logon.Trim() }
        }
    }
}
Invoke-Section '07_local_admins' {
    try {
        Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop |
            Select-Object Name, ObjectClass, PrincipalSource, @{ n = 'SID'; e = { $_.SID.Value } }
    } catch {
        # Known issue: Get-LocalGroupMember fails when the group has an orphaned SID. Fall back to ADSI.
        $grp = [ADSI]"WinNT://$env:COMPUTERNAME/Administrators,group"
        $grp.Invoke('Members') | ForEach-Object {
            [pscustomobject]@{ Name = $_.GetType().InvokeMember('AdsPath', 'GetProperty', $null, $_, $null)
                               ObjectClass = $_.GetType().InvokeMember('Class', 'GetProperty', $null, $_, $null)
                               PrincipalSource = 'ADSI fallback'; SID = '-' }
        }
    }
}

# ---------------------------------------------------------------- 5. persistence locations
Invoke-Section '08_services' {
    Get-CimInstance Win32_Service |
        Select-Object Name, DisplayName, State, StartMode, StartName, ProcessId, PathName
}
Invoke-Section '09_scheduled_tasks' {
    Get-ScheduledTask | ForEach-Object {
        $t = $_
        foreach ($a in @($t.Actions)) {
            [pscustomobject]@{
                TaskPath  = $t.TaskPath; TaskName = $t.TaskName; State = $t.State
                RunAs     = $t.Principal.UserId; RunLevel = $t.Principal.RunLevel
                Execute   = if ($a.PSObject.Properties['Execute']) { $a.Execute } else { $a.CimClass.CimClassName }
                Arguments = if ($a.PSObject.Properties['Arguments']) { $a.Arguments } else { '-' }
                Author    = $t.Author
                Date      = $t.Date
            }
        }
    }
}
Invoke-Section '10_run_keys' {
    $keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
            'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
            'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
    # HKCU is the user running the collector. For other users, load their NTUSER.DAT offline (DFIR chapter).
    foreach ($k in $keys) {
        if (-not (Test-Path $k)) { continue }
        $item = Get-ItemProperty -Path $k
        foreach ($prop in $item.PSObject.Properties) {
            if ($prop.Name -like 'PS*') { continue }
            [pscustomobject]@{ Key = $k; Name = $prop.Name; Value = [string]$prop.Value }
        }
    }
}

# ---------------------------------------------------------------- 6. event logs (least volatile)
function Get-EventRows {
    param([hashtable]$Filter)
    $Filter['StartTime'] = (Get-Date).AddHours(-$Hours)
    try {
        Get-WinEvent -FilterHashtable $Filter -MaxEvents $MaxEvents -ErrorAction Stop | ForEach-Object {
            $x = [xml]$_.ToXml()
            $data = @{}
            foreach ($d in @($x.Event.EventData.Data)) { if ($d -and $d.Name) { $data[$d.Name] = [string]$d.'#text' } }
            [pscustomobject]@{
                TimeCreatedUtc = $_.TimeCreated.ToUniversalTime().ToString('o')
                Id             = $_.Id
                RecordId       = $_.RecordId
                Provider       = $_.ProviderName
                EventData      = ($data.GetEnumerator() | Sort-Object Name | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join ' | '
            }
        }
    } catch [System.Exception] {
        # "No events were found that match the specified selection criteria." is not an error for us
        if ($_.Exception.Message -notmatch 'No events were found') { throw }
    }
}
Invoke-Section '20_security_logons' { Get-EventRows @{ LogName = 'Security'; Id = 4624, 4625, 4648, 4672 } }
Invoke-Section '21_security_changes' { Get-EventRows @{ LogName = 'Security'; Id = 4688, 4697, 4698, 4720, 4732, 4738, 1102 } }
Invoke-Section '22_system_services' { Get-EventRows @{ LogName = 'System'; Id = 7045, 7040, 104 } }
Invoke-Section '23_powershell_4104' { Get-EventRows @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104 } }
if (Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational' -ErrorAction SilentlyContinue) {
    Invoke-Section '24_sysmon_1_3_11' { Get-EventRows @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 1, 3, 11 } }
} else {
    Write-Log 'Sysmon log not present (see BASE-01 for the Sysmon install).'
}

# ---------------------------------------------------------------- 7. integrity: hash every output, then zip
$manifest = Get-ChildItem -Path $outDir -File | Where-Object Name -ne 'manifest.csv' | ForEach-Object {
    [pscustomobject]@{ File = $_.Name; Bytes = $_.Length; SHA256 = (Get-FileHash -Algorithm SHA256 -Path $_.FullName).Hash }
}
$manifest | Export-Csv -Path (Join-Path $outDir 'manifest.csv') -NoTypeInformation -Encoding UTF8
Write-Log ("Collection done in {0:n0} s." -f ((Get-Date).ToUniversalTime() - $start).TotalSeconds)

if (-not $NoZip) {
    $zip = "$outDir.zip"
    Compress-Archive -Path (Join-Path $outDir '*') -DestinationPath $zip -Force
    $zh = (Get-FileHash -Algorithm SHA256 -Path $zip).Hash
    Set-Content -Path "$zip.sha256" -Value "$zh  $(Split-Path $zip -Leaf)" -Encoding ASCII
    Write-Host "ZIP: $zip"
    Write-Host "SHA256: $zh   (record this in the case notes / chain of custody)"
}
