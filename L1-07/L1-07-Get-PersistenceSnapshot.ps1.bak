<#
.SYNOPSIS
    L1-07: list the four common persistence locations of chapter L1-07 on one Windows host - Run/RunOnce keys
    (HKLM and every loaded user hive), Startup folders, services, scheduled tasks, WMI permanent subscriptions -
    as flat rows, and optionally compare with an earlier snapshot (baseline) to show only what changed.

.DESCRIPTION
    One row per entry: Category, Location, Entry, Value (command / path), Signer, Flag.
    Flag is a short, rule-of-thumb hint (user-writable path, interpreter, encoded, unsigned) - it is NOT a verdict.

    This is the "built-in tools" subset of what Sysinternals Autoruns shows. For the full picture use:
      autorunsc64.exe -accepteula -a * -c -h -s -nobanner > C:\Cases\<ticket>\autoruns-<host>.csv
    Do NOT add -v / -vt to autorunsc on a client host without approval: it sends hashes to VirusTotal.

    Read-only. Needs elevation for services' signatures, all tasks and WMI.
    SENSITIVE DATA: user hive paths contain user names; keep the CSV with the case.

.PARAMETER OutCsv
    Write the snapshot to this CSV as well.

.PARAMETER Baseline
    Earlier snapshot CSV. Output becomes only the rows that are new (+) or gone (-).

.EXAMPLE
    # WS01, elevated. Baseline right after the snapshot pre_L107, then after the simulations:
    .\L1-07-Get-PersistenceSnapshot.ps1 -OutCsv C:\Lab\L1-07\persist-baseline.csv | Out-Null
    .\L1-07-Invoke-EndpointSim.ps1 -Technique RunKey,Service,ScheduledTask,ScheduledTaskCim,WmiSubscription
    .\L1-07-Get-PersistenceSnapshot.ps1 -Baseline C:\Lab\L1-07\persist-baseline.csv | Format-Table -AutoSize -Wrap

.NOTES
    Chapter L1-07, sections 2.8 and 4. Windows PowerShell 5.1. Not executed in the writing environment.
#>
[CmdletBinding()]
param(
    [string]$OutCsv,
    [string]$Baseline
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Continue'

$suspicious = '(?i)(powershell|pwsh|cmd(\.exe)?\s+/c|mshta|rundll32|regsvr32|wscript|cscript|certutil|bitsadmin|\\appdata\\|\\temp\\|\\users\\public\\|\\programdata\\[^\\]+\.(exe|dll|ps1|vbs|js|bat)|\s-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/]{16,})'

function Get-Signer([string]$cmd) {
    # extract the first path-looking token and check its Authenticode signature
    if (-not $cmd) { return '-' }
    $exp = [Environment]::ExpandEnvironmentVariables($cmd)
    $m = [regex]::Match($exp, '(?i)"?([a-z]:\\[^"]+?\.(exe|dll|sys))"?')
    if (-not $m.Success) { return '(no path)' }
    $p = $m.Groups[1].Value
    if (-not (Test-Path -LiteralPath $p)) { return '(file missing)' }
    $s = Get-AuthenticodeSignature -FilePath $p -ErrorAction SilentlyContinue
    if (-not $s -or $s.Status -ne 'Valid') { return 'UNSIGNED/' + $(if ($s) { $s.Status } else { 'error' }) }
    return ($s.SignerCertificate.Subject -replace '^CN=([^,]+).*$', '$1')
}

function New-Row($cat, $loc, $entry, $value) {
    $flag = @()
    if ($value -match $suspicious) { $flag += 'interpreter/user-path/encoded' }
    $signer = Get-Signer $value
    if ($signer -like 'UNSIGNED*') { $flag += 'unsigned' }
    [pscustomobject]@{ Category = $cat; Location = $loc; Entry = $entry; Value = $value; Signer = $signer; Flag = ($flag -join ';') }
}

$rows = New-Object System.Collections.ArrayList

# 1. Run keys: HKLM (64/32-bit) and every loaded user hive under HKU
$runPaths = @('Software\Microsoft\Windows\CurrentVersion\Run', 'Software\Microsoft\Windows\CurrentVersion\RunOnce',
              'Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
              'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run')
$hives = @('Registry::HKEY_LOCAL_MACHINE') + @(Get-ChildItem 'Registry::HKEY_USERS' | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' } | ForEach-Object { "Registry::HKEY_USERS\$($_.PSChildName)" })
foreach ($h in $hives) {
    foreach ($rp in $runPaths) {
        $k = "$h\$rp"
        if (-not (Test-Path $k)) { continue }
        $props = Get-ItemProperty -Path $k
        foreach ($p in $props.PSObject.Properties) {
            if ($p.Name -like 'PS*') { continue }
            [void]$rows.Add((New-Row 'RunKey' ($k -replace '^Registry::', '') $p.Name ([string]$p.Value)))
        }
    }
}

# 2. Startup folders (all users + every profile)
$startup = @("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp") +
           @(Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue | ForEach-Object { Join-Path $_.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup' })
foreach ($s in $startup) {
    if (-not (Test-Path $s)) { continue }
    Get-ChildItem -Path $s -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'desktop.ini' } | ForEach-Object {
        [void]$rows.Add((New-Row 'StartupFolder' $s $_.Name $_.FullName))
    }
}

# 3. Services (from the registry ImagePath, which is what Sysmon 13 and 7045 show)
Get-CimInstance -ClassName Win32_Service | ForEach-Object {
    [void]$rows.Add((New-Row 'Service' $_.StartMode $_.Name ([string]$_.PathName)))
}

# 4. Scheduled tasks with their actions
Get-ScheduledTask -ErrorAction SilentlyContinue | ForEach-Object {
    $t = $_
    foreach ($a in @($t.Actions)) {
        $val = if ($a.PSObject.Properties['Execute']) { ('{0} {1}' -f $a.Execute, $a.Arguments).Trim() } else { '(COM handler ' + $a.ClassId + ')' }
        [void]$rows.Add((New-Row 'ScheduledTask' ($t.TaskPath + ' [' + $t.Principal.UserId + ']') $t.TaskName $val))
    }
}

# 5. WMI permanent subscriptions (root\subscription)
foreach ($cls in @('__EventFilter', 'CommandLineEventConsumer', 'ActiveScriptEventConsumer', '__FilterToConsumerBinding')) {
    Get-CimInstance -Namespace root/subscription -ClassName $cls -ErrorAction SilentlyContinue | ForEach-Object {
        $val = switch ($cls) {
            '__EventFilter'             { $_.Query }
            'CommandLineEventConsumer'  { $_.CommandLineTemplate }
            'ActiveScriptEventConsumer' { '[' + $_.ScriptingEngine + '] ' + $_.ScriptFileName + ' ' + ([string]$_.ScriptText).Substring(0, [Math]::Min(80, ([string]$_.ScriptText).Length)) }
            '__FilterToConsumerBinding' { [string]$_.Filter + ' -> ' + [string]$_.Consumer }
        }
        $name = if ($_.PSObject.Properties['Name'] -and $_.Name) { $_.Name } else { '(binding)' }
        $r = New-Row 'WMI' $cls $name ([string]$val)
        if ($cls -ne '__EventFilter') { $r.Flag = (@($r.Flag, 'wmi-permanent') | Where-Object { $_ }) -join ';' }
        [void]$rows.Add($r)
    }
}

if ($OutCsv) { $rows | Export-Csv -Path $OutCsv -NoTypeInformation -Encoding UTF8; Write-Host "Snapshot: $OutCsv ($($rows.Count) rows)" -ForegroundColor Cyan }

if ($Baseline) {
    $old = Import-Csv -Path $Baseline
    function Get-RowKey($r) { '{0}|{1}|{2}|{3}' -f $r.Category, $r.Location, $r.Entry, $r.Value }
    $oldKeys = @{}; foreach ($o in $old) { $oldKeys[(Get-RowKey $o)] = $o }
    $newKeys = @{}; foreach ($n in $rows) { $newKeys[(Get-RowKey $n)] = $n }
    $diff = @()
    foreach ($k in $newKeys.Keys) { if (-not $oldKeys.ContainsKey($k)) { $diff += ($newKeys[$k] | Select-Object @{n='Change';e={'+'}}, *) } }
    foreach ($k in $oldKeys.Keys) { if (-not $newKeys.ContainsKey($k)) { $diff += ($oldKeys[$k] | Select-Object @{n='Change';e={'-'}}, *) } }
    if ($diff.Count -eq 0) { Write-Host 'No change against the baseline.' -ForegroundColor Green }
    $diff | Sort-Object Category, Entry
} else {
    $rows
}
