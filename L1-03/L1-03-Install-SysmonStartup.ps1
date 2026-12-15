<#
.SYNOPSIS
    L1-03: computer startup script (runs as SYSTEM from GPO L1-03-Sysmon-Deploy).
    Installs Sysmon if missing, updates the config if it changed, otherwise does nothing.

.DESCRIPTION
    Source: the folder this script runs from (\\DC01.corp.internal\Deploy$\Sysmon).
    1. Reads manifest.sha256 and checks the SHA256 of Sysmon64.exe and sysmonconfig.xml on the share.
       Any mismatch -> FAIL, no change on the host.
    2. Stops if the built-in Windows Sysmon feature is enabled (cannot coexist with standalone Sysmon).
    3. Not installed -> copies the two files to a local staging folder and runs
         Sysmon64.exe -accepteula -i sysmonconfig.xml
       Installed and config hash differs from the local marker -> Sysmon64.exe -c sysmonconfig.xml
       Installed and same config -> nothing.
       A newer Sysmon64.exe on the share is only REPORTED, not installed: an automatic uninstall and
       reinstall that fails leaves the host without Sysmon. Upgrade the binary as a planned change.
    4. Verifies that the Sysmon64 service is running, writes the local marker, and writes an
       Application event: source L103SysmonDeploy, ID 100 (OK) or 101 (FAIL). The Wazuh agent already
       collects the Application channel, so the result is visible in the SIEM.

    Local files : C:\ProgramData\L1-03\Sysmon\ (staging copy, marker config.sha256, deploy.log)

.NOTES
    Chapter L1-03. Windows PowerShell 5.1. Must run elevated (SYSTEM at startup).
    Manual test on a host:  powershell.exe -NoProfile -ExecutionPolicy Bypass -File \\DC01.corp.internal\Deploy$\Sysmon\L1-03-Install-SysmonStartup.ps1
#>
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$Src      = $PSScriptRoot
$Local    = 'C:\ProgramData\L1-03\Sysmon'
$Marker   = Join-Path $Local 'config.sha256'
$Log      = Join-Path $Local 'deploy.log'
$Source   = 'L103SysmonDeploy'
$hostName = $env:COMPUTERNAME

New-Item -ItemType Directory -Force -Path $Local | Out-Null

function Write-Log([string]$msg) {
    $line = '{0} {1}' -f (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'), $msg
    Add-Content -Path $Log -Value $line
}

function Write-Result([int]$id, [string]$msg) {
    $type = if ($id -eq 100) { 'INFORMATION' } else { 'ERROR' }
    $text = "L1-03 Sysmon deploy on ${hostName}: $msg"
    Write-Log $text
    # eventcreate accepts IDs 1-1000 and registers the source on first use
    & eventcreate.exe /T $type /ID $id /L APPLICATION /SO $Source /D $text | Out-Null
}

try {
    # --- 1. share and manifest
    $manifestPath = Join-Path $Src 'manifest.sha256'
    if (-not (Test-Path $manifestPath)) { Write-Result 101 "FAIL: manifest.sha256 not found in $Src"; exit 1 }
    $manifest = @{}
    foreach ($line in Get-Content $manifestPath) {
        if ($line -match '^([0-9A-Fa-f]{64})\s+(\S+)$') { $manifest[$Matches[2]] = $Matches[1].ToUpper() }
    }
    foreach ($f in 'Sysmon64.exe', 'sysmonconfig.xml') {
        $p = Join-Path $Src $f
        if (-not (Test-Path $p)) { Write-Result 101 "FAIL: $f not found on share"; exit 1 }
        $h = (Get-FileHash $p -Algorithm SHA256).Hash
        if (-not $manifest.ContainsKey($f) -or $manifest[$f] -ne $h) {
            Write-Result 101 "FAIL: hash of $f does not match manifest. No change made."
            exit 1
        }
    }
    $cfgHash = $manifest['sysmonconfig.xml']

    # --- 2. built-in Sysmon feature (newer Windows 11 / Server 2025 builds only)
    try {
        $feature = Get-WindowsOptionalFeature -Online -FeatureName Sysmon -ErrorAction Stop
        if ($feature -and $feature.State -eq 'Enabled') {
            Write-Result 101 'FAIL: built-in Windows Sysmon feature is enabled; standalone Sysmon not installed.'
            exit 1
        }
    } catch { }   # feature not present on this build: expected

    # --- 3. stage locally (the installer must not run from a path that disappears)
    Copy-Item (Join-Path $Src 'Sysmon64.exe')     (Join-Path $Local 'Sysmon64.exe')     -Force
    Copy-Item (Join-Path $Src 'sysmonconfig.xml') (Join-Path $Local 'sysmonconfig.xml') -Force
    $exe = Join-Path $Local 'Sysmon64.exe'
    $cfg = Join-Path $Local 'sysmonconfig.xml'
    $shareVer = (Get-Item $exe).VersionInfo.FileVersion

    $svc = Get-Service -Name 'Sysmon64' -ErrorAction SilentlyContinue
    if ($null -eq $svc) {
        & $exe -accepteula -i $cfg | Out-Null
        if ($LASTEXITCODE -ne 0) { Write-Result 101 "FAIL: Sysmon64.exe -i exit code $LASTEXITCODE"; exit 1 }
        $action = "INSTALLED Sysmon $shareVer"
    } else {
        $old = if (Test-Path $Marker) { (Get-Content $Marker -Raw).Trim() } else { '' }
        if ($old -ne $cfgHash) {
            & $exe -c $cfg | Out-Null
            if ($LASTEXITCODE -ne 0) { Write-Result 101 "FAIL: Sysmon64.exe -c exit code $LASTEXITCODE"; exit 1 }
            $action = 'CONFIG UPDATED'
        } else {
            $action = 'UNCHANGED'
        }
        $installed = Join-Path $env:SystemRoot 'Sysmon64.exe'
        if (Test-Path $installed) {
            $instVer = (Get-Item $installed).VersionInfo.FileVersion
            if ([version]($shareVer -replace '[^0-9.]', '') -gt [version]($instVer -replace '[^0-9.]', '')) {
                $action += " (WARNING: share has Sysmon $shareVer, host runs $instVer; upgrade is a planned change)"
            }
        }
    }

    # --- 4. verify and record
    Start-Sleep -Seconds 3
    $svc = Get-Service -Name 'Sysmon64' -ErrorAction SilentlyContinue
    if ($null -eq $svc -or $svc.Status -ne 'Running') { Write-Result 101 "FAIL: Sysmon64 service not running after '$action'"; exit 1 }
    Set-Content -Path $Marker -Value $cfgHash -Encoding ASCII
    Write-Result 100 "$action, config sha256 $cfgHash"
    exit 0
}
catch {
    Write-Result 101 "FAIL: $($_.Exception.Message)"
    exit 1
}
