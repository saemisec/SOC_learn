<#
.SYNOPSIS
    BASE-01: install standalone Sysmon with a community config, or update the config if Sysmon is
    already installed, then verify the service, the driver and the event channel.

.DESCRIPTION
    Expects files you downloaded yourself (the lab hosts may have no Internet access):
      - Sysmon64.exe from https://download.sysinternals.com/files/Sysmon.zip
      - a config, for example sysmonconfig.xml from https://github.com/olafhartong/sysmon-modular/releases/latest
        (built for Sysmon 15.21 at the time of writing; pick the versioned file if your Sysmon differs)

    Steps:
      1. Checks the Authenticode signature of Sysmon64.exe (must be Valid and signed by Microsoft).
      2. Checks that the config is well-formed XML and prints its schemaversion.
      3. Warns if the built-in Windows Sysmon feature (Windows 11 / Server 2025) is enabled: built-in and
         standalone Sysmon cannot be installed at the same time.
      4. Runs "Sysmon64.exe -accepteula -i <config>" on a new host, or "Sysmon64.exe -c <config>" if the
         Sysmon64 service already exists.
      5. Verifies: services Sysmon64 and SysmonDrv running, SysmonDrv in fltmc, channel
         Microsoft-Windows-Sysmon/Operational exists, recent event 16 (config change) or 4 (state change).
      6. Prints the SHA256 of the config so you can match it with the hash in Sysmon event 16.

.PARAMETER SysmonDir
    Folder that contains Sysmon64.exe. Default C:\Tools\Sysmon.

.PARAMETER ConfigPath
    Path of the Sysmon XML config. Default C:\Tools\Sysmon\sysmonconfig.xml.

.EXAMPLE
    # WS01, elevated PowerShell
    .\BASE-01-Install-Sysmon.ps1 -SysmonDir C:\Tools\Sysmon -ConfigPath C:\Tools\Sysmon\sysmonconfig.xml

.EXAMPLE
    # preview only
    .\BASE-01-Install-Sysmon.ps1 -WhatIf

.NOTES
    Chapter: BASE-01 Windows internals for defenders. PowerShell 5.1 compatible. Requires elevation.
    Never deploy a config you have not read. One bad exclusion is a blind spot on every host.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$SysmonDir  = 'C:\Tools\Sysmon',
    [string]$ConfigPath = 'C:\Tools\Sysmon\sysmonconfig.xml'
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script from an elevated PowerShell session.'
}

$exe = Join-Path $SysmonDir 'Sysmon64.exe'
if (-not (Test-Path $exe))        { throw "Sysmon64.exe not found in $SysmonDir" }
if (-not (Test-Path $ConfigPath)) { throw "Config not found: $ConfigPath" }

# 1. Signature
$sig = Get-AuthenticodeSignature -FilePath $exe
Write-Host "Signature of $exe : $($sig.Status) / $($sig.SignerCertificate.Subject)"
if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') {
    throw 'Sysmon64.exe is not validly signed by Microsoft. Stop and re-download it.'
}
$ver = (Get-Item $exe).VersionInfo.FileVersion
Write-Host "Sysmon64.exe file version: $ver"

# 2. Config sanity
try {
    [xml]$cfg = Get-Content -Path $ConfigPath -Raw
} catch {
    throw "Config is not well-formed XML: $($_.Exception.Message)"
}
if ($null -eq $cfg.Sysmon) { throw 'Config root element is not <Sysmon>.' }
Write-Host "Config schemaversion: $($cfg.Sysmon.schemaversion)"
$hashAlg = $cfg.Sysmon.SelectSingleNode('HashAlgorithms')
if ($hashAlg) { Write-Host "Config HashAlgorithms: $($hashAlg.InnerText)" }

# 3. Built-in Sysmon feature (only exists on newer Windows 11 / Server 2025 builds)
try {
    $feature = Get-WindowsOptionalFeature -Online -FeatureName Sysmon -ErrorAction Stop
    if ($feature -and $feature.State -eq 'Enabled') {
        Write-Warning 'The built-in Windows Sysmon feature is enabled. Standalone Sysmon cannot coexist with it.'
        Write-Warning 'Either use the built-in one (sysmon -c <config>) or disable the feature first. Stopping.'
        return
    }
} catch {
    Write-Verbose 'Built-in Sysmon feature not present on this build (expected on Windows 10 and older servers).'
}

# 4. Install or update
$svc = Get-Service -Name 'Sysmon64' -ErrorAction SilentlyContinue
if ($null -eq $svc) {
    if ($PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Sysmon64.exe -accepteula -i $ConfigPath")) {
        & $exe -accepteula -i $ConfigPath
        if ($LASTEXITCODE -ne 0) { throw "Sysmon install failed with exit code $LASTEXITCODE" }
    }
} else {
    if ($PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Sysmon64.exe -c $ConfigPath (update config)")) {
        & $exe -c $ConfigPath
        if ($LASTEXITCODE -ne 0) { throw "Sysmon config update failed with exit code $LASTEXITCODE" }
    }
}

if ($WhatIfPreference) { return }

# 5. Verify
Start-Sleep -Seconds 3
Write-Host ''
Write-Host '=== Verification ===' -ForegroundColor Cyan
Get-Service -Name 'Sysmon64', 'SysmonDrv' -ErrorAction SilentlyContinue |
    Format-Table Name, Status, StartType -AutoSize | Out-Host

$flt = & fltmc.exe filters | Select-String -Pattern 'SysmonDrv'
if ($flt) { Write-Host "fltmc: $($flt.Line.Trim())" } else { Write-Warning 'SysmonDrv not listed by fltmc.' }

$log = Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational' -ErrorAction SilentlyContinue
if ($null -eq $log) {
    Write-Warning 'Channel Microsoft-Windows-Sysmon/Operational not found.'
} else {
    Write-Host "Channel: $($log.LogName), enabled=$($log.IsEnabled), max size=$($log.MaximumSizeInBytes) bytes, records=$($log.RecordCount)"
}

$recent = Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 4, 16; StartTime = (Get-Date).AddMinutes(-10) } -ErrorAction SilentlyContinue
if ($recent) {
    $recent | Select-Object -First 3 TimeCreated, Id, @{ n = 'Summary'; e = { ($_.Message -split "`r?`n" | Select-Object -First 4) -join ' | ' } } |
        Format-Table -AutoSize -Wrap | Out-Host
} else {
    Write-Warning 'No Sysmon event 4 or 16 in the last 10 minutes.'
}

# 6. Config hash. Compare with the ConfigurationFileHash field of event 16
#    (if event 16 shows another algorithm on your Sysmon version, run Get-FileHash with that algorithm)
$h = Get-FileHash -Path $ConfigPath -Algorithm SHA256
Write-Host "SHA256 of config file: $($h.Hash)"
Write-Host 'Next: add the Sysmon channel to the Wazuh agent (BASE-01/BASE-01-wazuh-agent-windows-channels.xml).'
