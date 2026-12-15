<#
.SYNOPSIS
    L1-03: prepare the Sysmon deployment share and GPO on DC01.

.DESCRIPTION
    1. Creates C:\Deploy\Sysmon and the hidden share Deploy$.
         Share : Authenticated Users = Read, Administrators = Full.
         NTFS  : inheritance removed; SYSTEM and Domain Admins Full; Authenticated Users Read & Execute.
       Anyone who can WRITE here runs code as SYSTEM on every host that applies the GPO
       (ATT&CK v20.1 T1484.001 Group Policy Modification / T1072). Check the ACL output at the end.
    2. Copies Sysmon64.exe, sysmonconfig.xml and L1-03-Install-SysmonStartup.ps1 from -SourceDir,
       verifies the Authenticode signature of Sysmon64.exe, and writes manifest.sha256.
    3. Creates GPO "L1-03-Sysmon-Deploy", links it to OU=Workstations and OU=Domain Controllers,
       and enables "Always wait for the network at computer startup and logon" in it.
    4. Prints the manual GPMC step for the startup script (it cannot be set with the GroupPolicy module).

    Re-run after every config change: files are copied again and the manifest is rewritten.

.PARAMETER SourceDir
    Folder with Sysmon64.exe, sysmonconfig.xml and L1-03-Install-SysmonStartup.ps1.

.EXAMPLE
    # DC01, elevated Windows PowerShell 5.1, as CORP\t0.admin
    .\L1-03-New-SysmonGpo.ps1 -SourceDir C:\Tools\L1-03\Sysmon

.NOTES
    Chapter L1-03. Requires the GroupPolicy and SmbShare modules (present on a DC with GPMC).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$SourceDir,
    [string]$DeployDir = 'C:\Deploy\Sysmon',
    [string]$ShareName = 'Deploy$',
    [string]$GpoName   = 'L1-03-Sysmon-Deploy'
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
Import-Module GroupPolicy

$files = 'Sysmon64.exe', 'sysmonconfig.xml', 'L1-03-Install-SysmonStartup.ps1'
foreach ($f in $files) {
    if (-not (Test-Path (Join-Path $SourceDir $f))) { throw "Missing $f in $SourceDir" }
}

# --- signature of Sysmon64.exe (same rule as BASE-01)
$sig = Get-AuthenticodeSignature (Join-Path $SourceDir 'Sysmon64.exe')
if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') {
    throw "Sysmon64.exe signature is $($sig.Status) / $($sig.SignerCertificate.Subject). Re-download it."
}
[xml]$cfg = Get-Content (Join-Path $SourceDir 'sysmonconfig.xml') -Raw
Write-Host "Sysmon64.exe version $((Get-Item (Join-Path $SourceDir 'Sysmon64.exe')).VersionInfo.FileVersion), config schemaversion $($cfg.Sysmon.schemaversion)"

# --- folder and NTFS ACL
$root = Split-Path $DeployDir -Parent
New-Item -ItemType Directory -Force -Path $DeployDir | Out-Null
$domainAdmins = (New-Object Security.Principal.NTAccount('CORP', 'Domain Admins'))
foreach ($path in $root, $DeployDir) {
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)   # no inheritance, drop inherited ACEs
    $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    $none    = [Security.AccessControl.PropagationFlags]::None
    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule('NT AUTHORITY\SYSTEM', 'FullControl', $inherit, $none, 'Allow')))
    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($domainAdmins, 'FullControl', $inherit, $none, 'Allow')))
    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule('BUILTIN\Administrators', 'FullControl', $inherit, $none, 'Allow')))
    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule('NT AUTHORITY\Authenticated Users', 'ReadAndExecute', $inherit, $none, 'Allow')))
    Set-Acl -Path $path -AclObject $acl
}

# --- share
if (-not (Get-SmbShare -Name $ShareName -ErrorAction SilentlyContinue)) {
    New-SmbShare -Name $ShareName -Path $root -ReadAccess 'NT AUTHORITY\Authenticated Users' `
        -FullAccess 'BUILTIN\Administrators' -Description 'L1-03 software deployment (read-only for computers)' | Out-Null
    Write-Host "Share \\$($env:COMPUTERNAME)\$ShareName -> $root created"
}

# --- copy files and write the manifest
$lines = foreach ($f in $files) {
    Copy-Item (Join-Path $SourceDir $f) (Join-Path $DeployDir $f) -Force
    $h = Get-FileHash (Join-Path $DeployDir $f) -Algorithm SHA256
    '{0}  {1}' -f $h.Hash, $f
}
Set-Content -Path (Join-Path $DeployDir 'manifest.sha256') -Value $lines -Encoding ASCII
Write-Host 'manifest.sha256:'
$lines | ForEach-Object { Write-Host "  $_" }

# --- GPO and links
$gpo = Get-GPO -Name $GpoName -ErrorAction SilentlyContinue
if (-not $gpo) {
    $gpo = New-GPO -Name $GpoName -Comment 'L1-03: Sysmon install/update at computer startup from \\DC01\Deploy$\Sysmon'
    Write-Host "GPO $GpoName created"
}
foreach ($target in 'OU=Workstations,DC=corp,DC=internal', 'OU=Domain Controllers,DC=corp,DC=internal') {
    $links = (Get-GPInheritance -Target $target).GpoLinks | Where-Object DisplayName -eq $GpoName
    if (-not $links) { New-GPLink -Name $GpoName -Target $target -LinkEnabled Yes | Out-Null; Write-Host "Linked to $target" }
}
# Computer Configuration > Administrative Templates > System > Logon > Always wait for the network at computer startup and logon
Set-GPRegistryValue -Name $GpoName -Key 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\CurrentVersion\Winlogon' `
    -ValueName 'SyncForegroundPolicy' -Type DWord -Value 1 | Out-Null
Write-Host 'Set: Always wait for the network at computer startup and logon = Enabled'

# --- show the effective ACLs
Write-Host "`n=== Share access ==="
Get-SmbShareAccess -Name $ShareName | Format-Table AccountName, AccessControlType, AccessRight -AutoSize | Out-Host
Write-Host "=== NTFS $DeployDir ==="
& icacls.exe $DeployDir

Write-Host @"

MANUAL STEP (GPMC), once:
  gpmc.msc > $GpoName > Edit
  Computer Configuration > Policies > Windows Settings > Scripts (Startup/Shutdown) > Startup
  Tab "Scripts" (NOT "PowerShell Scripts") > Add
    Script Name      : C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
    Script Parameters: -NoProfile -NonInteractive -ExecutionPolicy Bypass -File \\DC01.corp.internal\$ShareName\Sysmon\L1-03-Install-SysmonStartup.ps1
Then reboot WS01, WS02 and DC01 (gpupdate does not run startup scripts).
"@
