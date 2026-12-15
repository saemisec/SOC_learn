<#
.SYNOPSIS
    L1-03: install and enroll the Wazuh agent on DC01, WS01 or WS02.

.DESCRIPTION
    Runs the official MSI silently with the deployment variables documented by Wazuh for Windows:
      WAZUH_MANAGER, WAZUH_AGENT_NAME, WAZUH_AGENT_GROUP (comma separated, groups must exist on the manager),
      WAZUH_REGISTRATION_PASSWORD (enrollment password, chapter section 3.8; asked at run time).
    Then starts WazuhSvc and checks the connection to the manager.

    Order matters for the agent IDs used in the whole book: DC01 (001), WS01 (002), SRV-LNX01 (003), WS02 (004).

.PARAMETER MsiPath
    Path of wazuh-agent-<version>-1.msi from https://packages.wazuh.com/4.x/windows/
    The agent version must not be newer than the manager (4.14.11 in this lab).

.PARAMETER Groups
    'windows' for WS01/WS02, 'windows,domain_controllers' for DC01.

.EXAMPLE
    # DC01, elevated Windows PowerShell 5.1
    .\L1-03-Install-WazuhAgent.ps1 -MsiPath C:\Tools\wazuh-agent-4.14.11-1.msi -Groups 'windows,domain_controllers'

.NOTES
    Chapter L1-03. The verbose MSI log may contain the enrollment password; the script searches the log
    for it, warns, and deletes the log if found. (Whether the Wazuh MSI writes it is not verified.)
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$MsiPath,
    [Parameter(Mandatory)][string]$Groups,
    [string]$Manager = '10.10.10.50',
    [string]$AgentName = $env:COMPUTERNAME
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

if (-not (Test-Path $MsiPath)) { throw "MSI not found: $MsiPath" }
if (Get-Service -Name WazuhSvc -ErrorAction SilentlyContinue) {
    throw 'WazuhSvc already exists. Uninstall first or check why you are installing twice (agent ID would change).'
}

$sig = Get-AuthenticodeSignature $MsiPath
Write-Host "MSI signature: $($sig.Status) / $($sig.SignerCertificate.Subject)"
if ($sig.Status -ne 'Valid') { throw 'MSI signature is not valid. Re-download from packages.wazuh.com.' }

foreach ($port in 1514, 1515) {
    $t = Test-NetConnection $Manager -Port $port -WarningAction SilentlyContinue
    if (-not $t.TcpTestSucceeded) { throw "Manager $Manager not reachable on TCP $port" }
}

$secure = Read-Host -AsSecureString 'Wazuh enrollment password (authd.pass)'
$plain  = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure))
$logFile = Join-Path (Split-Path $MsiPath -Parent) 'wazuh-agent-install.log'

$msiArgs = @(
    '/i', "`"$MsiPath`"", '/q', '/l*v', "`"$logFile`"",
    "WAZUH_MANAGER=`"$Manager`"",
    "WAZUH_AGENT_NAME=`"$AgentName`"",
    "WAZUH_AGENT_GROUP=`"$Groups`"",
    "WAZUH_REGISTRATION_PASSWORD=`"$plain`""
)
$p = Start-Process -FilePath msiexec.exe -ArgumentList $msiArgs -Wait -PassThru
if ($p.ExitCode -ne 0) { $plain = $null; throw "msiexec exit code $($p.ExitCode). See $logFile" }

if (Test-Path $logFile) {
    if (Select-String -Path $logFile -SimpleMatch -Pattern $plain -Quiet) {
        Write-Warning 'The MSI log contains the enrollment password. Deleting the log.'
        Remove-Item $logFile -Force
    }
}
$plain = $null

Start-Service WazuhSvc
Start-Sleep -Seconds 15
Get-Service WazuhSvc | Format-Table Name, Status, StartType -AutoSize | Out-Host

$ossecLog = 'C:\Program Files (x86)\ossec-agent\ossec.log'
if (Test-Path $ossecLog) {
    Get-Content $ossecLog -Tail 40 | Select-String -Pattern 'Connected to the server|Valid key received|ERROR|Unable' |
        ForEach-Object { Write-Host "  $($_.Line)" }
}
Write-Host "Check on the manager: /var/ossec/bin/agent_control -l ; /var/ossec/bin/agent_groups -s -i <id>"
