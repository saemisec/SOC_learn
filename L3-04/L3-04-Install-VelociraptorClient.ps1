<#
.SYNOPSIS
    L3-04: install the Velociraptor client (repacked MSI that carries the lab client config) on a Windows host of
    corp.internal and prove it reaches VR01. Chapter section 3.4.

.DESCRIPTION
    !!! LAB corp.internal ONLY (chapter L1-03). Refuses to run anywhere else. !!!

    Steps
      1. guards: domain corp.internal, elevated, MSI SHA256 matches the value recorded when the MSI was repacked
      2. TCP check to vr01.corp.internal:8000 BEFORE installing (a client that cannot reach the frontend installs
         "fine" and is silently absent from every hunt)
      3. msiexec /i <msi> /qn with a verbose log
      4. service "Velociraptor" running, binary under C:\Program Files\Velociraptor\
      5. an established TCP session from the client process to 10.10.10.45:8000
      6. writes an Application event (source L304VRDeploy, ID 100 = OK, 101 = FAIL) that the Wazuh agent already
         ships, so the deployment itself is visible in the SIEM, like L1-03's L103SysmonDeploy

    The MSI is built once on VR01 with the documented repack command (chapter section 3.4.1):
        velociraptor config repack --msi velociraptor-v0.77.4-windows-amd64.msi client.config.yaml velociraptor-corp-0.77.4.msi
    and copied to \\DC01\Deploy$\Velociraptor\ (the share L1-03 built for Sysmon: write = Domain Admins only).

.PARAMETER MsiPath
    Path to the repacked MSI, e.g. \\DC01\Deploy$\Velociraptor\velociraptor-corp-0.77.4.msi
.PARAMETER ExpectedSha256
    SHA256 of the repacked MSI, from \\DC01\Deploy$\Velociraptor\manifest.sha256
.PARAMETER Server
    Frontend name. Default vr01.corp.internal (must resolve to 10.10.10.45 through DC01).

.EXAMPLE
    # WS01, elevated PowerShell (CORP\it.admin or CORP\t0.admin)
    .\L3-04-Install-VelociraptorClient.ps1 -MsiPath \\DC01\Deploy$\Velociraptor\velociraptor-corp-0.77.4.msi -ExpectedSha256 <hash>

.NOTES
    Chapter L3-04. Windows PowerShell 5.1. Not executed in the writing environment.
    Service name "Velociraptor", install folder and writeback file name come from the Velociraptor client
    deployment docs as read for 0.77.x; confirm on your first host with: sc.exe qc Velociraptor
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$MsiPath,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ExpectedSha256,
    [string]$Server = 'vr01.corp.internal',
    [int]$Port = 8000
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$Domain    = 'corp.internal'
$VrIp      = '10.10.10.45'
$InstallDir = 'C:\Program Files\Velociraptor'
$LogFile   = 'C:\Tools\velociraptor-install.log'
$EvSource  = 'L304VRDeploy'

function Write-Result([int]$Id, [string]$Msg) {
    if (-not [Diagnostics.EventLog]::SourceExists($EvSource)) { New-EventLog -LogName Application -Source $EvSource }
    $type = if ($Id -eq 100) { 'Information' } else { 'Error' }
    Write-EventLog -LogName Application -Source $EvSource -EventId $Id -EntryType $type -Message $Msg
    Write-Host $Msg
}

# ---------- 1. guards ----------
$cs = Get-CimInstance Win32_ComputerSystem
if ($cs.Domain -ne $Domain) { throw "Refusing: domain is '$($cs.Domain)', not $Domain. LAB ONLY." }
$p = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run elevated.' }
if (-not (Test-Path -LiteralPath $MsiPath)) { throw "MSI not found: $MsiPath" }
$h = (Get-FileHash -LiteralPath $MsiPath -Algorithm SHA256).Hash
if ($h -ne $ExpectedSha256.ToUpper()) { Write-Result 101 "L3-04: MSI hash mismatch on $env:COMPUTERNAME ($h)"; throw 'hash mismatch' }

$ip = (Resolve-DnsName -Name $Server -Type A -DnsOnly | Where-Object { $_.Type -eq 'A' } | Select-Object -First 1).IPAddress
if ($ip -ne $VrIp) { throw "Refusing: $Server resolves to '$ip', expected $VrIp." }

# ---------- 2. reachability before install ----------
$t = Test-NetConnection -ComputerName $Server -Port $Port -WarningAction SilentlyContinue
if (-not $t.TcpTestSucceeded) {
    Write-Result 101 "L3-04: $env:COMPUTERNAME cannot reach ${Server}:$Port. Not installing (check ufw on VR01 and MikroTik)."
    throw 'frontend unreachable'
}

# ---------- 3. install ----------
New-Item -ItemType Directory -Force -Path (Split-Path $LogFile) | Out-Null
$svc = Get-Service -Name 'Velociraptor' -ErrorAction SilentlyContinue
if ($svc) {
    Write-Host "Velociraptor service already present ($($svc.Status)). Re-installing the same MSI is a repair."
}
$msiArgs = @('/i', "`"$MsiPath`"", '/qn', '/l*v', "`"$LogFile`"")
$proc = Start-Process -FilePath msiexec.exe -ArgumentList $msiArgs -Wait -PassThru
if ($proc.ExitCode -ne 0 -and $proc.ExitCode -ne 3010) {
    Write-Result 101 "L3-04: msiexec exit $($proc.ExitCode) on $env:COMPUTERNAME. See $LogFile"
    throw "msiexec failed ($($proc.ExitCode))"
}

# ---------- 4. service ----------
$deadline = (Get-Date).AddSeconds(60)
do { Start-Sleep -Seconds 3; $svc = Get-Service -Name 'Velociraptor' -ErrorAction SilentlyContinue }
until (($svc -and $svc.Status -eq 'Running') -or (Get-Date) -gt $deadline)
if (-not $svc -or $svc.Status -ne 'Running') { Write-Result 101 "L3-04: Velociraptor service not running on $env:COMPUTERNAME"; throw 'service' }
$img = (Get-CimInstance Win32_Service -Filter "Name='Velociraptor'").PathName
if ($img -notlike "*$InstallDir*") { Write-Host "WARNING: service binary is '$img', not under $InstallDir (rule 103401 would fire)." }

# ---------- 5. session to the frontend ----------
$pid0 = (Get-CimInstance Win32_Service -Filter "Name='Velociraptor'").ProcessId
$deadline = (Get-Date).AddSeconds(90)
do {
    Start-Sleep -Seconds 5
    $conn = Get-NetTCPConnection -OwningProcess $pid0 -State Established -ErrorAction SilentlyContinue |
            Where-Object { $_.RemoteAddress -eq $VrIp -and $_.RemotePort -eq $Port }
} until ($conn -or (Get-Date) -gt $deadline)
if (-not $conn) {
    Write-Result 101 "L3-04: Velociraptor on $env:COMPUTERNAME runs but has no session to ${VrIp}:$Port after 90 s"
    throw 'no session'
}

$wb = Get-ChildItem -LiteralPath $InstallDir -Filter '*.writeback.yaml' -ErrorAction SilentlyContinue | Select-Object -First 1
$note = if ($wb) { "writeback $($wb.Name) present (client ID is in it)" } else { 'writeback file not found yet' }
Write-Result 100 ("L3-04: Velociraptor client OK on {0}: service Running, PID {1}, session {2}:{3} -> {4}:{5}; {6}" -f `
    $env:COMPUTERNAME, $pid0, $conn[0].LocalAddress, $conn[0].LocalPort, $VrIp, $Port, $note)
