<#
.SYNOPSIS
    BASE-01: live triage of every svchost.exe on this host (and of renamed copies of svchost.exe).
    Checks path, parent, user and command line, then adds signature, OriginalFilename, hash and hosted services.

.DESCRIPTION
    Rules applied (chapter BASE-01, sections 2.3, 2.4 and 4):
      Path        must be C:\Windows\System32\svchost.exe (SysWOW64 accepted, flagged as rare)
      Parent      must be C:\Windows\System32\services.exe, and older than the child (PID reuse guard)
      CommandLine must contain " -k "
      User        SYSTEM, LOCAL SERVICE or NETWORK SERVICE; a normal user only when the process hosts a
                  per-user service (service name ends with _<hex>, for example CDPUserSvc_4f2a1)
      File        OriginalFilename must be svchost.exe and SHA256 must equal the System32 copy
    A valid Microsoft signature is reported but NOT trusted on its own: Windows binaries are catalog-signed,
    so a renamed copy of any Windows binary is still "Valid".

    The script is read-only. It does not kill or change anything.
    SENSITIVE DATA: output includes user names and command lines. Store it with the case files only.

.PARAMETER OutCsv
    Optional path for a CSV export (for the ticket).

.EXAMPLE
    # WS01, elevated PowerShell
    .\BASE-01-Get-SvchostTriage.ps1 | Format-Table PID, PPID, ParentPath, Path, User, OriginalFilename, SignatureStatus, Verdict -AutoSize -Wrap

.EXAMPLE
    .\BASE-01-Get-SvchostTriage.ps1 -OutCsv C:\Temp\WS01-svchost-triage.csv

.NOTES
    Chapter: BASE-01 Windows internals for defenders. PowerShell 5.1 compatible.
    Run elevated: without elevation ExecutablePath and CommandLine of SYSTEM processes are empty.
#>
[CmdletBinding()]
param(
    [string]$OutCsv
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$realSvchost  = Join-Path $env:WINDIR 'System32\svchost.exe'
$wowSvchost   = Join-Path $env:WINDIR 'SysWOW64\svchost.exe'
$realServices = Join-Path $env:WINDIR 'System32\services.exe'
$realHash     = (Get-FileHash -Path $realSvchost -Algorithm SHA256).Hash
$serviceUsers = @('NT AUTHORITY\SYSTEM', 'NT AUTHORITY\LOCAL SERVICE', 'NT AUTHORITY\NETWORK SERVICE')

$procs = @(Get-CimInstance -ClassName Win32_Process)
$byId  = @{}
foreach ($p in $procs) { $byId[[int]$p.ProcessId] = $p }

# services hosted per PID
$svcByPid = @{}
foreach ($s in @(Get-CimInstance -ClassName Win32_Service -Filter 'ProcessId <> 0')) {
    $k = [int]$s.ProcessId
    if (-not $svcByPid.ContainsKey($k)) { $svcByPid[$k] = New-Object System.Collections.Generic.List[string] }
    $svcByPid[$k].Add($s.Name)
}

# file metadata cache (same file is checked once)
$fileCache = @{}
function Get-FileFacts([string]$path) {
    if ([string]::IsNullOrEmpty($path) -or -not (Test-Path -LiteralPath $path)) {
        return [pscustomobject]@{ Original = $null; Sha256 = $null; SigStatus = 'NoFile'; Signer = $null }
    }
    if ($fileCache.ContainsKey($path)) { return $fileCache[$path] }
    $vi  = (Get-Item -LiteralPath $path).VersionInfo
    $sig = Get-AuthenticodeSignature -FilePath $path
    $facts = [pscustomobject]@{
        Original  = $vi.OriginalFilename
        Sha256    = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
        SigStatus = [string]$sig.Status
        Signer    = $(if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { $null })
    }
    $fileCache[$path] = $facts
    return $facts
}

# candidates: every svchost.exe plus any process whose file says it is svchost.exe
$candidates = foreach ($p in $procs) {
    if ($p.Name -ieq 'svchost.exe') { $p; continue }
    if ($p.ExecutablePath) {
        $orig = (Get-FileFacts $p.ExecutablePath).Original
        if ($orig -and $orig -ieq 'svchost.exe') { $p }
    }
}

$rows = foreach ($p in $candidates) {
    $reasons = New-Object System.Collections.Generic.List[string]
    $path    = $p.ExecutablePath
    $facts   = Get-FileFacts $path

    # parent with PID-reuse guard
    $parent = $byId[[int]$p.ParentProcessId]
    if ($parent -and $parent.CreationDate -gt $p.CreationDate) { $parent = $null }
    $parentPath = $(if ($parent) { $parent.ExecutablePath } else { '<exited or reused>' })

    # owner
    $user = $null
    try {
        $o = Invoke-CimMethod -InputObject $p -MethodName GetOwner
        if ($o.ReturnValue -eq 0) { $user = "$($o.Domain)\$($o.User)" }
    } catch { }
    if (-not $user) { $user = '<unknown>' }

    $services = $(if ($svcByPid.ContainsKey([int]$p.ProcessId)) { ($svcByPid[[int]$p.ProcessId] -join ',') } else { '' })
    $perUser  = ($services -match '_[0-9a-fA-F]{4,}(,|$)')

    # path
    if ([string]::IsNullOrEmpty($path)) {
        $reasons.Add('path unknown (run elevated)')
    } elseif ($path -ieq $wowSvchost) {
        $reasons.Add('SysWOW64 svchost (rare, review)')
    } elseif ($path -ine $realSvchost) {
        $reasons.Add("non-standard path")
    }

    # name vs original name
    if ($p.Name -ine 'svchost.exe') { $reasons.Add("renamed copy of svchost.exe ($($p.Name))") }
    if ($facts.Original -and $facts.Original -ine 'svchost.exe') { $reasons.Add("OriginalFilename is $($facts.Original)") }
    if ($facts.Sha256 -and $facts.Sha256 -ne $realHash -and $path -ine $wowSvchost) { $reasons.Add('hash differs from System32 svchost.exe') }

    # parent
    if (-not $parent) {
        $reasons.Add('parent not running')
    } elseif ($parent.ExecutablePath -ine $realServices) {
        $reasons.Add("unexpected parent $($parent.Name)")
    }

    # command line
    if ([string]::IsNullOrEmpty($p.CommandLine)) {
        $reasons.Add('command line unknown')
    } elseif ($p.CommandLine -notmatch '\s-k\s') {
        $reasons.Add('no -k argument')
    }

    # user
    if ($user -ne '<unknown>' -and ($serviceUsers -notcontains $user.ToUpperInvariant()) -and -not $perUser) {
        $reasons.Add("normal user $user without per-user service")
    }

    $hostedServices = $(if ($services) { $services } else { 'N/A' })
    if ($hostedServices -eq 'N/A' -and $reasons.Count -eq 0) { $reasons.Add('hosts no registered service') }

    [pscustomobject]@{
        PID              = $p.ProcessId
        PPID             = $p.ParentProcessId
        ParentPath       = $parentPath
        Path             = $path
        User             = $user
        CommandLine      = $p.CommandLine
        Services         = $hostedServices
        OriginalFilename = $facts.Original
        SHA256           = $facts.Sha256
        SignatureStatus  = $facts.SigStatus
        Signer           = $facts.Signer
        Created          = $p.CreationDate
        Verdict          = $(if ($reasons.Count -eq 0) { 'OK' } else { 'REVIEW: ' + ($reasons -join '; ') })
    }
}

$rows = @($rows | Sort-Object Verdict, PID)
if ($OutCsv) {
    $rows | Export-Csv -Path $OutCsv -NoTypeInformation -Encoding UTF8
    Write-Host "Saved $($rows.Count) rows to $OutCsv"
}
$rows
