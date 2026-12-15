<#
.SYNOPSIS
    L2-02: live triage collection on a Windows host with built-in tools only (no KAPE license needed).

.DESCRIPTION
    For the case where you cannot image the disk (physical laptop, remote site, no hypervisor).
    The script:
      1. creates one temporary VSS shadow copy of C: (point-in-time view, locked files readable),
      2. links it under C:\Windows\Temp\l202_vss_<stamp>, copies the artifacts with robocopy (backup mode),
      3. exports the USN journal as text with "fsutil usn readjournal C: csv",
      4. deletes the shadow copy and the link,
      5. writes manifest.csv (SHA256 of every file), collection-log.txt, and one tar with tar.exe,
      6. prints the SHA256 of the tar. Register the tar with L2-01-New-EvidenceItem.ps1.

    What it does NOT collect: $MFT, $LogFile and the raw $UsnJrnl:$J. They are NTFS metadata files and Windows
    does not open them through the normal file API, not even from a shadow copy. For those you need a raw NTFS
    reader: a disk image (chapter section 3.4), KAPE (license: chapter section 3.6), or a Velociraptor offline
    collector (L3-04). The fsutil text export is a partial substitute for $J: it has names, reasons and times,
    but no parent paths for deleted folders.

    THIS SCRIPT CHANGES THE HOST. Every run creates Prefetch files (robocopy, fsutil, tar, powershell),
    VSS events, a new shadow copy (then deleted), and USN records for the link and the temp files.
    Record the start time; everything after it on this host is partly you. Collect memory first (L2-03).
    Announce the run in the ticket: shadow-copy creation and bulk reads of SAM/SECURITY look like credential theft.

    Sensitive data: hives (SAM/SECURITY only with -IncludeSamSecurity), NTUSER.DAT, browser history,
    PSReadLine history. Label the result CONFIDENTIAL-PERSONAL-DATA (L2-01).

.EXAMPLE
    # On the suspect host, elevated Windows PowerShell 5.1, destination on another volume (USB, NTFS-formatted)
    .\L2-02-Collect-WinTriage.ps1 -CaseId INC-2027-002 -Destination E:\INC-2027-002

.NOTES
    Chapter L2-02, sections 3.6 and 10. Windows 10 1803+ / Windows 11 (tar.exe and fsutil csv output).
    Not executed in the writing environment. Read it before the first run. Exit code 0 on success.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [ValidatePattern('^[A-Z]{2,6}-\d{4}-\d{3,5}$')] [string]$CaseId,
    [Parameter(Mandatory = $true)] [string]$Destination,
    [switch]$IncludeSamSecurity
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run elevated.' }
if ($Destination -match '^[cC]:') { throw 'Destination must not be on C: (you would overwrite free space that may hold deleted evidence).' }

$stamp  = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
$host_  = $env:COMPUTERNAME
$root   = Join-Path $Destination "$host_-triage-live-$stamp"
$out    = Join-Path $root 'C'
$log    = Join-Path $root 'collection-log.txt'
$link   = "C:\Windows\Temp\l202_vss_$stamp"
New-Item -ItemType Directory -Force -Path $out | Out-Null

function Write-Log([string]$t) {
    $l = '{0}  {1}' -f (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ'), $t
    Add-Content -LiteralPath $log -Value $l -Encoding UTF8; Write-Host $l
}

Write-Log "START case $CaseId host $host_ operator $env:USERDOMAIN\$env:USERNAME. Host changes from now on are caused by this collection."
Write-Log ("OS {0} build {1}" -f (Get-CimInstance Win32_OperatingSystem).Caption, [Environment]::OSVersion.Version)
$bl = (& manage-bde.exe -status C: 2>&1 | Select-String -Pattern 'Protection Status|Conversion Status') -join ' ; '
Write-Log "BitLocker C: $bl"

$shadow = $null
try {
    # 1. shadow copy
    $r = Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create -Arguments @{ Volume = 'C:\'; Context = 'ClientAccessible' }
    if ($r.ReturnValue -ne 0) { throw "Win32_ShadowCopy.Create returned $($r.ReturnValue)" }
    $shadow = Get-CimInstance Win32_ShadowCopy | Where-Object { $_.ID -eq $r.ShadowID }
    Write-Log "shadow created $($shadow.ID) $($shadow.DeviceObject)"

    # 2. link and copy
    & cmd.exe /c mklink /d $link ($shadow.DeviceObject + '\') | Out-Null
    if (-not (Test-Path -LiteralPath $link)) { throw "mklink failed: $link" }
    Write-Log "link $link -> $($shadow.DeviceObject)"

    $items = New-Object System.Collections.Generic.List[object]
    function Add-CollectItem([string]$dir, [string[]]$masks, [switch]$Recurse) { $items.Add([pscustomobject]@{ Dir = $dir; Masks = $masks; Recurse = [bool]$Recurse }) }
    $hives = @('SYSTEM*', 'SOFTWARE*', 'DEFAULT*')
    if ($IncludeSamSecurity) { $hives += @('SAM*', 'SECURITY*') }
    Add-CollectItem 'Windows\System32\config' $hives
    Add-CollectItem 'Windows\AppCompat\Programs' @('Amcache.hve*')
    Add-CollectItem 'Windows\Prefetch' @('*.pf')
    Add-CollectItem 'Windows\appcompat\pca' @('*')
    Add-CollectItem 'Windows\System32\sru' @('*')
    Add-CollectItem 'Windows\System32\winevt\Logs' @('*.evtx')
    foreach ($u in Get-ChildItem -LiteralPath (Join-Path $link 'Users') -Directory -Force -ErrorAction SilentlyContinue) {
        $ub = "Users\$($u.Name)"
        Add-CollectItem $ub @('NTUSER.DAT*')
        Add-CollectItem "$ub\AppData\Local\Microsoft\Windows" @('UsrClass.dat*')
        Add-CollectItem "$ub\AppData\Roaming\Microsoft\Windows\Recent" @('*') -Recurse
        Add-CollectItem "$ub\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine" @('*')
        Add-CollectItem "$ub\AppData\Local\Microsoft\Edge\User Data\Default" @('History')
        Add-CollectItem "$ub\AppData\Local\Google\Chrome\User Data\Default" @('History')
    }
    Add-CollectItem '$Recycle.Bin' @('$I*') -Recurse

    foreach ($it in $items) {
        $s = Join-Path $link $it.Dir
        if (-not (Test-Path -LiteralPath $s)) { continue }
        $d = Join-Path $out $it.Dir
        $rc = @($s, $d) + $it.Masks + @('/B', '/COPY:DAT', '/DCOPY:T', '/R:0', '/W:0', '/NP', '/NJH', '/NJS', '/XJ')
        if ($it.Recurse) { $rc += '/E' }
        & robocopy.exe @rc | Out-Null
        # robocopy exit codes 0-7 are success variants, 8+ are failures
        if ($LASTEXITCODE -ge 8) { Write-Log "FAILED robocopy $($it.Dir) code $LASTEXITCODE" } else { Write-Log "copied $($it.Dir) ($($it.Masks -join ',')) code $LASTEXITCODE" }
    }

    # 3. USN journal as text (live volume, not the shadow)
    $usn = Join-Path $root 'fsutil-usn-readjournal-C.csv'
    & fsutil.exe usn readjournal C: csv | Out-File -LiteralPath $usn -Encoding utf8
    Write-Log "fsutil usn readjournal C: csv -> $usn ($((Get-Item -LiteralPath $usn).Length) bytes)"
}
finally {
    # 4. cleanup: link and shadow copy
    if (Test-Path -LiteralPath $link) { & cmd.exe /c rmdir $link | Out-Null; Write-Log "link removed" }
    if ($shadow) { $shadow | Remove-CimInstance; Write-Log "shadow deleted $($shadow.ID)" }
}

# 5. manifest and tar
$manifest = Join-Path $root 'manifest.csv'
Get-ChildItem -LiteralPath $root -Recurse -File -Force | Where-Object { $_.FullName -ne $log } |
    ForEach-Object { [pscustomobject]@{ RelativePath = $_.FullName.Substring($root.Length + 1); Size = $_.Length
        SHA256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant() } } |
    Export-Csv -LiteralPath $manifest -NoTypeInformation -Encoding UTF8
Write-Log "manifest $((Import-Csv -LiteralPath $manifest).Count) files"
Write-Log 'NOT COLLECTED: $MFT, $LogFile, raw $UsnJrnl:$J (need a raw NTFS reader)'

$tar = Join-Path $Destination "$host_-triage-live-$stamp.tar"
& tar.exe -cf $tar -C $Destination "$host_-triage-live-$stamp"
if ($LASTEXITCODE -ne 0) { throw "tar.exe failed with $LASTEXITCODE" }
$h = (Get-FileHash -LiteralPath $tar -Algorithm SHA256).Hash.ToLowerInvariant()
"$h  $(Split-Path $tar -Leaf)" | Set-Content -LiteralPath "$tar.sha256" -Encoding ascii
Write-Host "tar  $tar"
Write-Host "sha256 $h"
exit 0
