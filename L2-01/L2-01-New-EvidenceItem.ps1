<#
.SYNOPSIS
    L2-01: register an evidence file in the case evidence log (SHA256, size, UTC time) and record custody events.

.DESCRIPTION
    Two modes.

    Add mode (default): the file must already be inside <CaseRoot>\evidence\. The script
      - computes SHA256 and size,
      - gives the item the next ID (E-001, E-002, ...),
      - appends one row to <CaseRoot>\<CaseId>-evidence-log.csv,
      - appends one COLLECTED row to <CaseRoot>\<CaseId>-custody-log.csv,
      - sets the file read-only (a reminder, not a control: an admin can clear the flag).

    Custody mode (-ItemId ...): appends one row to the custody log for a transfer, access, copy,
    verification, return or destruction of an existing item.

    The script never copies, moves or deletes evidence, and never changes file content.
    It does not replace a signed paper form where a client or a court needs one. It keeps the log consistent.

    Evidence is CONFIDENTIAL client data. Keep <CaseRoot> on an encrypted volume with access for the
    case team only (chapter section 2.9).

.EXAMPLE
    # WS01 (analyst workstation), Windows PowerShell 5.1, no elevation needed
    .\L2-01-New-EvidenceItem.ps1 -CaseId INC-2027-001 -CaseRoot C:\Cases\INC-2027-001 `
        -Path C:\Cases\INC-2027-001\evidence\WS02-smbsession-20270112T082610Z.txt `
        -SourceHost WS02 -Description 'Get-SmbSession output, live response' `
        -Method 'Invoke-Command from WS01 as CORP\it.admin' -CollectedBy 'b.tehrani'

.EXAMPLE
    # hand the item over to another person
    .\L2-01-New-EvidenceItem.ps1 -CaseId INC-2027-001 -CaseRoot C:\Cases\INC-2027-001 `
        -ItemId E-003 -Action TRANSFERRED -From 'b.tehrani' -To 's.karimi' -Note 'shift handover 16:00Z, same volume'

.NOTES
    Chapter L2-01, section 3.6. Verify later with L2-01-evidence-verify.py.
    Not executed in the writing environment. Read it before the first run.
    Exit code: 0 on success, terminating error otherwise.
#>
[CmdletBinding(DefaultParameterSetName = 'Add')]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[A-Z]{2,6}-\d{4}-\d{3,5}$')]
    [string]$CaseId,

    [Parameter(Mandatory = $true)]
    [string]$CaseRoot,

    [Parameter(Mandatory = $true, ParameterSetName = 'Add')]
    [string]$Path,

    [Parameter(Mandatory = $true, ParameterSetName = 'Add')]
    [string]$SourceHost,

    [Parameter(Mandatory = $true, ParameterSetName = 'Add')]
    [string]$Description,

    [Parameter(Mandatory = $true, ParameterSetName = 'Add')]
    [string]$Method,

    [Parameter(ParameterSetName = 'Add')]
    [string]$CollectedBy = "$env:USERDOMAIN\$env:USERNAME",

    [Parameter(ParameterSetName = 'Add')]
    [ValidateSet('CONFIDENTIAL', 'CONFIDENTIAL-PERSONAL-DATA', 'INTERNAL')]
    [string]$Sensitivity = 'CONFIDENTIAL',

    [Parameter(Mandatory = $true, ParameterSetName = 'Custody')]
    [ValidatePattern('^E-\d{3,}$')]
    [string]$ItemId,

    [Parameter(Mandatory = $true, ParameterSetName = 'Custody')]
    [ValidateSet('TRANSFERRED', 'ACCESSED', 'COPIED', 'VERIFIED', 'RETURNED', 'DESTROYED')]
    [string]$Action,

    [Parameter(Mandatory = $true, ParameterSetName = 'Custody')]
    [string]$From,

    [Parameter(Mandatory = $true, ParameterSetName = 'Custody')]
    [string]$To,

    [Parameter(Mandatory = $true, ParameterSetName = 'Custody')]
    [string]$Note
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $CaseRoot -PathType Container)) {
    throw "Case root not found: $CaseRoot"
}
$root        = (Resolve-Path -LiteralPath $CaseRoot).ProviderPath.TrimEnd('\')
$evidenceDir = Join-Path $root 'evidence'
$evidenceLog = Join-Path $root "$CaseId-evidence-log.csv"
$custodyLog  = Join-Path $root "$CaseId-custody-log.csv"
$nowUtc      = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
$recordedBy  = "$env:USERDOMAIN\$env:USERNAME"

function Add-CustodyRow {
    param([string]$Item, [string]$Act, [string]$Src, [string]$Dst, [string]$Text)
    $row = [pscustomobject]@{
        utc         = $nowUtc
        case_id     = $CaseId
        item_id     = $Item
        action      = $Act
        from        = $Src
        to          = $Dst
        note        = $Text
        recorded_by = $recordedBy
    }
    $row | Export-Csv -LiteralPath $custodyLog -Append -NoTypeInformation -Encoding UTF8
}

if ($PSCmdlet.ParameterSetName -eq 'Custody') {
    if (-not (Test-Path -LiteralPath $evidenceLog)) { throw "Evidence log not found: $evidenceLog" }
    $known = @(Import-Csv -LiteralPath $evidenceLog | Where-Object { $_.item_id -eq $ItemId })
    if ($known.Count -eq 0) { throw "Item $ItemId is not in $evidenceLog. Register it first." }
    Add-CustodyRow -Item $ItemId -Act $Action -Src $From -Dst $To -Text $Note
    Write-Host "$nowUtc  $CaseId  $ItemId  $Action  $From -> $To"
    exit 0
}

# ---- Add mode ----
if (-not (Test-Path -LiteralPath $evidenceDir -PathType Container)) {
    throw "Create $evidenceDir first and collect evidence into it."
}
if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "File not found: $Path" }
$file = Get-Item -LiteralPath $Path
$full = $file.FullName
if (-not $full.StartsWith($evidenceDir + '\', [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "The file must be inside $evidenceDir. Collect or copy it there first, then register it."
}
$relative = $full.Substring($root.Length + 1)

$existing = @()
if (Test-Path -LiteralPath $evidenceLog) { $existing = @(Import-Csv -LiteralPath $evidenceLog) }
$dup = @($existing | Where-Object { $_.relative_path -eq $relative })
if ($dup.Count -gt 0) {
    throw "Already registered as $($dup[0].item_id). An item is registered once. Use -ItemId with -Action VERIFIED instead."
}

$hash  = (Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash.ToLowerInvariant()
$newId = 'E-{0:d3}' -f ($existing.Count + 1)

$item = [pscustomobject]@{
    item_id       = $newId
    case_id       = $CaseId
    collected_utc = $nowUtc
    source_host   = $SourceHost
    description   = $Description
    method        = $Method
    collected_by  = $CollectedBy
    relative_path = $relative
    size_bytes    = $file.Length
    sha256        = $hash
    sensitivity   = $Sensitivity
}
$item | Export-Csv -LiteralPath $evidenceLog -Append -NoTypeInformation -Encoding UTF8
Add-CustodyRow -Item $newId -Act 'COLLECTED' -Src $SourceHost -Dst $CollectedBy -Text $Method

Set-ItemProperty -LiteralPath $full -Name IsReadOnly -Value $true

Write-Host ("{0}  {1}  {2}  {3} bytes  sha256 {4}" -f $nowUtc, $newId, $relative, $file.Length, $hash)
Write-Host "Logged in $evidenceLog and $custodyLog"
Write-Host 'Note: collected_utc is the time of registration. If the data was captured earlier, say so in -Description.'
