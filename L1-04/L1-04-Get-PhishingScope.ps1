<#
.SYNOPSIS
  L1-04 : Use Exchange message tracking logs to find every recipient and delivery outcome of a phish.

.DESCRIPTION
  Runs Get-MessageTrackingLog on all transport servers, filtered by the phishing Message-ID (best),
  or by sender + subject + time window. Produces, per recipient: the EventId chain (RECEIVE -> DELIVER /
  FAIL / DEFER / DROP) so you know who actually received it in their mailbox versus who was only queued
  or had it blocked. This is the "scope" step: containment is only as good as this list.

  Run in the Exchange Management Shell on EX01 (Exchange Server SE), or in a remote PowerShell session
  to EX01 with the Exchange cmdlets available. Read-only: this script does NOT delete anything.
  Use L1-04-Remove-PhishingMessage.ps1 for removal, after this report is reviewed.

.PARAMETER MessageId
  The SMTP Message-ID of the phishing message, including the angle brackets, e.g.
  '<a1b2c3d4e5f6a7b8@corp-internal-billing.com>'. Preferred, because it is exact and server-independent.

.PARAMETER Sender
  Fallback filter when the Message-ID is unknown: the envelope/From sender address.

.PARAMETER Subject
  Fallback filter: a substring of the subject (MessageSubject is a substring match).

.PARAMETER Start
  Start of the search window. Message tracking Start/End use the host's short-date Regional format;
  the log's own date-time is UTC. Pass a [datetime] to avoid format ambiguity.

.PARAMETER End
  End of the window (exclusive).

.EXAMPLE
  .\L1-04-Get-PhishingScope.ps1 -MessageId '<a1b2c3d4e5f6a7b8@corp-internal-billing.com>' `
      -Start (Get-Date '2026-12-10T08:00:00Z') -End (Get-Date '2026-12-10T12:00:00Z')

.EXAMPLE
  .\L1-04-Get-PhishingScope.ps1 -Sender 'billing@corp-internal-billing.com' `
      -Subject 'INV-2026-0912' -Start (Get-Date '2026-12-10T08:00') -End (Get-Date '2026-12-10T12:00')

.NOTES
  - Get-MessageTrackingLog is on-premises only and applies to Exchange 2010-2019 and SE.
  - ResultSize default is 1000; this script forces Unlimited so a large wave is not silently truncated.
  - Relevant EventId values: RECEIVE (arrived at transport), DELIVER (into a mailbox, source STOREDRIVER),
    FAIL, DEFER, DROP, REDIRECT. A recipient with DELIVER has the message in their mailbox now.
  - NOT run in the authoring environment. ASCII only.
#>
[CmdletBinding(DefaultParameterSetName='ById')]
param(
  [Parameter(Mandatory, ParameterSetName='ById')]   [string]   $MessageId,
  [Parameter(Mandatory, ParameterSetName='ByQuery')] [string]  $Sender,
  [Parameter(ParameterSetName='ByQuery')]            [string]  $Subject,
  [Parameter(Mandatory)] [datetime] $Start,
  [Parameter(Mandatory)] [datetime] $End,
  [string] $OutCsv = ".\L1-04-scope-$(Get-Date -Format yyyyMMdd-HHmmss).csv"
)

if (-not (Get-Command Get-MessageTrackingLog -ErrorAction SilentlyContinue)) {
  throw "Get-MessageTrackingLog not found. Run this in the Exchange Management Shell on EX01."
}

# Every Mailbox/Edge Transport server keeps its own logs - query all of them.
$servers = Get-TransportService | Select-Object -ExpandProperty Name
Write-Host ("Transport servers to query : {0}" -f ($servers -join ', ')) -ForegroundColor Cyan

$all = foreach ($srv in $servers) {
  $common = @{ Server = $srv; Start = $Start; End = $End; ResultSize = 'Unlimited' }
  if ($PSCmdlet.ParameterSetName -eq 'ById') {
    Get-MessageTrackingLog @common -MessageId $MessageId
  } else {
    $q = @{ Sender = $Sender }
    if ($Subject) { $q['MessageSubject'] = $Subject }
    Get-MessageTrackingLog @common @q
  }
}

if (-not $all) { Write-Warning "No message tracking entries matched. Widen the window or check the Message-ID."; return }

# One row per recipient per event. Expand multi-recipient rows.
$rows = foreach ($e in $all) {
  $recips = @($e.Recipients)
  if (-not $recips) { $recips = @('-') }
  foreach ($r in $recips) {
    [pscustomobject]@{
      TimestampUtc = $e.Timestamp.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
      Server       = $e.ServerHostname
      EventId      = $e.EventId
      Source       = $e.Source
      Recipient    = $r
      Sender       = $e.Sender
      MessageId    = $e.MessageId
      ClientIp     = $e.ClientIp
      Subject      = $e.MessageSubject
      RecipStatus  = ($e.RecipientStatus -join '|')
    }
  }
}

# Scope summary: the final outcome per recipient (DELIVER means it is in the mailbox now).
Write-Host ""
Write-Host "==== recipient outcomes ====" -ForegroundColor Cyan
$byRecip = $rows | Where-Object Recipient -ne '-' | Group-Object Recipient
foreach ($g in ($byRecip | Sort-Object Name)) {
  $events = ($g.Group | Sort-Object TimestampUtc | Select-Object -ExpandProperty EventId) -join ' -> '
  $delivered = $g.Group.EventId -contains 'DELIVER'
  $color = if ($delivered) { 'Red' } else { 'Yellow' }
  Write-Host ("  {0,-35} {1}" -f $g.Name, $events) -ForegroundColor $color
}

$deliveredRecips = ($rows | Where-Object EventId -eq 'DELIVER' | Select-Object -ExpandProperty Recipient -Unique)
Write-Host ""
Write-Host ("Distinct recipients seen      : {0}" -f ($byRecip.Count)) -ForegroundColor Cyan
Write-Host ("Recipients with DELIVER (in mailbox now, need removal) : {0}" -f ($deliveredRecips.Count)) -ForegroundColor Red
$deliveredRecips | ForEach-Object { Write-Host ("   {0}" -f $_) }

$rows | Sort-Object TimestampUtc | Export-Csv -NoTypeInformation -Encoding UTF8 -Path $OutCsv
Write-Host ""
Write-Host ("Full event rows written to : {0}" -f (Resolve-Path -LiteralPath $OutCsv)) -ForegroundColor Green
Write-Host "Feed the DELIVER list into L1-04-Remove-PhishingMessage.ps1 after the ticket is reviewed." -ForegroundColor Green
