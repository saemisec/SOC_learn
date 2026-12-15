<#
.SYNOPSIS
  L1-04 : Remove a phishing message from mailboxes, choosing the method that fits the Exchange version.

.DESCRIPTION
  Two supported removal paths on on-premises Exchange (2016 / 2019 / SE):

   1. Compliance search purge (RECOMMENDED on 2016/2019/SE).
      New-ComplianceSearch -> Start-ComplianceSearch -> New-ComplianceSearchAction -Purge
      -PurgeType SoftDelete. Items move to Recoverable Items (recoverable until retention expires),
      which is the defensible, reversible choice for evidence handling.
      Requires the Mailbox Search management role (Discovery Management role group).
      Limit: a maximum of 10 items per mailbox are removed per purge action; re-run if more remain.

   2. Search-Mailbox -DeleteContent (LEGACY; still present on-premises, removed from the cloud).
      Permanently deletes from the source mailbox. Requires the Mailbox Import Export role.
      Use only when compliance search is unavailable, and always run -EstimateResultOnly / -LogOnly first.

  This script defaults to method 1 and will NOT purge unless you pass -Execute. Without -Execute it only
  estimates/reports. It never touches the body or any URL. Run in the Exchange Management Shell on EX01.

.PARAMETER SearchQuery
  KQL for the content search, e.g.
    'subject:"INV-2026-0912" AND from:billing@corp-internal-billing.com AND received:2026-12-10'

.PARAMETER Method
  Compliance (default) or SearchMailbox.

.PARAMETER Execute
  Actually perform the purge/delete. Omit for a dry run (estimate only).

.PARAMETER Name
  Name of the compliance search object (method 1).

.EXAMPLE
  # Dry run first - always:
  .\L1-04-Remove-PhishingMessage.ps1 -SearchQuery 'subject:"INV-2026-0912" AND from:billing@corp-internal-billing.com'

.EXAMPLE
  # After review, purge (soft delete, reversible):
  .\L1-04-Remove-PhishingMessage.ps1 -SearchQuery 'subject:"INV-2026-0912" AND from:billing@corp-internal-billing.com' -Execute

.NOTES
  - Evidence first: before removal, export a copy for the case (compliance search can copy to a
    discovery mailbox; or keep the original .eml you already saved). Removal is a containment action -
    record who ran it and at what UTC time in the ticket ACTIONS section.
  - NOT run in the authoring environment. Verify role assignments and cmdlet availability in your lab.
  - ASCII only.
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory)] [string] $SearchQuery,
  [ValidateSet('Compliance','SearchMailbox')] [string] $Method = 'Compliance',
  [switch] $Execute,
  [string] $Name = "L1-04-phish-$(Get-Date -Format yyyyMMdd-HHmmss)"
)

Write-Host ("Method      : {0}" -f $Method) -ForegroundColor Cyan
Write-Host ("Query       : {0}" -f $SearchQuery)
Write-Host ("Execute     : {0}" -f $Execute.IsPresent) -ForegroundColor ($(if($Execute){'Red'}else{'Yellow'}))

if ($Method -eq 'Compliance') {
  if (-not (Get-Command New-ComplianceSearch -ErrorAction SilentlyContinue)) {
    throw "Compliance search cmdlets not found. Ensure the Mailbox Search role is assigned and you are in the EMS on EX01."
  }
  Write-Host "`n[1/3] Creating compliance search covering all mailboxes..." -ForegroundColor Cyan
  New-ComplianceSearch -Name $Name -ExchangeLocation All -ContentMatchQuery $SearchQuery | Out-Null
  Write-Host "[2/3] Starting search..." -ForegroundColor Cyan
  Start-ComplianceSearch -Identity $Name
  do { Start-Sleep -Seconds 5; $s = Get-ComplianceSearch -Identity $Name } while ($s.Status -ne 'Completed')
  Write-Host ("      items matched : {0}  size : {1}" -f $s.Items, $s.Size) -ForegroundColor Yellow

  if (-not $Execute) {
    Write-Host "`nDRY RUN. Review the matched count above, then re-run with -Execute to purge." -ForegroundColor Yellow
    return
  }
  Write-Host "`n[3/3] Purging (SoftDelete, max 10 items/mailbox per action; re-run if items remain)..." -ForegroundColor Red
  New-ComplianceSearchAction -SearchName $Name -Purge -PurgeType SoftDelete -Confirm:$false | Out-Null
  do { Start-Sleep -Seconds 5; $a = Get-ComplianceSearchAction -Identity "$($Name)_Purge" } while ($a.Status -ne 'Completed')
  Write-Host ("Purge action status : {0}" -f $a.Status) -ForegroundColor Green
  Write-Host "Items are in Recoverable Items (reversible until retention expires)." -ForegroundColor Green
}
else {
  if (-not (Get-Command Search-Mailbox -ErrorAction SilentlyContinue)) {
    throw "Search-Mailbox not found. Ensure the Mailbox Import Export role is assigned (for -DeleteContent)."
  }
  $targets = Get-Mailbox -ResultSize Unlimited
  if (-not $Execute) {
    Write-Host "`nDRY RUN (-EstimateResultOnly across all mailboxes)..." -ForegroundColor Yellow
    foreach ($m in $targets) {
      $r = Search-Mailbox -Identity $m.Identity -SearchQuery $SearchQuery -EstimateResultOnly -ErrorAction SilentlyContinue
      if ($r.ResultItemsCount -gt 0) { Write-Host ("  {0,-35} {1} item(s)" -f $m.PrimarySmtpAddress, $r.ResultItemsCount) }
    }
    Write-Host "`nRe-run with -Execute to delete (permanent)." -ForegroundColor Yellow
    return
  }
  Write-Host "`nDeleting with -DeleteContent (PERMANENT) ..." -ForegroundColor Red
  foreach ($m in $targets) {
    Search-Mailbox -Identity $m.Identity -SearchQuery $SearchQuery -DeleteContent -Force -ErrorAction SilentlyContinue | Out-Null
  }
  Write-Host "Done. Record this containment action (who/when UTC) in the ticket." -ForegroundColor Green
}
