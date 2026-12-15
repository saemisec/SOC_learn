<#
.SYNOPSIS
  L1-04 : Parse a raw email header and summarise the Received chain, auth results and sender alignment.

.DESCRIPTION
  Reads a saved .eml or a .txt that contains the full internet header (everything above the blank line
  that separates headers from the body). It does NOT open the body, run script, or fetch any URL.
  Use it on the analyst workstation or on SRV-LNX01 (PowerShell 7). Output is a plain summary you can
  paste into the ticket EVIDENCE section.

  Why this exists: reading a header by hand is correct but slow and easy to get wrong under time
  pressure. This script does the mechanical part (ordering the Received hops, pulling SPF/DKIM/DMARC
  out of Authentication-Results, comparing the From domain with the envelope and the DKIM d= domain).
  The analyst still makes the verdict.

.PARAMETER Path
  Path to the .eml / .txt file holding the raw header.

.EXAMPLE
  pwsh ./L1-04-Analyze-EmailHeader.ps1 -Path .\Invoice_INV-2026-0912.eml

.NOTES
  - Header folding (RFC 5322): a header line continued on the next line starts with a space or tab.
    This script unfolds before parsing.
  - The Received chain is read BOTTOM-UP: the lowest Received is the first (earliest) hop.
  - This script was NOT run in the authoring environment. Test it in your lab. ASCII only.
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory)] [string] $Path
)

if (-not (Test-Path -LiteralPath $Path)) { throw "File not found: $Path" }

# Read the header block only: stop at the first empty line (headers/body separator).
$raw = Get-Content -LiteralPath $Path -Raw
$headerBlock = ($raw -split "`r?`n`r?`n", 2)[0]

# Unfold folded header lines (continuation lines begin with whitespace).
$unfolded = [System.Text.RegularExpressions.Regex]::Replace($headerBlock, "`r?`n[ `t]+", " ")
$lines = $unfolded -split "`r?`n" | Where-Object { $_ -match '^\S+?:' }

function Get-HeaderValues {
  param([string]$Name)
  $lines | Where-Object { $_ -match "^(?i)$([regex]::Escape($Name)):\s*(.*)$" } |
    ForEach-Object { ($_ -replace "^(?i)$([regex]::Escape($Name)):\s*", '').Trim() }
}

function Get-DomainFromAddress {
  param([string]$Value)
  if ($Value -match '<([^>]+)>') { $Value = $Matches[1] }
  if ($Value -match '([^@\s<>]+)@([^@\s<>]+)') { return $Matches[2].ToLower() }
  return $null
}

Write-Host "==================== L1-04 header summary ====================" -ForegroundColor Cyan
Write-Host ("file        : {0}" -f (Resolve-Path -LiteralPath $Path))

$from        = (Get-HeaderValues 'From')        | Select-Object -First 1
$replyTo     = (Get-HeaderValues 'Reply-To')    | Select-Object -First 1
$returnPath  = (Get-HeaderValues 'Return-Path') | Select-Object -First 1
$subject     = (Get-HeaderValues 'Subject')     | Select-Object -First 1
$messageId   = (Get-HeaderValues 'Message-ID')  | Select-Object -First 1
$date        = (Get-HeaderValues 'Date')        | Select-Object -First 1

$fromDomain   = Get-DomainFromAddress $from
$returnDomain = Get-DomainFromAddress $returnPath
$replyDomain  = Get-DomainFromAddress $replyTo

Write-Host ""
Write-Host "--- identity headers ---" -ForegroundColor Yellow
Write-Host ("From        : {0}" -f $from)
Write-Host ("  -> domain : {0}" -f $fromDomain)
Write-Host ("Reply-To    : {0}  (domain {1})" -f ($replyTo    ?? '-'), ($replyDomain  ?? '-'))
Write-Host ("Return-Path : {0}  (domain {1})" -f ($returnPath ?? '-'), ($returnDomain ?? '-'))
Write-Host ("Subject     : {0}" -f $subject)
Write-Host ("Date        : {0}" -f $date)
Write-Host ("Message-ID  : {0}" -f $messageId)

# --- Alignment checks (the From header domain is what the user sees; it must line up with authenticated identities) ---
Write-Host ""
Write-Host "--- alignment (visible From vs authenticated identities) ---" -ForegroundColor Yellow
if ($fromDomain -and $returnDomain) {
  $spfAligned = ($fromDomain -eq $returnDomain) -or $returnDomain.EndsWith(".$fromDomain")
  Write-Host ("From vs Return-Path (SPF alignment basis) : {0}" -f ($(if($spfAligned){'aligned'}else{'NOT aligned'})))
}
if ($fromDomain -and $replyDomain -and ($fromDomain -ne $replyDomain)) {
  Write-Host ("Reply-To points to a DIFFERENT domain than From : {0}" -f $replyDomain) -ForegroundColor Red
}

# --- Authentication-Results ---
Write-Host ""
Write-Host "--- Authentication-Results ---" -ForegroundColor Yellow
$ar = Get-HeaderValues 'Authentication-Results'
if (-not $ar) { Write-Host "none present (upstream did not stamp A-R - treat SPF/DKIM/DMARC as unknown)" -ForegroundColor Red }
foreach ($a in $ar) {
  foreach ($mech in 'spf','dkim','dmarc','compauth') {
    if ($a -match "(?i)\b$mech=([a-z]+)") {
      $res = $Matches[1].ToLower()
      $color = switch ($res) { 'pass' {'Green'} {$_ -in 'fail','softfail','permerror','temperror','none'} {'Red'} default {'Yellow'} }
      Write-Host ("  {0,-9}: {1}" -f $mech, $res) -ForegroundColor $color
    }
  }
  if ($a -match '(?i)header\.d=([^\s;]+)') { Write-Host ("  dkim d= : {0}" -f $Matches[1]) }
}

# --- Received chain, earliest first ---
Write-Host ""
Write-Host "--- Received chain (earliest hop first) ---" -ForegroundColor Yellow
$received = Get-HeaderValues 'Received'
[array]::Reverse($received)
$i = 0
foreach ($r in $received) {
  $i++
  $ip = $null
  if ($r -match '(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})') { $ip = $Matches[1] }
  $ts = $null
  if ($r -match ';\s*(.+)$') { $ts = $Matches[1].Trim() }
  $compact = ($r -replace '\s+', ' ')
  if ($compact.Length -gt 140) { $compact = $compact.Substring(0,140) + ' ...' }
  Write-Host ("  hop {0}: ip={1,-15} time={2}" -f $i, ($ip ?? '-'), ($ts ?? '-'))
  Write-Host ("        {0}" -f $compact) -ForegroundColor DarkGray
}
Write-Host ""
Write-Host "First external Received hop (lowest/earliest that is not your own infrastructure) is the" -ForegroundColor Yellow
Write-Host "best candidate for the true sending IP. Headers below the first trusted hop can be forged." -ForegroundColor Yellow
Write-Host "==============================================================" -ForegroundColor Cyan
