<#
.SYNOPSIS
  L2-09 : Vulnerability management
  Quick context for one or more CVEs during triage: CISA KEV status and FIRST EPSS score.

.DESCRIPTION
  - KEV: downloads the KEV JSON (CISA feed, GitHub mirror as fallback) or reads a local copy (-KevJson).
  - EPSS: one call to https://api.first.org/data/v1/epss?cve=... (fields epss, percentile, date; values are
    strings in the API response, converted here).
  Only CVE IDs leave the machine. Never add host names, IPs or client names to these requests.
  Lab note: the lab has no Internet outside the FW01 build window (L1-03). Run this on a machine with Internet,
  or with -KevJson and -Offline on a downloaded copy.

.PARAMETER Cve
  One or more CVE IDs.
.PARAMETER KevJson
  Path to a local known_exploited_vulnerabilities.json.
.PARAMETER Offline
  Skip the EPSS API call.

.EXAMPLE
  .\L2-09-Get-CveContext.ps1 -Cve CVE-2025-0411,CVE-2024-11477
  .\L2-09-Get-CveContext.ps1 -Cve CVE-2024-6387 -KevJson .\known_exploited_vulnerabilities.json -Offline

.NOTES
  Windows PowerShell 5.1 or PowerShell 7. Not executed in the writing environment.
  KEV fields used: cveID, dateAdded, dueDate, knownRansomwareCampaignUse, vulnerabilityName (checked 2026-12-13).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string[]]$Cve,
    [string]$KevJson,
    [switch]$Offline
)

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$headers = @{ 'User-Agent' = 'L2-09-Get-CveContext/1.0' }
$Cve = $Cve | ForEach-Object { $_.Trim().ToUpper() } | Where-Object { $_ -match '^CVE-\d{4}-\d{4,}$' }
if (-not $Cve) { throw 'No valid CVE IDs (format CVE-YYYY-NNNN).' }

# --- KEV
if ($KevJson) {
    $kev = Get-Content -Raw -Path $KevJson | ConvertFrom-Json
} else {
    $kev = $null
    foreach ($u in 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
                   'https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json') {
        try { $kev = Invoke-RestMethod -Uri $u -Headers $headers -TimeoutSec 60; break }
        catch { Write-Warning "KEV download failed from $u : $($_.Exception.Message)" }
    }
    if (-not $kev) { throw 'KEV not available.' }
}
$kevIndex = @{}
foreach ($v in $kev.vulnerabilities) { $kevIndex[$v.cveID] = $v }
Write-Verbose "KEV catalogVersion $($kev.catalogVersion), count $($kev.count)"

# --- EPSS
$epss = @{}
if (-not $Offline) {
    $resp = Invoke-RestMethod -Uri ("https://api.first.org/data/v1/epss?cve=" + ($Cve -join ',')) -Headers $headers -TimeoutSec 60
    foreach ($row in $resp.data) { $epss[$row.cve] = $row }
}

foreach ($id in $Cve) {
    $k = $kevIndex[$id]
    $e = $epss[$id]
    [pscustomobject]@{
        CVE             = $id
        InKEV           = [bool]$k
        KevDateAdded    = if ($k) { $k.dateAdded } else { '-' }
        Ransomware      = if ($k) { $k.knownRansomwareCampaignUse } else { '-' }
        EPSS            = if ($e) { [double]$e.epss } else { $null }
        EPSSPercentile  = if ($e) { [double]$e.percentile } else { $null }
        EPSSDate        = if ($e) { $e.date } else { '-' }
        Name            = if ($k) { $k.vulnerabilityName } else { '-' }
        KevCatalog      = $kev.catalogVersion
    }
}
