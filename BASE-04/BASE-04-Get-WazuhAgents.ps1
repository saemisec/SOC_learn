<#
.SYNOPSIS
    BASE-04 : Scripting for analysts - call the Wazuh server API from PowerShell 5.1 or 7:
    log in, list agents (optionally by status), and log out.

.DESCRIPTION
    Same flow as BASE-04-wazuh-api.py, for analysts who live in PowerShell:
      POST /security/user/authenticate   (HTTP Basic)  -> data.token (JWT, default lifetime 900 s)
      GET  /agents?status=...&select=... (Bearer token) -> data.affected_items
      DELETE /security/user/authenticate                -> logout
    Endpoints verified against the Wazuh v4.14.11 OpenAPI spec.

    PowerShell 5.1 vs 7 differences handled here:
      * TLS: 5.1 on older systems may not offer TLS 1.2 by default -> forced below.
      * Self-signed lab certificate: 7 has -SkipCertificateCheck; 5.1 does not, it needs a
        ServicePointManager callback. Both are LAB ONLY (-InsecureLab). The right fix is to trust the
        lab root CA (root-ca.pem from wazuh-certificates.tar) in the Windows certificate store.
      * Basic auth: the Authorization header is built by hand. In 5.1, -Credential is not sent until
        the server asks for it; building the header works the same way in both versions.

    Credentials: from environment variables WAZUH_API_USER / WAZUH_API_PASS, or Get-Credential if they
    are not set. Never write the password in the script or in your shell history.

.EXAMPLE
    # analyst workstation, PowerShell 7, lab CA already trusted
    $env:WAZUH_API_USER = 'soc-reader'; $env:WAZUH_API_PASS = Read-Host 'API password'
    .\BASE-04-Get-WazuhAgents.ps1 -Status disconnected,never_connected | Format-Table -AutoSize
.EXAMPLE
    # export for the shift report
    .\BASE-04-Get-WazuhAgents.ps1 | Export-Csv C:\IR\agents.csv -NoTypeInformation -Encoding UTF8
.EXAMPLE
    # Windows PowerShell 5.1, self-signed lab cert, interactive credential prompt
    .\BASE-04-Get-WazuhAgents.ps1 -ApiUrl https://10.10.10.50:55000 -InsecureLab
#>
[CmdletBinding()]
param(
    [string]$ApiUrl = 'https://10.10.10.50:55000',
    [ValidateSet('active', 'pending', 'never_connected', 'disconnected')][string[]]$Status,
    [string]$Select = 'id,name,ip,status,os.name,version,lastKeepAlive',
    [switch]$InsecureLab
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$ps7 = $PSVersionTable.PSVersion.Major -ge 6

if (-not $ps7) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    if ($InsecureLab) {
        Write-Warning 'TLS certificate validation disabled for this session (LAB ONLY).'
        [Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }
    }
}

function Invoke-Wazuh {
    param([string]$Method, [string]$Path, [hashtable]$Headers)
    $p = @{ Method = $Method; Uri = "$ApiUrl$Path"; Headers = $Headers }
    if ($ps7 -and $InsecureLab) { $p['SkipCertificateCheck'] = $true }
    if ($ps7 -and $ApiUrl.StartsWith('http://')) { $p['AllowUnencryptedAuthentication'] = $true }  # mock/test only
    Invoke-RestMethod @p
}

# ---- credentials
$user = $env:WAZUH_API_USER
$pass = $env:WAZUH_API_PASS
if (-not $user -or -not $pass) {
    $cred = Get-Credential -Message 'Wazuh API (read-only user)'
    $user = $cred.UserName
    $pass = $cred.GetNetworkCredential().Password
}
$basic = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("${user}:${pass}"))
$pass = $null

# ---- login
try {
    $login = Invoke-Wazuh -Method Post -Path '/security/user/authenticate' -Headers @{ Authorization = "Basic $basic" }
} catch {
    throw "Login failed: $($_.Exception.Message). Wrong credentials, or the IP is blocked after too many failures (block_time)."
}
$auth = @{ Authorization = "Bearer $($login.data.token)" }

# ---- list agents, paged (limit 500 per call, as the API recommends)
try {
    $q = "select=$Select&limit=500"
    if ($Status) { $q += "&status=" + ($Status -join ',') }
    $all = @()
    $offset = 0
    do {
        $r = Invoke-Wazuh -Method Get -Path "/agents?$q&offset=$offset" -Headers $auth
        $all += @($r.data.affected_items)
        $offset += @($r.data.affected_items).Count
    } while (@($r.data.affected_items).Count -gt 0 -and $offset -lt $r.data.total_affected_items)

    # Output objects, not Format-Table text: the caller can sort, filter or Export-Csv them.
    $all | Select-Object id, name, ip, status,
        @{ n = 'os'; e = { if ($_.PSObject.Properties['os']) { $_.os.name } else { '-' } } },
        version, lastKeepAlive
    Write-Verbose ("{0} agents" -f $all.Count)
} finally {
    try { Invoke-Wazuh -Method Delete -Path '/security/user/authenticate' -Headers $auth | Out-Null } catch { }
}
