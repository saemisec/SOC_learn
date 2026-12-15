<#
.SYNOPSIS
    L2-08: read-only evidence collection for a suspected business email compromise in one Microsoft 365 mailbox.

.DESCRIPTION
    Collects, for one user, the evidence that playbook PB-03 (L2-08-playbook-bec.md) steps B and C ask for:
      Exchange Online : inbox rules (including hidden), mailbox forwarding, mailbox and Send-As permissions,
                        organisation outbound forwarding policies, transport rules, remote domain auto-forward.
      Microsoft Graph : user object, registered authentication methods, OAuth2 delegated grants of the user,
                        interactive sign-ins (v1.0), non-interactive sign-ins (beta), directory audits initiated by the user.
      Unified audit log : Search-UnifiedAuditLog (retiring, see below) or the Graph AuditLogQuery API (-UseAuditLogQuery).
    Every output is a JSON file under <CaseRoot>\evidence\cloud\, with SHA256 in a manifest. If -EvidenceScript points
    to L2-01-New-EvidenceItem.ps1, each file is also registered in the case evidence log (chain of custody, L2-01).

    The script NEVER changes the tenant: only Get-* cmdlets, GET requests, and (for -UseAuditLogQuery) the creation
    of an audit search job, which is itself audited. Containment is a separate, approved step (PB-03 step D).

    Requirements (client tenant, not the L1-03 lab - the lab has no tenant):
      - PowerShell 7.4+ ; modules ExchangeOnlineManagement 3.x and Microsoft.Graph (Authentication, Users,
        Identity.SignIns, Reports) installed from the PowerShell Gallery.
      - Exchange role with View-Only Audit Logs and View-Only Recipients (or equivalent).
      - Graph delegated scopes: User.Read.All, UserAuthenticationMethod.Read.All, AuditLog.Read.All,
        Directory.Read.All, DelegatedPermissionGrant.Read.All; for -UseAuditLogQuery also AuditLogsQuery.Read.All.
      - Sign-in logs through Graph need at least one Entra ID P1 or P2 licence in the tenant; retention is 7 days on
        Free and 30 days on P1/P2 (Microsoft Learn, data retention). Collect EARLY.
    Search-UnifiedAuditLog: Microsoft announced its retirement (MC1505599, October 2026) with migration to the Graph
    AuditLogQuery API before 15 October 2027. Use -UseAuditLogQuery where available. API version and permission name
    of AuditLogQuery were taken from secondary sources for this chapter: verify (section 10.4).

    DATA SENSITIVITY: the output contains mail subjects, IPs, user names and possibly message IDs of a client.
    CONFIDENTIAL. Keep <CaseRoot> on an encrypted volume (L2-01 section 2.9). Do not upload it to public services.

.PARAMETER UserPrincipalName
    The suspected mailbox, e.g. n.jafari@corp.example.

.PARAMETER Start / End
    UTC window. Default: last 30 days to now. Sign-in data older than the tenant retention is simply not returned.

.EXAMPLE
    # analyst workstation, PowerShell 7, as an account with the roles above
    .\L2-08-Get-BECTriage.ps1 -UserPrincipalName n.jafari@corp.example -CaseId INC-2027-007 `
        -CaseRoot C:\Cases\INC-2027-007 -Start '2027-02-20T00:00:00Z' -End '2027-03-02T12:00:00Z' `
        -EvidenceScript ..\L2-01\L2-01-New-EvidenceItem.ps1 -CollectedBy b.tehrani

.NOTES
    Chapter L2-08, sections 3.11 and 4. Not executed in the writing environment (no tenant). Read before first run.
    Exit code: 0 when every collector ran; 1 when at least one collector failed (see the manifest, column Status).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$UserPrincipalName,
    [Parameter(Mandatory = $true)][ValidatePattern('^[A-Z]{2,6}-\d{4}-\d{3,5}$')][string]$CaseId,
    [Parameter(Mandatory = $true)][string]$CaseRoot,
    [datetime]$Start = (Get-Date).ToUniversalTime().AddDays(-30),
    [datetime]$End = (Get-Date).ToUniversalTime(),
    [switch]$UseAuditLogQuery,
    [string]$GraphAuditVersion = 'v1.0',
    [string]$EvidenceScript,
    [string]$CollectedBy = $env:USERNAME
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$Start = $Start.ToUniversalTime(); $End = $End.ToUniversalTime()
$outDir = Join-Path $CaseRoot 'evidence\cloud'
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
$short = ($UserPrincipalName -split '@')[0]
$manifest = [System.Collections.Generic.List[object]]::new()
$failed = 0

function Save-Evidence {
    param([string]$Name, [scriptblock]$Collector, [string]$Description)
    $file = Join-Path $outDir ("{0}-{1}-{2}.json" -f $short, $Name, $stamp)
    $status = 'OK'; $count = 0
    try {
        $data = & $Collector
        $count = @($data).Count
        $data | ConvertTo-Json -Depth 12 | Set-Content -Path $file -Encoding utf8
    } catch {
        $status = "FAILED: $($_.Exception.Message)"
        "collector failed: $($_.Exception.Message)" | Set-Content -Path $file -Encoding utf8
        $script:failed++
    }
    $hash = (Get-FileHash -Path $file -Algorithm SHA256).Hash
    $script:manifest.Add([pscustomobject]@{
        File = Split-Path $file -Leaf; Items = $count; SHA256 = $hash; Status = $status
        CollectedUtc = (Get-Date).ToUniversalTime().ToString('o'); Description = $Description })
    Write-Host ("{0,-38} {1,6} items  {2}" -f $Name, $count, $status)
    if ($status -eq 'OK' -and $EvidenceScript) {
        & $EvidenceScript -CaseId $CaseId -CaseRoot $CaseRoot -Path $file -SourceHost 'Microsoft 365 tenant' `
            -Description $Description -Method "L2-08-Get-BECTriage.ps1 as $CollectedBy" -CollectedBy $CollectedBy
    }
}

Write-Host "Connecting (interactive sign-in, use the analyst account, not the suspected user)..."
Import-Module ExchangeOnlineManagement
Import-Module Microsoft.Graph.Authentication
Connect-ExchangeOnline -ShowBanner:$false
$scopes = @('User.Read.All', 'UserAuthenticationMethod.Read.All', 'AuditLog.Read.All', 'Directory.Read.All',
            'DelegatedPermissionGrant.Read.All')
if ($UseAuditLogQuery) { $scopes += 'AuditLogsQuery.Read.All' }
Connect-MgGraph -Scopes $scopes -NoWelcome

$isoStart = $Start.ToString('yyyy-MM-ddTHH:mm:ssZ'); $isoEnd = $End.ToString('yyyy-MM-ddTHH:mm:ssZ')

# ------------------------------------------------------------------ Exchange Online
Save-Evidence 'exo-inboxrules' {
    Get-InboxRule -Mailbox $UserPrincipalName -IncludeHidden |
        Select-Object Name, Identity, Enabled, Priority, From, SentTo, SubjectContainsWords, SubjectOrBodyContainsWords,
            BodyContainsWords, ForwardTo, ForwardAsAttachmentTo, RedirectTo, MoveToFolder, DeleteMessage, MarkAsRead,
            StopProcessingRules, Description, RuleIdentity
} 'Inbox rules incl. hidden (Get-InboxRule -IncludeHidden)'

Save-Evidence 'exo-mailbox-forwarding' {
    Get-Mailbox -Identity $UserPrincipalName |
        Select-Object UserPrincipalName, ForwardingSmtpAddress, ForwardingAddress, DeliverToMailboxAndForward,
            AuditEnabled, AuditOwner, WhenChangedUTC
} 'Mailbox-level forwarding and audit settings'

Save-Evidence 'exo-mailbox-permissions' {
    Get-MailboxPermission -Identity $UserPrincipalName |
        Where-Object { -not $_.IsInherited -and $_.User -notlike 'NT AUTHORITY\SELF' } |
        Select-Object Identity, User, AccessRights, Deny
} 'Explicit FullAccess / delegate permissions'

Save-Evidence 'exo-sendas' {
    Get-RecipientPermission -Identity $UserPrincipalName |
        Where-Object { $_.Trustee -notlike 'NT AUTHORITY\SELF' } |
        Select-Object Identity, Trustee, AccessRights
} 'Send-As permissions'

Save-Evidence 'exo-outbound-forwarding-policy' {
    [pscustomobject]@{
        Policies = Get-HostedOutboundSpamFilterPolicy | Select-Object Name, AutoForwardingMode, IsDefault
        Rules    = Get-HostedOutboundSpamFilterRule | Select-Object Name, HostedOutboundSpamFilterPolicy, Priority,
                       State, From, FromMemberOf, SenderDomainIs
        RemoteDomains = Get-RemoteDomain | Select-Object Name, DomainName, AutoForwardEnabled
    }
} 'Org controls on external auto-forwarding (outbound spam policy, remote domains)'

Save-Evidence 'exo-transport-rules' {
    Get-TransportRule | Select-Object Name, State, Priority, Mode, BlindCopyTo, RedirectMessageTo, AddToRecipients,
        CopyTo, SentToScope, FromScope, WhenChanged
} 'Transport (mail flow) rules, organisation wide'

# ------------------------------------------------------------------ Microsoft Graph
Save-Evidence 'graph-user' {
    Invoke-MgGraphRequest -Method GET -OutputType PSObject -Uri ("https://graph.microsoft.com/v1.0/users/{0}?`$select=id,displayName,userPrincipalName,accountEnabled,onPremisesSyncEnabled,lastPasswordChangeDateTime,signInSessionsValidFromDateTime,createdDateTime" -f $UserPrincipalName)
} 'User object (accountEnabled, lastPasswordChangeDateTime, signInSessionsValidFromDateTime)'

Save-Evidence 'graph-auth-methods' {
    (Invoke-MgGraphRequest -Method GET -OutputType PSObject -Uri "https://graph.microsoft.com/v1.0/users/$UserPrincipalName/authentication/methods").value
} 'Registered authentication methods'

Save-Evidence 'graph-oauth2-grants' {
    (Invoke-MgGraphRequest -Method GET -OutputType PSObject -Uri "https://graph.microsoft.com/v1.0/users/$UserPrincipalName/oauth2PermissionGrants").value
} 'Delegated OAuth2 permission grants of the user'

function Get-GraphAll([string]$Uri) {
    $items = [System.Collections.Generic.List[object]]::new()
    while ($Uri) {
        $page = Invoke-MgGraphRequest -Method GET -OutputType PSObject -Uri $Uri
        if ($page.value) { $items.AddRange([object[]]$page.value) }
        $Uri = $page.'@odata.nextLink'
    }
    return $items
}

$f = [uri]::EscapeDataString("userPrincipalName eq '$UserPrincipalName' and createdDateTime ge $isoStart and createdDateTime le $isoEnd")
Save-Evidence 'graph-signins-interactive' {
    Get-GraphAll "https://graph.microsoft.com/v1.0/auditLogs/signIns?`$filter=$f"
} 'Entra interactive sign-ins (Graph v1.0)'

# Non-interactive sign-ins: requested through beta with a signInEventTypes filter (not in v1.0 at time of writing;
# verify, section 10.4). These are where a replayed refresh token shows up.
$fn = [uri]::EscapeDataString("userPrincipalName eq '$UserPrincipalName' and createdDateTime ge $isoStart and createdDateTime le $isoEnd and signInEventTypes/any(t: t eq 'nonInteractiveUser')")
Save-Evidence 'graph-signins-noninteractive' {
    Get-GraphAll "https://graph.microsoft.com/beta/auditLogs/signIns?`$filter=$fn"
} 'Entra non-interactive sign-ins (Graph beta)'

$fa = [uri]::EscapeDataString("initiatedBy/user/userPrincipalName eq '$UserPrincipalName' and activityDateTime ge $isoStart")
Save-Evidence 'graph-directory-audits' {
    Get-GraphAll "https://graph.microsoft.com/v1.0/auditLogs/directoryAudits?`$filter=$fa"
} 'Entra audit events initiated by the user (MFA registration, consent)'

# ------------------------------------------------------------------ Unified audit log
if ($UseAuditLogQuery) {
    Save-Evidence 'ual-auditlogquery' {
        $body = @{ displayName = "$CaseId $short $stamp"; filterStartDateTime = $isoStart; filterEndDateTime = $isoEnd
                   userPrincipalNameFilters = @($UserPrincipalName) } | ConvertTo-Json
        $base = "https://graph.microsoft.com/$GraphAuditVersion/security/auditLog/queries"
        $q = Invoke-MgGraphRequest -Method POST -Uri $base -Body $body -ContentType 'application/json' -OutputType PSObject
        do {
            Start-Sleep -Seconds 30
            $q = Invoke-MgGraphRequest -Method GET -Uri "$base/$($q.id)" -OutputType PSObject
            Write-Host "  audit query $($q.id): $($q.status)"
        } while ($q.status -in @('notStarted', 'running'))
        if ($q.status -ne 'succeeded') { throw "audit query ended with status $($q.status)" }
        Get-GraphAll "$base/$($q.id)/records"
    } 'Unified audit log through Graph AuditLogQuery (asynchronous job)'
} else {
    Save-Evidence 'ual-search' {
        $sid = [guid]::NewGuid().ToString(); $all = [System.Collections.Generic.List[object]]::new()
        do {
            $page = Search-UnifiedAuditLog -StartDate $Start -EndDate $End -UserIds $UserPrincipalName `
                -SessionId $sid -SessionCommand ReturnLargeSet -ResultSize 5000
            if ($page) { $all.AddRange([object[]]$page) }
        } while ($page -and $all.Count -lt $page[0].ResultCount)
        # AuditData is the JSON string the hunt script reads; keep it as the main field.
        $all | Sort-Object Identity -Unique | Select-Object CreationDate, UserIds, Operations, RecordType, AuditData
    } 'Unified audit log (Search-UnifiedAuditLog, ReturnLargeSet; retiring Oct 2027)'
}

# ------------------------------------------------------------------ manifest
$manifestFile = Join-Path $outDir "$short-manifest-$stamp.csv"
$manifest | Export-Csv -Path $manifestFile -NoTypeInformation -Encoding utf8
Write-Host "Manifest: $manifestFile"
Write-Host "Next: python3 -I L2-08-cloud-hunt.py --signins <interactive+noninteractive json> --audits <audits json> --ual <ual json> --config <client config>"
Disconnect-ExchangeOnline -Confirm:$false | Out-Null
Disconnect-MgGraph | Out-Null
exit ([int]($failed -gt 0))
