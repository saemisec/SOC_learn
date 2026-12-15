<#
.SYNOPSIS
    L2-06 LAB ONLY: prepare DC01 for the L2-06 simulations, and reset every change the simulations leave behind.

.DESCRIPTION
    !!! ISOLATED LAB ONLY. Refuses to run unless the domain is corp.internal, the host is DC01, and you pass
    -IUnderstandThisIsLabOnly. Take the snapshot pre_L206_<date> of all VMs first (L1-03-pve-snapshots.sh).

    -Prepare
      1. Checks that BASE-03-Setup-VulnLab.ps1 has run (svc-sql, svc-legacy, IT-Admins).
      2. svc-sql: msDS-SupportedEncryptionTypes = 0x1C (RC4 + AES128 + AES256). After the 2026 RC4 changes
         (CVE-2026-20833, KB5073381) a patched DC issues AES by default for accounts WITHOUT this attribute, so the
         BASE-03 setup alone may no longer give RC4 (0x17) tickets. An explicit RC4 bit on the account is exactly what
         a real "legacy SQL service account" looks like. The old value is saved to l206-state.json.
      3. Creates CORP\l206.test in OU=Lab: the trustee for the DCSync-backdoor and AdminSDHolder simulations and the
         victim for targeted roasting. Password is asked interactively and never written anywhere.
      4. Creates the honeytoken CORP\svc-backup-old (BASE-03 addition 1, rule 100307) with a tempting SPN and a
         random 64-character password nobody knows. It stays after -Reset: it is a detection asset.

    -Reset
      Removes, idempotently: replication ACEs and GenericAll ACEs of l206.test on the domain head; ACEs of l206.test
      on AdminSDHolder (then triggers SDProp); SPNs HTTP/l206-* on it.admin and l206.test; DONT_REQ_PREAUTH on
      l206.test; the GPO L206-Test-GPO and its links; the user l206.test; restores msDS-SupportedEncryptionTypes of svc-sql.
      Does NOT touch the BASE-03 objects (use BASE-03-Cleanup-VulnLab.ps1) and does NOT reset krbtgt unless asked.

    -ResetKrbtgt (with -Reset)
      Two krbtgt password resets with a pause in between. Needed after the golden-ticket simulation: a forged TGT stays
      valid until BOTH current and previous krbtgt keys are replaced. Single-DC lab: 30 s pause is enough. Production:
      wait at least the replication time plus the maximum TGT lifetime (default 10 h) between the two resets.

.EXAMPLE
    # DC01, elevated PowerShell
    .\L2-06-Set-L206LabState.ps1 -Prepare -IUnderstandThisIsLabOnly
    .\L2-06-Set-L206LabState.ps1 -Reset -IUnderstandThisIsLabOnly
    .\L2-06-Set-L206LabState.ps1 -Reset -ResetKrbtgt -IUnderstandThisIsLabOnly

.NOTES
    Chapter L2-06. PowerShell 5.1, ActiveDirectory and GroupPolicy modules. Not run by the author (section 10).
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [switch]$Prepare,
    [switch]$Reset,
    [switch]$ResetKrbtgt,
    [switch]$IUnderstandThisIsLabOnly
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory

$domainFqdn = (Get-ADDomain).DNSRoot
$domainDn   = (Get-ADDomain).DistinguishedName
$computer   = $env:COMPUTERNAME
if ($domainFqdn -ne 'corp.internal' -or $computer -ne 'DC01') { throw "Refusing: expected corp.internal on DC01, got $domainFqdn on $computer." }
if (-not $IUnderstandThisIsLabOnly) { throw 'Refusing: pass -IUnderstandThisIsLabOnly. This script changes AD security settings.' }
if (-not ($Prepare -xor $Reset)) { throw 'Use exactly one of -Prepare or -Reset.' }

$labOu     = "OU=Lab,$domainDn"
$testUser  = 'l206.test'
$honey     = 'svc-backup-old'
$gpoName   = 'L206-Test-GPO'
$stateFile = Join-Path $PSScriptRoot 'l206-state.json'

function New-RandomPassword([int]$len = 64) {
    $chars = [char[]](33..126)
    $bytes = New-Object byte[] $len
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    -join ($bytes | ForEach-Object { $chars[$_ % $chars.Length] })
}

if ($Prepare) {
    foreach ($n in 'svc-sql', 'svc-legacy') {
        if (-not (Get-ADUser -Filter "sAMAccountName -eq '$n'" -ErrorAction SilentlyContinue)) { throw "$n missing: run BASE-03-Setup-VulnLab.ps1 first." }
    }
    if (-not (Get-ADGroup -Filter "sAMAccountName -eq 'IT-Admins'" -ErrorAction SilentlyContinue)) { throw 'IT-Admins missing: run BASE-03-Setup-VulnLab.ps1 first.' }

    # 2. RC4 on svc-sql
    $old = (Get-ADUser svc-sql -Properties 'msDS-SupportedEncryptionTypes').'msDS-SupportedEncryptionTypes'
    @{ svcSqlEtypes = $old; preparedUtc = (Get-Date).ToUniversalTime().ToString('o') } | ConvertTo-Json | Set-Content -Path $stateFile -Encoding UTF8
    if ($PSCmdlet.ShouldProcess('svc-sql', 'msDS-SupportedEncryptionTypes = 0x1C')) {
        Set-ADUser svc-sql -Replace @{ 'msDS-SupportedEncryptionTypes' = 0x1C }
        Write-Host "svc-sql etypes: $old -> 0x1C (old value saved in $stateFile)"
    }

    # 3. test user
    if (-not (Get-ADUser -Filter "sAMAccountName -eq '$testUser'" -ErrorAction SilentlyContinue)) {
        $pw = Read-Host -AsSecureString "Password for $testUser (lab only; you need it on the attacker VM)"
        if ($PSCmdlet.ShouldProcess($testUser, 'New-ADUser in OU=Lab')) {
            New-ADUser -Name $testUser -SamAccountName $testUser -UserPrincipalName "$testUser@$domainFqdn" -Path $labOu `
                -AccountPassword $pw -Enabled $true -Description 'L2-06 LAB-ONLY simulation account. Remove with -Reset.'
        }
    }

    # 4. honeytoken
    if (-not (Get-ADUser -Filter "sAMAccountName -eq '$honey'" -ErrorAction SilentlyContinue)) {
        $hp = ConvertTo-SecureString (New-RandomPassword 64) -AsPlainText -Force
        if ($PSCmdlet.ShouldProcess($honey, 'New-ADUser honeytoken with SPN')) {
            New-ADUser -Name $honey -SamAccountName $honey -UserPrincipalName "$honey@$domainFqdn" -Path $labOu `
                -AccountPassword $hp -Enabled $true -PasswordNeverExpires $true -Description 'Backup service (legacy) - do not delete'
            Set-ADUser $honey -ServicePrincipalNames @{ Add = 'MSSQLSvc/bkp01.corp.internal:1433' }
            $hp = $null
        }
    }
    Write-Host 'Prepared. Next: snapshot check, then chapter section 3.' -ForegroundColor Green
    return
}

# ------------------------------- Reset -------------------------------
$t = Get-ADUser -Filter "sAMAccountName -eq '$testUser'" -ErrorAction SilentlyContinue

function Remove-AcesFor([string]$dn, [System.Security.Principal.SecurityIdentifier]$sid) {
    $acl = Get-Acl -Path "AD:\$dn"
    $n = 0
    foreach ($ace in @($acl.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier]))) {
        if ($ace.IdentityReference.Value -eq $sid.Value) { [void]$acl.RemoveAccessRuleSpecific($ace); $n++ }
    }
    if ($n -gt 0 -and $PSCmdlet.ShouldProcess($dn, "remove $n ACE(s) of $($sid.Value)")) { Set-Acl -Path "AD:\$dn" -AclObject $acl }
    Write-Host "$dn : $n ACE(s) removed"
}

if ($t) {
    Remove-AcesFor $domainDn $t.SID
    Remove-AcesFor "CN=AdminSDHolder,CN=System,$domainDn" $t.SID
    # protected objects received the ACE from SDProp; run SDProp now so it is removed from them too
    if ($PSCmdlet.ShouldProcess('RootDSE', 'RunProtectAdminGroupsTask = 1')) {
        $root = [ADSI]"LDAP://$computer/RootDSE"
        $root.Put('RunProtectAdminGroupsTask', 1)
        $root.SetInfo()
        Write-Host 'SDProp triggered (RunProtectAdminGroupsTask). 4780 events follow on DC01.'
    }
}

foreach ($u in @('it.admin', $testUser)) {
    $o = Get-ADUser -Filter "sAMAccountName -eq '$u'" -Properties servicePrincipalName -ErrorAction SilentlyContinue
    if (-not $o) { continue }
    $bad = @($o.servicePrincipalName | Where-Object { $_ -like 'HTTP/l206-*' })
    if ($bad.Count -gt 0 -and $PSCmdlet.ShouldProcess($u, "remove SPN $($bad -join ', ')")) {
        Set-ADUser $u -ServicePrincipalNames @{ Remove = $bad }
    }
}

Import-Module GroupPolicy
$gpo = Get-GPO -Name $gpoName -ErrorAction SilentlyContinue
if ($gpo -and $PSCmdlet.ShouldProcess($gpoName, 'Remove-GPO (links are removed with it)')) {
    Remove-GPO -Name $gpoName
    Write-Host "GPO $gpoName removed"
}

if ($t -and $PSCmdlet.ShouldProcess($testUser, 'Remove-ADUser')) {
    Remove-ADUser $testUser -Confirm:$false
    Write-Host "$testUser removed"
}

if (Test-Path $stateFile) {
    $state = Get-Content $stateFile -Raw | ConvertFrom-Json
    if ($PSCmdlet.ShouldProcess('svc-sql', "restore msDS-SupportedEncryptionTypes = $($state.svcSqlEtypes)")) {
        if ($null -eq $state.svcSqlEtypes) { Set-ADUser svc-sql -Clear 'msDS-SupportedEncryptionTypes' }
        else { Set-ADUser svc-sql -Replace @{ 'msDS-SupportedEncryptionTypes' = [int]$state.svcSqlEtypes } }
    }
    Remove-Item $stateFile
}

if ($ResetKrbtgt) {
    foreach ($i in 1, 2) {
        if ($PSCmdlet.ShouldProcess('krbtgt', "password reset $i of 2")) {
            Set-ADAccountPassword -Identity krbtgt -Reset -NewPassword (ConvertTo-SecureString (New-RandomPassword 64) -AsPlainText -Force)
            Write-Host "krbtgt reset $i done at $((Get-Date).ToUniversalTime().ToString('o'))"
            if ($i -eq 1) { Start-Sleep -Seconds 30 }
        }
    }
    Write-Host 'Expect 4724 for krbtgt twice (rule 102618). Every existing TGT is now invalid; users and services get new ones on next use.' -ForegroundColor Yellow
}
Write-Host 'Reset done. Verify: .\L2-06-Get-ADAttackSurface.ps1 shows no ReplicationRight / AdminSDHolderACE findings for l206.test.' -ForegroundColor Green
