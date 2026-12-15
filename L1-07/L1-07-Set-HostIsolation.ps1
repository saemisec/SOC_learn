<#
.SYNOPSIS
    L1-07 (addition, chapter section 10.2): network-isolate a Windows lab host with Windows Defender Firewall,
    keeping the Wazuh agent and the domain controller reachable. Reversible with -Disable.

.DESCRIPTION
    This is the "isolate, do not shut down" containment of ticket T-1070 (chapter section 4.3, step 8) for a lab
    without a commercial EDR. It is NOT an EDR isolation: an attacker with admin rights on the host can undo it.

    -Enable
      1. Exports the full firewall policy to C:\ProgramData\L1-07\Isolation\fw-before-<stamp>.wfw (netsh export).
      2. Saves the profile defaults and the names of every ENABLED allow rule to state.json.
         Why: in Windows Defender Firewall a block rule wins over an allow rule, so "block everything, allow Wazuh"
         cannot be built with block rules. The script instead sets the default action to Block and disables the
         existing allow rules, then adds its own allow rules.
      3. Disables those allow rules (local store only).
      4. Adds allow rules in group "L1-07-Isolation":
           out TCP 1514,1515 to the Wazuh manager (agent events and enrollment)
           out/in any protocol to/from the domain controller(s) (DNS, Kerberos, LDAP, SMB for GPO)
      5. Sets DefaultInboundAction and DefaultOutboundAction to Block on all profiles and enables the firewall.
      6. Writes Application event source L107Isolation, ID 200 (isolated) - collected by the Wazuh agent.

    -Disable
      Removes group "L1-07-Isolation", re-enables the saved rules, restores the profile defaults from state.json,
      writes Application event ID 201.

    Existing connections: the firewall is stateful. A connection that is already established may keep working
    until it closes. Check with Get-NetTCPConnection after enabling and, if needed, ask Tier 2 to kill the process.

    GPO-managed firewalls: if a GPO sets "Apply local firewall rules: No" or sets the profile defaults, this local
    change is ignored or replaced at the next Group Policy refresh. Check with:
        Get-NetFirewallProfile -PolicyStore ActiveStore | Format-Table Name, Enabled, DefaultInboundAction, DefaultOutboundAction
    In a client network, use the EDR isolation or a GPO/firewall-side block instead.

.PARAMETER WazuhManager
    Default 10.10.10.50.

.PARAMETER DomainController
    One or more DC IPs. Default 10.10.10.10 (DC01).

.EXAMPLE
    # WS01, elevated Windows PowerShell 5.1, only with Tier 2 approval (chapter section 4.3, step 8)
    .\L1-07-Set-HostIsolation.ps1 -Enable -WhatIf
    .\L1-07-Set-HostIsolation.ps1 -Enable
    .\L1-07-Set-HostIsolation.ps1 -Status
    .\L1-07-Set-HostIsolation.ps1 -Disable

.NOTES
    Chapter L1-07. Lab only as written. NOT TESTED on a live host: run it first on a snapshot (L1-03-pve-snapshots.sh).
    Verify after -Enable, from WS01:
        Test-NetConnection 10.10.10.50 -Port 1514      -> True
        Test-NetConnection 10.10.10.30 -Port 22        -> False
    and on the Wazuh manager: /var/ossec/bin/agent_control -i 002  -> Active
#>
[CmdletBinding(SupportsShouldProcess = $true, DefaultParameterSetName = 'Status')]
param(
    [Parameter(ParameterSetName = 'Enable', Mandatory = $true)]  [switch]$Enable,
    [Parameter(ParameterSetName = 'Disable', Mandatory = $true)] [switch]$Disable,
    [Parameter(ParameterSetName = 'Status')]                     [switch]$Status,
    [Parameter(ParameterSetName = 'Enable')] [string]$WazuhManager = '10.10.10.50',
    [Parameter(ParameterSetName = 'Enable')] [string[]]$DomainController = @('10.10.10.10')
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$Group    = 'L1-07-Isolation'
$StateDir = 'C:\ProgramData\L1-07\Isolation'
$State    = Join-Path $StateDir 'state.json'
$Source   = 'L107Isolation'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run elevated.'
}

function Write-IsoEvent([int]$Id, [string]$Text) {
    $type = if ($Id -eq 202) { 'ERROR' } else { 'INFORMATION' }
    & eventcreate.exe /T $type /ID $Id /L APPLICATION /SO $Source /D "L1-07 isolation on $($env:COMPUTERNAME): $Text" | Out-Null
}

function Show-IsoStatus {
    Get-NetFirewallProfile | Format-Table Name, Enabled, DefaultInboundAction, DefaultOutboundAction -AutoSize | Out-Host
    $own = @(Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue)
    Write-Host ("Isolation rules in group '{0}': {1}" -f $Group, $own.Count)
    Write-Host ("State file: {0} ({1})" -f $State, $(if (Test-Path $State) { 'present = isolated' } else { 'absent = not isolated by this script' }))
}

if ($PSCmdlet.ParameterSetName -eq 'Status') { Show-IsoStatus; return }

if ($Enable) {
    if (Test-Path $State) { throw "Already isolated (state file $State exists). Run -Disable first." }
    New-Item -ItemType Directory -Force -Path $StateDir | Out-Null
    $stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')

    # 1. full export
    $export = Join-Path $StateDir "fw-before-$stamp.wfw"
    if ($PSCmdlet.ShouldProcess($export, 'netsh advfirewall export')) {
        & netsh.exe advfirewall export $export | Out-Null
    }

    # 2. state
    $profiles = Get-NetFirewallProfile | ForEach-Object {
        @{ Name = $_.Name; Enabled = [string]$_.Enabled; In = [string]$_.DefaultInboundAction; Out = [string]$_.DefaultOutboundAction }
    }
    $allowRules = @(Get-NetFirewallRule -Enabled True -Action Allow -PolicyStore PersistentStore -ErrorAction SilentlyContinue |
                    Where-Object { $_.Group -ne $Group })
    $stateObj = @{
        CreatedUtc = $stamp
        Profiles   = $profiles
        Rules      = @($allowRules | ForEach-Object { $_.Name })
        Export     = $export
    }

    if ($PSCmdlet.ShouldProcess("$($allowRules.Count) enabled allow rules", 'Disable')) {
        $stateObj | ConvertTo-Json -Depth 4 | Set-Content -Path $State -Encoding UTF8
        # 3. disable existing allow rules
        $allowRules | Disable-NetFirewallRule
    }

    # 4. own allow rules
    if ($PSCmdlet.ShouldProcess("Wazuh $WazuhManager, DC $($DomainController -join ',')", 'Add isolation allow rules')) {
        New-NetFirewallRule -DisplayName 'L1-07 ISO out Wazuh agent' -Group $Group -Direction Outbound -Action Allow `
            -Protocol TCP -RemoteAddress $WazuhManager -RemotePort 1514,1515 -Profile Any | Out-Null
        New-NetFirewallRule -DisplayName 'L1-07 ISO out DC' -Group $Group -Direction Outbound -Action Allow `
            -RemoteAddress $DomainController -Profile Any | Out-Null
        New-NetFirewallRule -DisplayName 'L1-07 ISO in DC' -Group $Group -Direction Inbound -Action Allow `
            -RemoteAddress $DomainController -Profile Any | Out-Null
    }

    # 5. defaults
    if ($PSCmdlet.ShouldProcess('All profiles', 'Enabled=True, DefaultInbound=Block, DefaultOutbound=Block')) {
        Set-NetFirewallProfile -All -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Block
        Write-IsoEvent 200 "ISOLATED. Allowed: Wazuh $WazuhManager tcp/1514-1515, DC $($DomainController -join ','). $($allowRules.Count) allow rules disabled. Export $export"
    }

    Show-IsoStatus
    Write-Host 'Check now: Test-NetConnection 10.10.10.50 -Port 1514 (True) and agent 002 Active on the manager.'
    Write-Host 'Established connections may survive: Get-NetTCPConnection -State Established | Where-Object RemoteAddress -notin 10.10.10.50,10.10.10.10'
    return
}

if ($Disable) {
    if (-not (Test-Path $State)) { throw "No state file $State. Nothing to restore (or restore manually: netsh advfirewall import <export.wfw>)." }
    $s = Get-Content $State -Raw | ConvertFrom-Json

    if ($PSCmdlet.ShouldProcess($Group, 'Remove isolation rules')) {
        Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    }

    $failed = 0
    if ($PSCmdlet.ShouldProcess("$(@($s.Rules).Count) saved rules", 'Enable')) {
        foreach ($n in @($s.Rules)) {
            try { Enable-NetFirewallRule -Name $n -ErrorAction Stop } catch { $failed++; Write-Warning "Could not re-enable rule '$n': $($_.Exception.Message)" }
        }
    }

    if ($PSCmdlet.ShouldProcess('All profiles', 'Restore saved defaults')) {
        foreach ($p in @($s.Profiles)) {
            Set-NetFirewallProfile -Name $p.Name -Enabled $p.Enabled -DefaultInboundAction $p.In -DefaultOutboundAction $p.Out
        }
        Remove-Item $State -Force
        $id = if ($failed -gt 0) { 202 } else { 201 }
        Write-IsoEvent $id "RELEASED. $failed rule(s) could not be re-enabled. Full export kept at $($s.Export)"
    }
    Show-IsoStatus
}
