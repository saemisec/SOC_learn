<#
.SYNOPSIS
    L3-07 : Wazuh active-response script for the human-approved isolation of a lab workstation
    (chapter section 3.11). Started by the Wazuh agent ONLY when the Shuffle approval workflow calls
    PUT /active-response on the Wazuh API with command "l307-isolate".

.DESCRIPTION
    Deploy on WS01 and WS02 (NOT on DC01 or servers), elevated:
        $bin = 'C:\Program Files (x86)\ossec-agent\active-response\bin'
        Copy-Item .\L3-07-l307-isolate.ps1  "$bin\l307-isolate.ps1"
        Copy-Item .\L3-07-l307-isolate.cmd  "$bin\l307-isolate.cmd"
        Copy-Item ..\L1-07\L1-07-Set-HostIsolation.ps1 "$bin\L1-07-Set-HostIsolation.ps1"
        icacls $bin   (only SYSTEM and Administrators may write here: anyone who can write this folder runs code as SYSTEM)

    Input (Wazuh 4.x active response protocol, one JSON line on STDIN):
        {"version":1,"origin":{"name":"...","module":"wazuh-execd"},"command":"add",
         "parameters":{"extra_args":[],"alert":{ ...the "alert" object sent in the API call... },"program":"..."}}
    The Shuffle workflow sends alert.data.l307 = {request_id, expires, case_number, agent_name, approved_via}.

    Guardrails, in this order (each one writes an Application event, source L307Soar):
        305  bad request      no request_id / expires, or command is not "add"
        302  host not allowed  $env:COMPUTERNAME does not match ^WS\d{2}$, or does not equal agent_name in the request
        301  expired          now (UTC) is later than expires: default deny, a late approval does nothing
        303  already isolated L1-07 state file exists: idempotent, nothing to do
        300  executed         L1-07-Set-HostIsolation.ps1 -Enable finished
        304  error            anything else; the host is NOT contained
    Wazuh rules 103730-103734 alert on these events; L1-07 itself writes L107Isolation 200 (rule 103735).

    check_keys: for "add", Wazuh 4.x execd expects the script to answer with a check_keys message and then
    reads "continue" or "abort" (stateful protocol). This script implements it with the request_id as key.
    Whether execd needs it when timeout_allowed is "no" is not verified (chapter 10.4); it does no harm.

.NOTES
    Lab only. NOT TESTED on a live host: test first on a snapshot (L1-03-pve-snapshots.sh).
    Runs as SYSTEM under the Wazuh agent. Log: C:\Program Files (x86)\ossec-agent\active-response\active-responses.log
#>
$ErrorActionPreference = 'Stop'
$Bin     = Split-Path -Parent $MyInvocation.MyCommand.Path
$ArLog   = Join-Path (Split-Path -Parent $Bin) 'active-responses.log'
$Source  = 'L307Soar'
$Allowed = '^WS\d{2}$'
$L107    = Join-Path $Bin 'L1-07-Set-HostIsolation.ps1'
$State   = 'C:\ProgramData\L1-07\Isolation\state.json'

function Write-ArLog([string]$Text) {
    $line = '{0} l307-isolate: {1}' -f (Get-Date).ToUniversalTime().ToString('yyyy/MM/dd HH:mm:ss'), $Text
    try { Add-Content -Path $ArLog -Value $line -Encoding UTF8 } catch { }
}

function Write-SoarEvent([int]$Id, [string]$Text) {
    & eventcreate.exe /T INFORMATION /ID $Id /L APPLICATION /SO $Source /D ("L3-07 SOAR on {0}: {1}" -f $env:COMPUTERNAME, $Text) | Out-Null
    Write-ArLog ("event {0}: {1}" -f $Id, $Text)
}

try {
    $line = [Console]::In.ReadLine()
    if (-not $line) { Write-SoarEvent 305 'empty input on STDIN'; exit 1 }
    $msg = $line | ConvertFrom-Json

    if ($msg.command -ne 'add') {
        Write-SoarEvent 305 ("command '{0}' ignored (only 'add' is supported; release is manual)" -f $msg.command)
        exit 0
    }

    $req = $null
    try { $req = $msg.parameters.alert.data.l307 } catch { }
    if (-not $req -or -not $req.request_id -or -not $req.expires) {
        Write-SoarEvent 305 'no l307.request_id / l307.expires in alert.data: refused'
        exit 1
    }
    $rid = [string]$req.request_id
    if ($rid -notmatch '^[0-9a-fA-F-]{36}$') { Write-SoarEvent 305 "malformed request_id '$rid'"; exit 1 }

    # stateful handshake (see .DESCRIPTION)
    $keys = @{ version = 1; origin = @{ name = 'l307-isolate'; module = 'active-response' };
               command = 'check_keys'; parameters = @{ keys = @($rid) } } | ConvertTo-Json -Compress -Depth 5
    [Console]::Out.WriteLine($keys)
    [Console]::Out.Flush()
    $answer = [Console]::In.ReadLine()
    if ($answer) {
        try {
            $a = $answer | ConvertFrom-Json
            if ($a.command -eq 'abort') { Write-SoarEvent 303 "execd answered abort for request $rid (duplicate key)"; exit 0 }
        } catch { Write-ArLog "unparsed execd answer: $answer" }
    }

    $me = $env:COMPUTERNAME
    if ($me -notmatch $Allowed) { Write-SoarEvent 302 "request $rid refused: $me is not a workstation ($Allowed)"; exit 1 }
    if ($req.agent_name -and ($req.agent_name -ne $me)) {
        Write-SoarEvent 302 ("request {0} refused: request names '{1}', this host is '{2}'" -f $rid, $req.agent_name, $me)
        exit 1
    }

    $expires = [datetime]::Parse([string]$req.expires, [Globalization.CultureInfo]::InvariantCulture,
                                 [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal)
    $nowUtc = (Get-Date).ToUniversalTime()
    if ($nowUtc -gt $expires) {
        Write-SoarEvent 301 ("request {0} refused: approved at {1:yyyy-MM-ddTHH:mm:ssZ}, expired {2:yyyy-MM-ddTHH:mm:ssZ} (case {3})" -f $rid, $nowUtc, $expires, $req.case_number)
        exit 0
    }

    if (Test-Path $State) { Write-SoarEvent 303 "request $rid : already isolated (state file present), nothing done"; exit 0 }
    if (-not (Test-Path $L107)) { Write-SoarEvent 304 "request $rid : $L107 missing, host NOT contained"; exit 1 }

    & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $L107 -Enable *>&1 |
        ForEach-Object { Write-ArLog ("L1-07: {0}" -f $_) }
    if (Test-Path $State) {
        Write-SoarEvent 300 ("request {0} EXECUTED: isolated (case {1}, approved via {2}). Release: L1-07-Set-HostIsolation.ps1 -Disable" -f $rid, $req.case_number, $req.approved_via)
        exit 0
    }
    Write-SoarEvent 304 "request $rid : L1-07 ran but no state file, host NOT contained"
    exit 1
}
catch {
    Write-SoarEvent 304 ("error: {0}" -f $_.Exception.Message)
    exit 1
}
