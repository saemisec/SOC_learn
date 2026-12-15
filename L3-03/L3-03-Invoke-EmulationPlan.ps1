<#
.SYNOPSIS
  L3-03 : run the Atomic steps of emulation plan EP-2027-01, wrap each in a marker, and write the run-log the scorer reads.

.DESCRIPTION
  Chapter L3-03, section 3.5. This runner does three things and nothing else:
    1. writes a marker event before and after each step  (cmd.exe /c echo "L303-EMU-<step>-<utc>"), so test alerts
       are separable from real ones in the SIEM (rule 103300, like the L3-08 use-case marker).
    2. for steps with tool 'atomic', calls the PUBLISHED Invoke-AtomicTest with the step's test name, unchanged.
       It does not contain or generate any attack command: Atomic Red Team carries those, and we run them as shipped.
    3. records start/end/host/executed per step to a JSON run-log for L3-03-score-run.py.

  The Caldera steps (S01, S02, S03) are NOT run here: start them from the Caldera UI with the profile in
  L3-03-caldera-ep-2027-01.yml, then pass -Mode Record to stamp their markers and record their windows by hand.

.PARAMETER Mode
  Run     : execute the atomic steps on THIS host (markers + Invoke-AtomicTest + cleanup).
  Record  : only stamp markers and record the window for a step you ran elsewhere (Caldera, or a DC step).
  Marker  : only stamp a single marker (used internally).

.PARAMETER Steps
  Step ids to run on this host, e.g. S04,S05,S06,S07. Defaults to the atomic steps whose host matches $env:COMPUTERNAME.

.PARAMETER Label
  R1 or R2. Stored in the run-log; the scorer uses it to decide whether the R2-only rules are expected.

.PARAMETER RunLog
  Path to the JSON run-log to create or append to. Default .\build\runlog-<Label>.json

.SAFETY
  Lab only. Snapshot pre_L303_<date> first. Every atomic test is run as published and cleaned up with -Cleanup.
  Credential-material artefacts stay on the host and are removed by cleanup. Keep Defender ON (ROE).
  Requires Invoke-AtomicRedTeam installed and the atomics folder present (chapter section 3.3).

.EXAMPLE
  # WS02, elevated, R1 baseline
  .\L3-03-Invoke-EmulationPlan.ps1 -Mode Run -Steps S05,S06,S07 -Label R1

.EXAMPLE
  # record a Caldera step you started from the UI
  .\L3-03-Invoke-EmulationPlan.ps1 -Mode Record -Steps S02 -Label R1 -Start 2027-05-06T09:10:00Z -End 2027-05-06T09:12:00Z -Host WS01
#>
[CmdletBinding()]
param(
  [ValidateSet('Run', 'Record', 'Marker')] [string]$Mode = 'Run',
  [string[]]$Steps,
  [ValidateSet('R1', 'R2')] [string]$Label = 'R1',
  [string]$RunLog = ".\build\runlog-$Label.json",
  [string]$Start,
  [string]$End,
  [string]$TargetHost = $env:COMPUTERNAME,
  [int]$TimeoutSeconds = 120
)

$ErrorActionPreference = 'Stop'

# --- The atomic steps of the plan. Kept in sync with L3-03-emulation-plan-EP-2027-01.yml by hand (section 10.4).
$AtomicSteps = @{
  'S04' = @{ Tech = 'T1053.005'; Test = 'Scheduled task Local';                             Host = 'WS01'; CleanupDelay = 300 }
  'S05' = @{ Tech = 'T1569.002'; Test = 'Execute a Command as a Service';                   Host = 'WS02'; CleanupDelay = 300 }
  'S06' = @{ Tech = 'T1574.001'; Test = 'DLL Search Order Hijacking - amsi.dll';            Host = 'WS02'; CleanupDelay = 300 }
  'S07' = @{ Tech = 'T1003.001'; Test = 'Dump LSASS.exe Memory using comsvcs.dll';          Host = 'WS02'; CleanupDelay = 300 }
  'S08' = @{ Tech = 'T1003.003'; Test = 'Create Volume Shadow Copy with vssadmin';          Host = 'DC01'; CleanupDelay = 300 }
  'S09' = @{ Tech = 'T1136.002'; Test = 'Create a new Domain Account using PowerShell';     Host = 'DC01'; CleanupDelay = 300 }
  'S10' = @{ Tech = 'T1219';     Test = 'RustDesk Files Detected Test on Windows';          Host = 'WS01'; CleanupDelay = 0 }
}

function Get-Utc { (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ') }
function Get-Iso { (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }

function Write-Marker {
  param([string]$StepTag)   # e.g. S05 or S05C for cleanup
  $m = "L303-EMU-$StepTag-$(Get-Utc)"
  # a harmless echo. The marker is a label only; it allows nothing. Rule 103300 records it at level 3.
  & cmd.exe /c "echo $m" | Out-Null
  Write-Host "  marker $m"
}

function Save-RunLog {
  param([hashtable]$Log)
  $dir = Split-Path -Parent $RunLog
  if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir | Out-Null }
  $existing = @{}
  if (Test-Path $RunLog) {
    $existing = (Get-Content -Raw $RunLog | ConvertFrom-Json)
  }
  $steps = @{}
  if ($existing.steps) { $existing.steps.PSObject.Properties | ForEach-Object { $steps[$_.Name] = $_.Value } }
  foreach ($k in $Log.Keys) { $steps[$k] = $Log[$k] }
  ([ordered]@{ label = $Label; plan = 'EP-2027-01'; written = (Get-Iso); steps = $steps }) |
    ConvertTo-Json -Depth 6 | Set-Content -Encoding UTF8 $RunLog
  Write-Host "run-log -> $RunLog"
}

# --- Record mode: a step run elsewhere (Caldera or a manual DC step)
if ($Mode -eq 'Record') {
  if (-not $Steps -or -not $Start -or -not $End) { throw "Record needs -Steps, -Start, -End (UTC) and -Host" }
  $log = @{}
  foreach ($s in $Steps) {
    Write-Marker -StepTag $s
    $log[$s] = [ordered]@{ start = $Start; end = $End; host = $TargetHost; executed = $true; mode = 'record' }
  }
  Save-RunLog -Log $log
  return
}

if ($Mode -eq 'Marker') { foreach ($s in $Steps) { Write-Marker -StepTag $s }; return }

# --- Run mode
if (-not (Get-Module -ListAvailable Invoke-AtomicRedTeam)) {
  throw "Invoke-AtomicRedTeam not installed. See chapter section 3.3."
}
Import-Module Invoke-AtomicRedTeam

if (-not $Steps) {
  $Steps = $AtomicSteps.Keys | Where-Object { $AtomicSteps[$_].Host -eq $env:COMPUTERNAME } | Sort-Object
  Write-Host "No -Steps given; running atomic steps for $($env:COMPUTERNAME): $($Steps -join ', ')"
}

$log = @{}
foreach ($s in ($Steps | Sort-Object)) {
  if (-not $AtomicSteps.ContainsKey($s)) { Write-Warning "step $s is not an atomic step here; skip"; continue }
  $step = $AtomicSteps[$s]
  if ($step.Host -ne $env:COMPUTERNAME) {
    Write-Warning "step $s targets $($step.Host), not $($env:COMPUTERNAME); skip"
    continue
  }
  Write-Host "`n=== $s  $($step.Tech)  '$($step.Test)' on $($env:COMPUTERNAME) ==="
  $start = Get-Iso
  Write-Marker -StepTag $s

  # prerequisites, then the published test, unchanged. We never hand it crafted input.
  Invoke-AtomicTest $step.Tech -TestNames $step.Test -GetPrereqs -TimeoutSeconds $TimeoutSeconds | Out-Host
  Invoke-AtomicTest $step.Tech -TestNames $step.Test -TimeoutSeconds $TimeoutSeconds | Out-Host

  $end = Get-Iso
  $log[$s] = [ordered]@{ start = $start; end = $end; host = $env:COMPUTERNAME; executed = $true
                         technique = $step.Tech; test = $step.Test }

  if ($step.CleanupDelay -gt 0) {
    Write-Host "  waiting $($step.CleanupDelay)s before cleanup (fast cleanup is itself a detection pattern)"
    Start-Sleep -Seconds $step.CleanupDelay
  }
  Write-Marker -StepTag "${s}C"
  Invoke-AtomicTest $step.Tech -TestNames $step.Test -Cleanup -TimeoutSeconds $TimeoutSeconds | Out-Host
  Write-Host "  cleaned up."
}

Save-RunLog -Log $log
Write-Host "`nDone. Now score with:  python3 L3-03-score-run.py --plan L3-03-emulation-plan-EP-2027-01.yml --run-log $RunLog --label $Label --out build/$Label.json --layer build/nav-$Label.json --insecure"
