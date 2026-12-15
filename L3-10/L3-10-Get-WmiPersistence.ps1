<#
.SYNOPSIS
    L3-10 (ticket T-2307): READ-ONLY inventory of WMI permanent event subscriptions (filters, consumers, bindings).

.DESCRIPTION
    Lists every __EventFilter, every __EventConsumer subclass instance (CommandLineEventConsumer,
    ActiveScriptEventConsumer, NTEventLogEventConsumer, LogFileEventConsumer, SMTPEventConsumer) and every
    __FilterToConsumerBinding in root\subscription (default) or in every namespace (-AllNamespaces).
    Flags each object:
      default    known Windows default (SCM Event Log Consumer/Filter, BVTFilter/BVTConsumer on older builds)
      suspicious consumer that runs an interpreter, an encoded command or a file in a writable folder,
                 or an ActiveScript consumer
      review     anything else
    Writes CSV + JSON to -OutDir and prints a short table. Changes NOTHING: no Remove-*, no Set-*.

    Eradication order after collection (chapter, answer T-2307): binding, then consumer, then filter, then the
    task/files the consumer created. Do not delete the defaults.

.PARAMETER OutDir
    Output folder (created if missing). Default C:\IR\WmiPersistence. The output is evidence: copy it to the case
    folder and treat it as sensitive (command lines may contain credentials or internal URLs).

.PARAMETER AllNamespaces
    Walk every WMI namespace instead of root\subscription only. Slower.

.EXAMPLE
    # WS02, elevated Windows PowerShell 5.1 (local admin), during T-2307
    .\L3-10-Get-WmiPersistence.ps1 -OutDir C:\IR\T-2307

.NOTES
    Chapter L3-10. Not executed in the writing environment: run it first on a clean snapshot of WS01, where the
    expected output is only "SCM Event Log Consumer" / "SCM Event Log Filter" flagged default (if present on your
    build). Velociraptor equivalent: artifact Windows.Persistence.PermanentWMIEvents.
#>
[CmdletBinding()]
param(
    [string]$OutDir = 'C:\IR\WmiPersistence',
    [switch]$AllNamespaces
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$defaultNames = @('SCM Event Log Consumer', 'SCM Event Log Filter', 'BVTFilter', 'BVTConsumer')
$suspiciousRx = '(?i)(powershell|pwsh|cmd(\.exe)?\s|mshta|rundll32|regsvr32|wscript|cscript|certutil|bitsadmin|\s-e(nc|ncodedcommand)?\s|frombase64string|\\programdata\\|\\appdata\\|\\temp\\|\\users\\public\\|https?://)'

function Get-Namespaces([string]$Root) {
    $Root
    try {
        Get-CimInstance -Namespace $Root -ClassName __NAMESPACE -ErrorAction Stop | ForEach-Object {
            Get-Namespaces ("{0}\{1}" -f $Root, $_.Name)
        }
    } catch {
        Write-Verbose "cannot enumerate $Root : $($_.Exception.Message)"
    }
}

$namespaces = if ($AllNamespaces) { @(Get-Namespaces 'root') } else { @('root\subscription') }
$rows = New-Object System.Collections.Generic.List[object]

foreach ($ns in $namespaces) {
    foreach ($class in '__EventFilter', '__EventConsumer', '__FilterToConsumerBinding') {
        try {
            $items = @(Get-CimInstance -Namespace $ns -ClassName $class -ErrorAction Stop)
        } catch {
            continue   # class absent or access denied in this namespace
        }
        foreach ($i in $items) {
            $kind   = $i.CimClass.CimClassName
            $name   = if ($i.CimInstanceProperties['Name']) { [string]$i.Name } else { '' }
            $detail = switch ($kind) {
                '__EventFilter'               { "Query=$($i.Query) ; QueryLanguage=$($i.QueryLanguage) ; EventNamespace=$($i.EventNamespace)" }
                'CommandLineEventConsumer'    { "CommandLineTemplate=$($i.CommandLineTemplate) ; ExecutablePath=$($i.ExecutablePath)" }
                'ActiveScriptEventConsumer'   { "ScriptingEngine=$($i.ScriptingEngine) ; ScriptFileName=$($i.ScriptFileName) ; ScriptText=$($i.ScriptText)" }
                'NTEventLogEventConsumer'     { "SourceName=$($i.SourceName) ; EventID=$($i.EventID)" }
                'LogFileEventConsumer'        { "Filename=$($i.Filename) ; Text=$($i.Text)" }
                '__FilterToConsumerBinding'   { "Filter=$($i.Filter) ; Consumer=$($i.Consumer)" }
                default                       { ($i.CimInstanceProperties | Where-Object { $_.Value } | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join ' ; ' }
            }
            $flag = 'review'
            $refText = "$name $detail"
            if ($defaultNames | Where-Object { $refText -like "*$_*" }) { $flag = 'default' }
            if ($kind -eq 'ActiveScriptEventConsumer' -or ($kind -ne '__EventFilter' -and $detail -match $suspiciousRx)) { $flag = 'suspicious' }
            $creator = $null
            if ($i.CimInstanceProperties['CreatorSID'] -and $i.CreatorSID) {
                try { $creator = (New-Object Security.Principal.SecurityIdentifier($i.CreatorSID, 0)).Translate([Security.Principal.NTAccount]).Value }
                catch { $creator = 'unresolved SID' }
            }
            $rows.Add([pscustomobject]@{
                Computer  = $env:COMPUTERNAME
                Namespace = $ns
                Class     = $kind
                Name      = $name
                Flag      = $flag
                Creator   = $creator
                Detail    = $detail
            })
        }
    }
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
$csv  = Join-Path $OutDir "wmi-persistence-$($env:COMPUTERNAME)-$stamp.csv"
$json = Join-Path $OutDir "wmi-persistence-$($env:COMPUTERNAME)-$stamp.json"
$rows | Export-Csv -NoTypeInformation -Encoding UTF8 -Path $csv
$rows | ConvertTo-Json -Depth 3 | Set-Content -Encoding UTF8 -Path $json

$rows | Sort-Object Flag, Class | Format-Table Flag, Class, Name, Namespace, Creator -AutoSize | Out-Host
Write-Host ("{0} object(s); suspicious: {1}; review: {2}; default: {3}" -f $rows.Count,
    @($rows | Where-Object Flag -eq 'suspicious').Count, @($rows | Where-Object Flag -eq 'review').Count,
    @($rows | Where-Object Flag -eq 'default').Count)
Write-Host "Written: $csv"
Write-Host "Written: $json"
Write-Host 'SHA256 of the outputs (record in the case notes):'
Get-FileHash -Algorithm SHA256 -Path $csv, $json | Format-Table Hash, Path -AutoSize | Out-Host
