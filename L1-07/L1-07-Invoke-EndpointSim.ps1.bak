<#
.SYNOPSIS
    L1-07: benign endpoint simulations with built-in Windows tools, for the corp.internal lab only.
    Each step produces the telemetry discussed in chapter L1-07 section 3 (Sysmon, Security,
    PowerShell/Operational, TaskScheduler, WMI-Activity, Defender) and carries the marker L107-SIM-<STEP>.

.DESCRIPTION
    Nothing here is malware. Every "payload" is cmd.exe /d /c echo L107-SIM-<STEP> or Write-Output.
    The steps imitate the SHAPE of attacker behaviour (parent/child, switches, registry locations) so the
    analyst can see the real telemetry. The same tests in a richer form live in Atomic Red Team (chapter L3-03).

    Steps (-Technique):
      EncodedPowerShell   powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand <base64 of Write-Output>
      FakeOfficeParent    a COPY of cmd.exe named WINWORD.EXE in C:\Lab\L1-07 starts encoded PowerShell.
                          Produces "Office -> PowerShell" telemetry without Office, and teaches the path /
                          OriginalFileName check (rule 101702).
      Rundll32            rundll32.exe shell32.dll,ShellExec_RunDLL cmd.exe ...   (T1218.011)
      Regsvr32            regsvr32.exe /s /n /u /i:<local .sct> scrobj.dll         (T1218.010)
      Mshta               mshta.exe vbscript:Execute(...)                           (T1218.005)
      CertutilDownload    certutil.exe -urlcache -split -f http://10.10.10.30:8000/l107-benign.txt  (T1105)
                          Needs the lab web server on SRV-LNX01 (see chapter 3.2). Defender may BLOCK it:
                          that block (Defender 1116) is telemetry too.
      CertutilDecode      certutil.exe -encode / -decode of a text file             (T1140)
      RunKey              reg.exe add HKCU\...\CurrentVersion\Run /v L107SimRun     (T1547.001)
      Service             sc.exe create L107SimSvc (NOT started)                    (T1543.003)  [admin]
      ScheduledTask       schtasks.exe /create /tn L107SimTask                      (T1053.005)
      ScheduledTaskCim    Register-ScheduledTask L107SimTaskCim (no schtasks.exe process!)  (T1053.005)
      WmiSubscription     __EventFilter + CommandLineEventConsumer + binding in root\subscription (T1546.003) [admin]
      AmsiTest            Microsoft's official AMSI test sample string (Defender: Virus:Win32/MpTest!amsi)
      All                 every step above, in this order

    Safety guards:
      - Runs only on WS01 or WS02 in the domain corp.internal (lab names from L1-03). Anything else: refuses.
      - Take a snapshot first (Proxmox host, root):
          bash L1-03-pve-snapshots.sh shutdown-all
          bash L1-03-pve-snapshots.sh snapshot pre_L107_20261217 "before L1-07 simulations"
          bash L1-03-pve-snapshots.sh start-all
      - -Cleanup removes everything the steps create (registry value, service, tasks, WMI objects, files,
        certutil URL cache entry). Run it when you are done, then re-run L1-07-Get-PersistenceSnapshot.ps1.

    Every step writes one line to C:\Lab\L1-07\sim-log.csv (UTC time, step, marker, what to look for), so you
    can line the Wazuh alerts up with what you did.

    SENSITIVE DATA: none created. The log file holds only lab markers.

.PARAMETER Technique
    One or more step names, or All.

.PARAMETER LabWebServer
    Base URL of the lab web server for CertutilDownload. Default http://10.10.10.30:8000 (SRV-LNX01).

.PARAMETER Cleanup
    Remove every artifact the steps create. Can be combined with nothing else.

.EXAMPLE
    # WS01, elevated Windows PowerShell 5.1
    Set-ExecutionPolicy -Scope Process Bypass -Force
    .\L1-07-Invoke-EndpointSim.ps1 -Technique EncodedPowerShell,FakeOfficeParent
    .\L1-07-Invoke-EndpointSim.ps1 -Technique All
    .\L1-07-Invoke-EndpointSim.ps1 -Cleanup

.NOTES
    Chapter L1-07 (Endpoint alerts). Windows PowerShell 5.1. Not executed in the writing environment:
    your first run in the lab is the real test. Read the file before running it.
    ATT&CK v20.1 IDs in the comments.
#>
[CmdletBinding(SupportsShouldProcess = $true, DefaultParameterSetName = 'Run')]
param(
    [Parameter(ParameterSetName = 'Run', Mandatory = $true)]
    [ValidateSet('EncodedPowerShell', 'FakeOfficeParent', 'Rundll32', 'Regsvr32', 'Mshta',
                 'CertutilDownload', 'CertutilDecode', 'RunKey', 'Service', 'ScheduledTask',
                 'ScheduledTaskCim', 'WmiSubscription', 'AmsiTest', 'All')]
    [string[]]$Technique,

    [Parameter(ParameterSetName = 'Run')]
    [string]$LabWebServer = 'http://10.10.10.30:8000',

    [Parameter(ParameterSetName = 'Cleanup', Mandatory = $true)]
    [switch]$Cleanup
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# ------------------------------------------------------------------ guards
$allowedHosts = @('WS01', 'WS02')
$domain = (Get-CimInstance -ClassName Win32_ComputerSystem).Domain
if ($allowedHosts -notcontains $env:COMPUTERNAME.ToUpper() -or $domain -ne 'corp.internal') {
    throw "L1-07 simulations run only on WS01/WS02 in corp.internal. This host: $($env:COMPUTERNAME) / $domain. Refusing."
}
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
$isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

$WorkDir  = 'C:\Lab\L1-07'
$LogFile  = Join-Path $WorkDir 'sim-log.csv'
$Sys32    = Join-Path $env:SystemRoot 'System32'
$PsExe    = Join-Path $Sys32 'WindowsPowerShell\v1.0\powershell.exe'
$CmdExe   = Join-Path $Sys32 'cmd.exe'
$RunKey   = 'HKCU\Software\Microsoft\Windows\CurrentVersion\Run'

if (-not (Test-Path $WorkDir)) { New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null }

function Write-SimLog {
    param([string]$Step, [string]$Marker, [string]$LookFor)
    $utc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
    $row = [pscustomobject]@{ TimeUtc = $utc; Host = $env:COMPUTERNAME; User = "$env:USERDOMAIN\$env:USERNAME"; Step = $Step; Marker = $Marker; LookFor = $LookFor }
    $row | Export-Csv -Path $LogFile -Append -NoTypeInformation -Encoding UTF8
    Write-Host ("[{0}] {1,-18} {2}" -f $utc, $Step, $Marker) -ForegroundColor Cyan
    Write-Host ("    look for: {0}" -f $LookFor)
}

function ConvertTo-EncodedCommand([string]$Text) {
    # PowerShell -EncodedCommand expects base64 of UTF-16LE text.
    return [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($Text))
}

function Require-Admin([string]$Step) {
    if (-not $isAdmin) { Write-Warning "$Step needs an elevated session. Skipped."; return $false }
    return $true
}

# ------------------------------------------------------------------ cleanup
if ($Cleanup) {
    Write-Host 'L1-07 cleanup' -ForegroundColor Yellow
    # Run key
    & reg.exe delete $RunKey /v L107SimRun /f 2>$null | Out-Null
    # service
    if (Get-Service -Name L107SimSvc -ErrorAction SilentlyContinue) {
        if ($isAdmin) { & sc.exe delete L107SimSvc | Out-Null } else { Write-Warning 'Service L107SimSvc exists; run -Cleanup elevated to delete it.' }
    }
    # tasks
    & schtasks.exe /delete /tn L107SimTask /f 2>$null | Out-Null
    Get-ScheduledTask -TaskName 'L107SimTaskCim' -ErrorAction SilentlyContinue | Unregister-ScheduledTask -Confirm:$false
    # WMI subscription (binding first, then consumer and filter)
    if ($isAdmin) {
        Get-WmiObject -Namespace root\subscription -Class __FilterToConsumerBinding -ErrorAction SilentlyContinue |
            Where-Object { $_.Filter -like '*L107SimFilter*' } | ForEach-Object { $_.Delete() }
        Get-WmiObject -Namespace root\subscription -Class CommandLineEventConsumer -Filter "Name='L107SimConsumer'" -ErrorAction SilentlyContinue | ForEach-Object { $_.Delete() }
        Get-WmiObject -Namespace root\subscription -Class __EventFilter -Filter "Name='L107SimFilter'" -ErrorAction SilentlyContinue | ForEach-Object { $_.Delete() }
    } else { Write-Warning 'WMI objects can only be removed elevated.' }
    # certutil URL cache entry
    & certutil.exe -urlcache "$LabWebServer/l107-benign.txt" delete 2>$null | Out-Null
    # files (keep the log)
    Get-ChildItem -Path $WorkDir -File | Where-Object { $_.Name -ne 'sim-log.csv' } | Remove-Item -Force
    Write-SimLog -Step 'Cleanup' -Marker 'L107-SIM-CLEANUP' -LookFor 'Sysmon 12 (DeleteValue), 4699 task deleted, TaskScheduler 141, Sysmon 19-21 Operation Deleted'
    Write-Host 'Done. Verify with: .\L1-07-Get-PersistenceSnapshot.ps1 | Where-Object Entry -match "L107"' -ForegroundColor Yellow
    return
}

if ($Technique -contains 'All') {
    $Technique = @('EncodedPowerShell', 'FakeOfficeParent', 'Rundll32', 'Regsvr32', 'Mshta', 'CertutilDownload',
                   'CertutilDecode', 'RunKey', 'Service', 'ScheduledTask', 'ScheduledTaskCim', 'WmiSubscription', 'AmsiTest')
}

Write-Host ("L1-07 simulation on {0} as {1}\{2} (admin={3})" -f $env:COMPUTERNAME, $env:USERDOMAIN, $env:USERNAME, $isAdmin)

foreach ($t in $Technique) {
    if (-not $PSCmdlet.ShouldProcess($t, 'run simulation step')) { continue }
    switch ($t) {

        'EncodedPowerShell' {
            # T1059.001 + T1027.010. 4104 will show the DECODED text; Sysmon 1 shows only base64.
            $b64 = ConvertTo-EncodedCommand "Write-Output 'L107-SIM-ENC'; Get-Date -Format o"
            & $PsExe -NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand $b64 | Out-Host
            Write-SimLog $t 'L107-SIM-ENC' 'Sysmon 1 powershell.exe -EncodedCommand (rule 101705); 4104 with the decoded text; 4103 Write-Output'
        }

        'FakeOfficeParent' {
            # A renamed cmd.exe: Image ends with WINWORD.EXE, OriginalFileName is Cmd.Exe, path is not Program Files.
            $fake = Join-Path $WorkDir 'WINWORD.EXE'
            Copy-Item -Path $CmdExe -Destination $fake -Force
            $b64 = ConvertTo-EncodedCommand "Write-Output 'L107-SIM-OFFICE'"
            & $fake /d /c "$PsExe -NoProfile -WindowStyle Hidden -EncodedCommand $b64" | Out-Host
            Write-SimLog $t 'L107-SIM-OFFICE' 'Sysmon 1 with ParentImage C:\Lab\L1-07\WINWORD.EXE (rules 101700/101701) and Sysmon 1 of WINWORD.EXE with OriginalFileName Cmd.Exe (rule 101702)'
        }

        'Rundll32' {
            # T1218.011. ShellExec_RunDLL makes rundll32 the parent of whatever it launches.
            # Whether the trailing arguments reach cmd.exe is not verified for every build (chapter 10.4).
            Start-Process -FilePath (Join-Path $Sys32 'rundll32.exe') -ArgumentList 'shell32.dll,ShellExec_RunDLL', 'cmd.exe', '/d /c echo L107-SIM-RUNDLL32' -WindowStyle Hidden -Wait
            Write-SimLog $t 'L107-SIM-RUNDLL32' 'Sysmon 1 rundll32.exe shell32.dll,ShellExec_RunDLL (rule 101710); child cmd.exe with ParentImage rundll32.exe'
        }

        'Regsvr32' {
            # T1218.010. Local scriptlet; the remote variant (/i:http://...) adds a Sysmon 3 from regsvr32.exe.
            $sct = Join-Path $WorkDir 'l107.sct'
            $sctText = @'
<?XML version="1.0"?>
<scriptlet>
<registration progid="L107Sim" classid="{F0001111-0000-0000-0000-0000FEEDACDC}">
<script language="JScript">
<![CDATA[
  var r = new ActiveXObject("WScript.Shell").Run("cmd.exe /d /c echo L107-SIM-REGSVR32", 0, false);
]]>
</script>
</registration>
</scriptlet>
'@
            Set-Content -Path $sct -Value $sctText -Encoding ASCII
            Start-Process -FilePath (Join-Path $Sys32 'regsvr32.exe') -ArgumentList '/s', '/n', '/u', "/i:$sct", 'scrobj.dll' -Wait
            Write-SimLog $t 'L107-SIM-REGSVR32' 'Sysmon 1 regsvr32.exe /i:...sct scrobj.dll (rule 101711); child cmd.exe with ParentImage regsvr32.exe; Sysmon 7 scrobj.dll if image loads are logged'
        }

        'Mshta' {
            # T1218.005. Inline VBScript; the HTA closes itself.
            $arg = 'vbscript:Execute("CreateObject(""WScript.Shell"").Run ""cmd.exe /d /c echo L107-SIM-MSHTA"",0:close")'
            Start-Process -FilePath (Join-Path $Sys32 'mshta.exe') -ArgumentList $arg -Wait
            Write-SimLog $t 'L107-SIM-MSHTA' 'Sysmon 1 mshta.exe vbscript:... (rule 101712); child cmd.exe with ParentImage mshta.exe'
        }

        'CertutilDownload' {
            # T1105. Lab web server only (SRV-LNX01). Never point this at the internet.
            if ($LabWebServer -notmatch '^http://10\.10\.10\.\d{1,3}(:\d+)?$') { throw "LabWebServer must be a 10.10.10.x lab address, got $LabWebServer" }
            $out = Join-Path $WorkDir 'l107-dl.txt'
            & certutil.exe -urlcache -split -f "$LabWebServer/l107-benign.txt" $out | Out-Host
            Write-SimLog $t 'L107-SIM-CERTUTIL-DL' "Sysmon 1 certutil -urlcache (rule 101713); Sysmon 3 certutil.exe -> 10.10.10.30:8000; Sysmon 11 $out; Defender 1116 if blocked; Zeek http.log on so01"
        }

        'CertutilDecode' {
            # T1140. Encode a harmless text file, then decode it back.
            $plain = Join-Path $WorkDir 'l107-plain.txt'
            $b64f  = Join-Path $WorkDir 'l107-encoded.txt'
            $dec   = Join-Path $WorkDir 'l107-decoded.txt'
            Set-Content -Path $plain -Value 'L107-SIM-CERTUTIL-DECODE harmless text' -Encoding ASCII
            & certutil.exe -f -encode $plain $b64f | Out-Null
            & certutil.exe -f -decode $b64f $dec | Out-Host
            Write-SimLog $t 'L107-SIM-CERTUTIL-DECODE' 'Sysmon 1 certutil -decode (rule 101714, or built-in 92072 level 4 if it wins); Sysmon 11 decoded file'
        }

        'RunKey' {
            # T1547.001. reg.exe gives a process-creation event too; Set-ItemProperty would give only Sysmon 13.
            & reg.exe add $RunKey /v L107SimRun /t REG_SZ /d "$CmdExe /d /c echo L107-SIM-RUNKEY" /f | Out-Null
            Write-SimLog $t 'L107-SIM-RUNKEY' 'Sysmon 1 reg.exe add ...\Run; Sysmon 13 TargetObject ...\CurrentVersion\Run\L107SimRun, Details cmd.exe ... (rule 101720)'
        }

        'Service' {
            # T1543.003. Created, never started (cmd.exe is not a service binary and would fail with 7000/7009).
            if (Require-Admin $t) {
                & sc.exe create L107SimSvc binPath= "$CmdExe /d /c echo L107-SIM-SERVICE" start= demand DisplayName= "L107 Sim Service" | Out-Host
                Write-SimLog $t 'L107-SIM-SERVICE' 'System 7045 (Service Control Manager); Security 4697; Sysmon 13 ...\Services\L107SimSvc\ImagePath (rule 101722); Sysmon 1 sc.exe'
            }
        }

        'ScheduledTask' {
            # T1053.005 via schtasks.exe: process creation + task registration.
            & schtasks.exe /create /tn L107SimTask /tr "$CmdExe /d /c echo L107-SIM-TASK" /sc daily /st 23:59 /f | Out-Host
            Write-SimLog $t 'L107-SIM-TASK' 'Sysmon 1 schtasks.exe /create; Security 4698 (rule 101724/101725); TaskScheduler 106; Sysmon 11 C:\Windows\System32\Tasks\L107SimTask'
        }

        'ScheduledTaskCim' {
            # T1053.005 via the ScheduledTasks module (CIM). No schtasks.exe process: a process-only rule misses it.
            $action  = New-ScheduledTaskAction -Execute $CmdExe -Argument '/d /c echo L107-SIM-TASKCIM'
            $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddDays(1)
            Register-ScheduledTask -TaskName 'L107SimTaskCim' -Action $action -Trigger $trigger -Force | Out-Null
            Write-SimLog $t 'L107-SIM-TASKCIM' 'NO schtasks.exe in Sysmon 1. Security 4698; TaskScheduler 106; 4103 CommandInvocation(Register-ScheduledTask) (rule 101733); Sysmon 11 by svchost.exe'
        }

        'WmiSubscription' {
            # T1546.003. Permanent subscription in root\subscription. The filter fires at 23:58 local time only.
            if (Require-Admin $t) {
                $filter = New-CimInstance -Namespace root/subscription -ClassName __EventFilter -Property @{
                    Name           = 'L107SimFilter'
                    EventNamespace = 'root\cimv2'
                    QueryLanguage  = 'WQL'
                    Query          = "SELECT * FROM __InstanceModificationEvent WITHIN 60 WHERE TargetInstance ISA 'Win32_LocalTime' AND TargetInstance.Hour = 23 AND TargetInstance.Minute = 58"
                }
                $consumer = New-CimInstance -Namespace root/subscription -ClassName CommandLineEventConsumer -Property @{
                    Name                = 'L107SimConsumer'
                    CommandLineTemplate = "$CmdExe /d /c echo L107-SIM-WMI"
                }
                New-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding -Property @{
                    Filter   = [ref]$filter
                    Consumer = [ref]$consumer
                } | Out-Null
                Write-SimLog $t 'L107-SIM-WMI' 'Sysmon 19 (filter), 20 (consumer, rule 101726), 21 (binding, rule 101727); WMI-Activity 5861'
            }
        }

        'AmsiTest' {
            # Microsoft's AMSI test sample (learn.microsoft.com, "AMSI demonstrations"). The string is built at run
            # time so this .ps1 file itself is not detected on disk. Expected: the script block is blocked,
            # Defender 1116 with detection name Virus:Win32/MpTest!amsi (verify the exact name in your build).
            $s = 'AMSI Test Sample: ' + '7e72c3ce-861b-4339-8740-0ac1484c1386'
            try {
                Invoke-Expression ("'" + $s + "'") | Out-Null
                Write-Warning 'AMSI test was NOT blocked. Is Defender real-time protection on? Check Get-MpComputerStatus.'
            } catch {
                Write-Host ("    blocked as expected: {0}" -f $_.Exception.Message) -ForegroundColor Green
            }
            Write-SimLog $t 'L107-SIM-AMSI' 'Defender 1116 (Detection Source AMSI, rule 101740 if L1-05 Defender channel is collected); 4104 may hold the block text'
        }
    }
    Start-Sleep -Seconds 2
}

Write-Host ''
Write-Host "Log: $LogFile" -ForegroundColor Yellow
Write-Host 'Next: Wazuh Threat Hunting, last 15 min:  agent.name:' -NoNewline
Write-Host "$($env:COMPUTERNAME) and rule.groups:l107" -ForegroundColor Yellow
Write-Host 'When finished: .\L1-07-Invoke-EndpointSim.ps1 -Cleanup' -ForegroundColor Yellow
