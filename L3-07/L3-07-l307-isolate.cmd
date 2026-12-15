@echo off
rem L3-07 : wrapper started by the Wazuh agent (active response "l307-isolate", chapter section 3.11).
rem Deploy as: C:\Program Files (x86)\ossec-agent\active-response\bin\l307-isolate.cmd
rem STDIN (the JSON line from wazuh-execd) is inherited by powershell.exe; STDOUT goes back to execd.
rem Whether the Windows agent 4.14 starts a .cmd from active-response\bin is not verified (chapter 10.4).
rem If it does not, build the .ps1 into an .exe or call it from a small compiled launcher.
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0l307-isolate.ps1"
exit /b %ERRORLEVEL%
