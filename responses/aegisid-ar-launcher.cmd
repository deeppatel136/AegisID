@echo off
REM AegisID Active Response Launcher for Wazuh 5.0.0 Windows Agent
REM Place in: C:\Program Files (x86)\ossec-agent\active-response\bin\aegisid-ar-launcher.cmd
REM Purpose: Safely pipes Wazuh STDIN JSON to aegisid-record-response.ps1 using fixed paths
REM          without weakening the system-wide PowerShell execution policy.

setlocal
set "PS_EXE=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
set "HANDLER=C:\Program Files (x86)\ossec-agent\active-response\bin\aegisid-record-response.ps1"

if not exist "%PS_EXE%" (
    exit /b 2
)
if not exist "%HANDLER%" (
    exit /b 3
)

"%PS_EXE%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%HANDLER%"
exit /b %ERRORLEVEL%
