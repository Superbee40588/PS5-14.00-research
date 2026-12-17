@echo off
REM Serve the SAFE research staging tree instead of galberik.
REM Uses the same host, DNS, cert and port handling as run-host.cmd.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0run-host.ps1" -DocRoot "C:\ps5-derive\research-1400\web" %*
