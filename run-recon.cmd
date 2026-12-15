@echo off
REM RECOMMENDED: proven galberik userland + safe read-only krecon (14.00)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0run-host.ps1" -DocRoot "C:\ps5-derive\research-1400\web-recon" %*
