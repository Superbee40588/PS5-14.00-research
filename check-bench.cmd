@echo off
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0check-bench.ps1" %*
