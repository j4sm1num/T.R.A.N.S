@echo off
rem Runs install.ps1 without changing the PowerShell execution policy.
rem Usage: install.cmd [-Uninstall] [-Prefix DIR]
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1" %*
if errorlevel 1 pause
