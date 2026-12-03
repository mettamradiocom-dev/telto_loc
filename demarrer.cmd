@echo off
rem Lance MAirTrack (double-cliquer sur ce fichier)
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\start.ps1" %*
if errorlevel 1 pause
