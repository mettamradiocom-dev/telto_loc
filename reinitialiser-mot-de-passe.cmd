@echo off
rem Reinitialise le mot de passe admin de Telto Loc (double-cliquer sur ce fichier)
cd /d "%~dp0"
node --disable-warning=ExperimentalWarning scripts\reset-password.js %*
pause
