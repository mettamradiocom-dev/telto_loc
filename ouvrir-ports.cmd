@echo off
rem Ouvre les ports de MAirTrack dans le pare-feu Windows (double-cliquer sur ce fichier)
cd /d "%~dp0"

net session >nul 2>&1
if errorlevel 1 (
    echo Droits administrateur requis : relancement en mode administrateur...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\open-ports.ps1" %*
echo.
if errorlevel 1 (
    echo Echec : les ports n'ont pas pu etre ouverts. Voir le message ci-dessus.
) else (
    echo Termine. Ports du .env ouverts dans le pare-feu ^(HTTP, HTTPS, TCP/UDP Teltonika^).
)
pause
