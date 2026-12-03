# Lance MAirTrack sous Windows.
#
#   powershell -ExecutionPolicy Bypass -File scripts\start.ps1
#   (ou double-cliquer sur demarrer.cmd a la racine du projet)
#
# Options :
#   -Install     force la reinstallation des dependances (npm install)
#   -NoBrowser   n'ouvre pas le navigateur
#
# Arret : Ctrl+C dans la fenetre.

param(
    [switch]$Install,
    [switch]$NoBrowser
)

$ErrorActionPreference = "Stop"
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }
try { $Host.UI.RawUI.WindowTitle = "MAirTrack" } catch { }

$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

function Info($m) { Write-Host $m -ForegroundColor Cyan }
function Fail($m) { Write-Host "ERREUR : $m" -ForegroundColor Red; exit 1 }

Info "=== MAirTrack ==="

# --- 1. Node.js ----------------------------------------------------------
$node = Get-Command node -ErrorAction SilentlyContinue
if (-not $node) {
    Write-Host "Node.js n'est pas installe (ou le terminal n'a pas ete rouvert apres l'installation)." -ForegroundColor Red
    Write-Host "Installer la version LTS depuis https://nodejs.org ou avec :"
    Write-Host "    winget install OpenJS.NodeJS.LTS"
    Write-Host "puis fermer et rouvrir cette fenetre."
    exit 1
}
$versionText = (& node -v).Trim().TrimStart("v")
$minimum = [version]"22.13.0"
try { $version = [version]$versionText } catch { $version = [version]"0.0" }
if ($version -lt $minimum) {
    Fail "Node.js $versionText detecte, version $minimum minimum requise. Installer la version LTS depuis https://nodejs.org"
}
Write-Host "Node.js $versionText"

$npm = Get-Command npm.cmd -ErrorAction SilentlyContinue
if (-not $npm) { Fail "npm introuvable. Reinstaller Node.js depuis https://nodejs.org" }

# --- 2. Dependances ------------------------------------------------------
$marker = Join-Path $Root "node_modules\.package-lock.json"
$lock = Join-Path $Root "package-lock.json"
$needInstall = $Install -or -not (Test-Path $marker)
if (-not $needInstall -and (Test-Path $lock)) {
    $needInstall = (Get-Item $lock).LastWriteTime -gt (Get-Item $marker).LastWriteTime
}
if ($needInstall) {
    Info "Installation des dependances (npm install)..."
    & npm.cmd install --no-fund --no-audit
    if ($LASTEXITCODE -ne 0) { Fail "npm install a echoue (voir les messages ci-dessus)." }
}

# --- 3. Configuration ----------------------------------------------------
function Get-Setting($Key, $Default) {
    $fromEnv = [Environment]::GetEnvironmentVariable($Key)
    if ($fromEnv) { return $fromEnv }
    $file = Join-Path $Root ".env"
    if (Test-Path $file) {
        $line = Get-Content $file | Where-Object { $_ -match "^\s*$Key=" } | Select-Object -Last 1
        if ($line) {
            $v = ($line -split "=", 2)[1] -replace "\s*#.*$", "" -replace "^[`"']|[`"']$", ""
            if ($v.Trim()) { return $v.Trim() }
        }
    }
    return $Default
}
$httpPort = [int](Get-Setting "HTTP_PORT" 8080)
$httpsPort = [int](Get-Setting "HTTPS_PORT" 8443)
$httpsEnabled = (Get-Setting "HTTPS_ENABLED" "true") -ne "false"
$tcpPort  = [int](Get-Setting "TCP_PORT" 5027)
$udpPort  = [int](Get-Setting "UDP_PORT" 5027)
if (-not (Test-Path (Join-Path $Root ".env"))) {
    Write-Host "Pas de fichier .env : reglages par defaut (copier .env.example en .env pour les modifier)." -ForegroundColor DarkGray
}

# --- 4. Port deja utilise ? ----------------------------------------------
$busy = Get-NetTCPConnection -LocalPort $httpPort -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1
if ($busy) {
    $proc = (Get-Process -Id $busy.OwningProcess -ErrorAction SilentlyContinue).ProcessName
    Write-Host "Le port $httpPort est deja utilise par '$proc'." -ForegroundColor Yellow
    Write-Host "MAirTrack est peut-etre deja lance : http://localhost:$httpPort"
    if (-not $NoBrowser) { Start-Process "http://localhost:$httpPort" }
    exit 1
}

# --- 5. Ouverture du navigateur quand le serveur repond ------------------
$browserJob = $null
$openPort = $httpPort
$openUrl = "http://localhost:$httpPort"
if ($httpsEnabled) {
    $openPort = $httpsPort
    $openUrl = "https://localhost:$httpsPort"
}
if (-not $NoBrowser) {
    $browserJob = Start-Job -ArgumentList $openPort, $openUrl -ScriptBlock {
        param($port, $url)
        for ($i = 0; $i -lt 60; $i++) {
            Start-Sleep -Seconds 1
            $client = New-Object System.Net.Sockets.TcpClient
            try {
                $client.Connect("127.0.0.1", $port)
                Start-Process $url
                return
            } catch {
            } finally {
                $client.Close()
            }
        }
    }
}

# --- 6. Lancement --------------------------------------------------------
Write-Host ""
Info "Interface web   : http://localhost:$httpPort"
if ($httpsEnabled) {
    Info "Interface HTTPS : https://localhost:$httpsPort"
    Write-Host "Certificat auto-signe : l'avertissement du navigateur est normal (Avance, puis Continuer)." -ForegroundColor Yellow
}
Info "Boitiers        : port $tcpPort (TCP) et $udpPort (UDP)"
Write-Host "Au premier demarrage, le mot de passe 'admin' s'affiche ci-dessous."
Write-Host "Arreter le serveur : Ctrl+C" -ForegroundColor DarkGray
Write-Host ""

try {
    & node --disable-warning=ExperimentalWarning src\index.js
    $code = $LASTEXITCODE
} finally {
    if ($browserJob) { Remove-Job $browserJob -Force -ErrorAction SilentlyContinue }
}

if ($code -ne 0) {
    Write-Host ""
    Write-Host "Le serveur s'est arrete avec le code $code (voir les messages ci-dessus)." -ForegroundColor Red
    exit $code
}
