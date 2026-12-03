# Verifie que les ports de MAirTrack sont en ecoute et autorises par le pare-feu Windows.
#
#   powershell -ExecutionPolicy Bypass -File scripts\check-ports.ps1
#   powershell -ExecutionPolicy Bypass -File scripts\check-ports.ps1 -Target gps.mondomaine.fr
#
# Les ports sont lus dans .env (HTTP_PORT, HTTPS_PORT, TCP_PORT, UDP_PORT), sinon 8080 / 8443 / 5027 / 5027.
# Le port HTTPS n'est traite que si HTTPS_ENABLED n'est pas false.

param([string]$Target = "127.0.0.1")

$Root = Split-Path -Parent $PSScriptRoot
function Get-EnvValue($Key, $Default) {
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

$HttpPort = [int](Get-EnvValue "HTTP_PORT" 8080)
$HttpsPort = [int](Get-EnvValue "HTTPS_PORT" 8443)
$HttpsEnabled = (Get-EnvValue "HTTPS_ENABLED" "true") -ne "false"
$TcpPort  = [int](Get-EnvValue "TCP_PORT" 5027)
$UdpPort  = [int](Get-EnvValue "UDP_PORT" 5027)
$script:Failed = $false

function Ok($m)   { Write-Host "  [OK] $m" -ForegroundColor Green }
function Ko($m)   { Write-Host "  [X]  $m" -ForegroundColor Red; $script:Failed = $true }
function Warn($m) { Write-Host "  [!]  $m" -ForegroundColor Yellow }

$Ports = @(
    @{ Proto = "TCP"; Port = $HttpPort; Label = "Interface web" },
    @{ Proto = "TCP"; Port = $TcpPort;  Label = "Teltonika TCP" },
    @{ Proto = "UDP"; Port = $UdpPort;  Label = "Teltonika UDP" }
)
if ($HttpsEnabled) {
    $Ports = @(@{ Proto = "TCP"; Port = $HttpsPort; Label = "Interface web HTTPS" }) + $Ports
}

Write-Host "MAirTrack - verification des ports" -ForegroundColor Cyan

Write-Host "`n1. Ports en ecoute sur cette machine"
foreach ($p in $Ports) {
    if ($p.Proto -eq "TCP") {
        $e = Get-NetTCPConnection -LocalPort $p.Port -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1
    } else {
        $e = Get-NetUDPEndpoint -LocalPort $p.Port -ErrorAction SilentlyContinue | Select-Object -First 1
    }
    if ($e) {
        $proc = (Get-Process -Id $e.OwningProcess -ErrorAction SilentlyContinue).ProcessName
        Ok "$($p.Label) : $($p.Port)/$($p.Proto) en ecoute sur $($e.LocalAddress) (processus : $proc)"
    } else {
        Ko "$($p.Label) : rien n'ecoute sur $($p.Port)/$($p.Proto) (le serveur est-il lance ? npm start)"
    }
}

Write-Host "`n2. Pare-feu Windows"
$profiles = Get-NetFirewallProfile | Where-Object Enabled
if (-not $profiles) {
    Ok "Pare-feu Windows desactive"
} else {
    $rules = Get-NetFirewallRule -Direction Inbound -Enabled True -Action Allow -ErrorAction SilentlyContinue
    $filters = $rules | Get-NetFirewallPortFilter -ErrorAction SilentlyContinue
    foreach ($p in $Ports) {
        $match = $filters | Where-Object {
            $_.Protocol -eq $p.Proto -and ($_.LocalPort -contains "$($p.Port)" -or $_.LocalPort -contains "Any")
        }
        $byProgram = $rules | Where-Object { $_.DisplayName -match "node" }
        if ($match) { Ok "Regle entrante autorisant $($p.Port)/$($p.Proto) ($($p.Label))" }
        elseif ($byProgram) { Warn "$($p.Port)/$($p.Proto) : pas de regle par port, mais une regle autorise Node.js (probablement suffisant)" }
        else { Ko "Aucune regle entrante pour $($p.Port)/$($p.Proto) ($($p.Label))" }
    }
}

Write-Host "`n3. Test de connexion vers $Target"
foreach ($p in $Ports | Where-Object Proto -eq "TCP") {
    $r = Test-NetConnection -ComputerName $Target -Port $p.Port -WarningAction SilentlyContinue
    if ($r.TcpTestSucceeded) { Ok "$($p.Label) : $($p.Port)/tcp joignable" } else { Ko "$($p.Label) : $($p.Port)/tcp injoignable" }
}
Warn "UDP $UdpPort : impossible a tester de facon fiable ; verifier les points 1 et 2"

Write-Host ""
if ($script:Failed) {
    Write-Host "Des problemes ont ete detectes. Pour ouvrir les ports (PowerShell administrateur) :" -ForegroundColor Red
    Write-Host "  powershell -ExecutionPolicy Bypass -File scripts\open-ports.ps1"
} else {
    Write-Host "Tout est en ordre." -ForegroundColor Green
}
Write-Host "Rappel : sur une box, rediriger aussi ces ports vers l'IP locale de ce PC (menu NAT)."
