# Ouvre dans le pare-feu Windows les ports de MAirTrack.
# A lancer dans un PowerShell "Executer en tant qu'administrateur" :
#
#   powershell -ExecutionPolicy Bypass -File scripts\open-ports.ps1
#
# Les ports sont lus dans .env (HTTP_PORT, HTTPS_PORT, TCP_PORT, UDP_PORT), sinon 8080 / 8443 / 5027 / 5027.
# Le port HTTPS n'est traite que si HTTPS_ENABLED n'est pas false.

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "Ce script doit etre lance dans un PowerShell administrateur." -ForegroundColor Red
    exit 1
}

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

# Supprime les anciennes regles (ancien nom du produit) pour eviter les doublons.
Get-NetFirewallRule -DisplayName "Telto Loc*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule

$Ports = @(
    @{ Proto = "TCP"; Port = [int](Get-EnvValue "HTTP_PORT" 8080); Name = "MAirTrack - Interface web" },
    @{ Proto = "TCP"; Port = [int](Get-EnvValue "TCP_PORT" 5027);  Name = "MAirTrack - Teltonika TCP" },
    @{ Proto = "UDP"; Port = [int](Get-EnvValue "UDP_PORT" 5027);  Name = "MAirTrack - Teltonika UDP" }
)
if ((Get-EnvValue "HTTPS_ENABLED" "true") -ne "false") {
    $Ports = @(@{ Proto = "TCP"; Port = [int](Get-EnvValue "HTTPS_PORT" 8443); Name = "MAirTrack - HTTPS" }) + $Ports
}

foreach ($p in $Ports) {
    $existing = Get-NetFirewallRule -DisplayName $p.Name -ErrorAction SilentlyContinue
    if ($existing) { Remove-NetFirewallRule -DisplayName $p.Name }
    New-NetFirewallRule -DisplayName $p.Name -Direction Inbound -Action Allow `
        -Protocol $p.Proto -LocalPort $p.Port -Profile Any | Out-Null
    Write-Host "  [OK] $($p.Port)/$($p.Proto) ouvert ($($p.Name))" -ForegroundColor Green
}

Write-Host ""
Write-Host "Termine. Verification : powershell -ExecutionPolicy Bypass -File scripts\check-ports.ps1"
Write-Host "Si le PC est derriere une box : rediriger ces ports vers l'IP locale de ce PC (menu NAT de la box)."
Write-Host "Pour supprimer les regles : Remove-NetFirewallRule -DisplayName 'MAirTrack*'"
