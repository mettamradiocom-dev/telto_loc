#!/usr/bin/env bash
# Ouvre dans le pare-feu les ports de MAirTrack (ufw, firewalld ou iptables).
#
#   sudo ./scripts/open-ports.sh              ouvre les ports
#   sudo ./scripts/open-ports.sh --dry-run    affiche les commandes sans les exécuter
#
# Les ports sont lus dans .env (HTTP_PORT, HTTPS_PORT, TCP_PORT, UDP_PORT), sinon 8080 / 8443 / 5027 / 5027.
# Le port HTTPS n'est ouvert que si HTTPS_ENABLED n'est pas « false ».

set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DRY=0
[ "${1:-}" = "--dry-run" ] && DRY=1

env_value() {
  local key="$1" def="$2" val=""
  if [ -f "$ROOT/.env" ]; then
    val="$(grep -E "^[[:space:]]*${key}=" "$ROOT/.env" | tail -n1 | cut -d= -f2- | sed 's/[[:space:]]*#.*$//; s/^["'\'']//; s/["'\'']$//; s/[[:space:]]*$//')"
  fi
  echo "${val:-$def}"
}

HTTP_PORT="$(env_value HTTP_PORT 8080)"
HTTPS_PORT="$(env_value HTTPS_PORT 8443)"
HTTPS_ENABLED="$(env_value HTTPS_ENABLED true)"
TCP_PORT="$(env_value TCP_PORT 5027)"
UDP_PORT="$(env_value UDP_PORT 5027)"
TCP_ENABLED="$(env_value TCP_ENABLED true)"
UDP_ENABLED="$(env_value UDP_ENABLED true)"

PORTS=("$HTTP_PORT/tcp")
[ "$HTTPS_ENABLED" != "false" ] && PORTS+=("$HTTPS_PORT/tcp")
[ "$TCP_ENABLED" != "false" ] && PORTS+=("$TCP_PORT/tcp")
[ "$UDP_ENABLED" != "false" ] && PORTS+=("$UDP_PORT/udp")

# Commentaire de la règle : « MAirTrack HTTPS » pour le port HTTPS, « MAirTrack » sinon.
label_for() {
  if [ "$HTTPS_ENABLED" != "false" ] && [ "$1" = "$HTTPS_PORT/tcp" ] && [ "$HTTPS_PORT" != "$HTTP_PORT" ]; then
    echo "MAirTrack HTTPS"
  else
    echo "MAirTrack"
  fi
}

run() {
  echo "  \$ $*"
  [ "$DRY" -eq 1 ] || "$@"
}

if [ "$DRY" -eq 0 ] && [ "$(id -u)" -ne 0 ]; then
  echo "Ce script doit être lancé en administrateur : sudo $0" >&2
  exit 1
fi

echo "Ports à ouvrir : ${PORTS[*]}"
[ "$DRY" -eq 1 ] && echo "(simulation : aucune modification)"
echo

if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
  echo "Pare-feu détecté : ufw"
  for p in "${PORTS[@]}"; do run ufw allow "$p" comment "$(label_for "$p")"; done

elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
  echo "Pare-feu détecté : firewalld"
  for p in "${PORTS[@]}"; do run firewall-cmd --permanent --add-port="$p"; done
  run firewall-cmd --reload

elif command -v iptables >/dev/null 2>&1 && iptables -S INPUT >/dev/null 2>&1; then
  echo "Pare-feu détecté : iptables"
  for p in "${PORTS[@]}"; do
    port="${p%/*}"; proto="${p#*/}"
    if iptables -C INPUT -p "$proto" --dport "$port" -j ACCEPT 2>/dev/null; then
      echo "  règle déjà présente pour $p"
    else
      run iptables -I INPUT -p "$proto" --dport "$port" -j ACCEPT -m comment --comment "$(label_for "$p")" \
        || run iptables -I INPUT -p "$proto" --dport "$port" -j ACCEPT
    fi
  done
  # Persistance après redémarrage
  if command -v netfilter-persistent >/dev/null 2>&1; then
    run netfilter-persistent save
  elif [ -d /etc/iptables ]; then
    echo "  \$ iptables-save > /etc/iptables/rules.v4"
    [ "$DRY" -eq 1 ] || iptables-save > /etc/iptables/rules.v4
  elif command -v service >/dev/null 2>&1 && [ -f /etc/sysconfig/iptables ]; then
    run service iptables save
  else
    echo "  ! Règles actives, mais non sauvegardées : elles disparaîtront au redémarrage."
    echo "    Installer « iptables-persistent » (Debian/Ubuntu) puis relancer ce script."
  fi

else
  echo "Aucun pare-feu actif détecté (ufw, firewalld, iptables) : rien à ouvrir sur cette machine."
fi

echo
echo "Terminé. Vérification : sudo ./scripts/check-ports.sh"
echo
echo "Si le serveur est derrière une box : rediriger ${PORTS[*]} vers l'IP locale de ce serveur"
echo "(menu NAT / redirection de ports de la box)."
echo "Chez un hébergeur cloud (OVH, AWS, Azure, Scaleway…) : autoriser aussi ces ports dans le"
echo "pare-feu / groupe de sécurité de la console de l'hébergeur."
