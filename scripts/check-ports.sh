#!/usr/bin/env bash
# Vérifie que les ports de MAirTrack sont en écoute et autorisés par le pare-feu.
#
#   ./scripts/check-ports.sh                    vérification locale
#   ./scripts/check-ports.sh gps.mondomaine.fr  + test de connexion vers cette adresse
#
# Les ports sont lus dans .env (HTTP_PORT, HTTPS_PORT, TCP_PORT, UDP_PORT), sinon 8080 / 8443 / 5027 / 5027.
# Le port HTTPS n'est contrôlé que si HTTPS_ENABLED n'est pas « false ».
# Lancer avec sudo pour voir les règles du pare-feu et le nom des processus.

set -u

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
HOST="${1:-}"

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

if [ -t 1 ]; then G=$'\e[32m'; R=$'\e[31m'; Y=$'\e[33m'; B=$'\e[1m'; N=$'\e[0m'; else G=; R=; Y=; B=; N=; fi
ok()   { echo "  ${G}✔${N} $*"; }
ko()   { echo "  ${R}✘${N} $*"; FAILED=1; }
warn() { echo "  ${Y}!${N} $*"; }
FAILED=0

# Liste des ports à contrôler : "proto port libellé"
HTTPS_ENABLED_TXT=""
[ "$HTTPS_ENABLED" != "false" ] && HTTPS_ENABLED_TXT=" · HTTPS ${HTTPS_PORT}/tcp"
PORTS=("tcp $HTTP_PORT Interface web")
[ "$HTTPS_ENABLED" != "false" ] && PORTS+=("tcp $HTTPS_PORT Interface web HTTPS")
[ "$TCP_ENABLED" != "false" ] && PORTS+=("tcp $TCP_PORT Teltonika TCP")
[ "$UDP_ENABLED" != "false" ] && PORTS+=("udp $UDP_PORT Teltonika UDP")

echo "${B}MAirTrack — vérification des ports${N}"
echo "  Web ${HTTP_PORT}/tcp${HTTPS_ENABLED_TXT} · Teltonika ${TCP_PORT}/tcp · ${UDP_PORT}/udp"

# ------------------------------------------------------------------
echo
echo "${B}1. Ports en écoute sur cette machine${N}"
listening() {
  local proto="$1" port="$2" flag
  [ "$proto" = tcp ] && flag="-ltnH" || flag="-lunH"
  if command -v ss >/dev/null 2>&1; then
    ss $flag "sport = :$port" 2>/dev/null | head -n1
  elif command -v netstat >/dev/null 2>&1; then
    [ "$proto" = tcp ] && flag="-ltn" || flag="-lun"
    netstat $flag 2>/dev/null | awk -v p=":$port" '$4 ~ p"$"' | head -n1
  elif [ -r /proc/net/tcp ]; then
    # Repli : lecture directe du noyau (port en hexadécimal, état 0A = LISTEN en TCP, 07 en UDP)
    local hex state files
    hex="$(printf '%04X' "$port")"
    [ "$proto" = tcp ] && state=0A || state=07
    files="/proc/net/$proto /proc/net/${proto}6"
    # shellcheck disable=SC2086
    awk -v h="$hex" -v st="$state" -v p="$port" '$4 == st && $2 ~ (":" h "$") { split($2, a, ":"); print "x x x " (a[1] ~ /^0+$/ ? "*" : (length(a[1]) > 8 ? "[ipv6]" : "ip")) ":" p; exit }' $files 2>/dev/null | head -n1
  else
    echo "?"
  fi
}
for entry in "${PORTS[@]}"; do
  read -r proto port label <<<"$entry"
  line="$(listening "$proto" "$port")"
  if [ "$line" = "?" ]; then
    warn "$label ($port/$proto) : ni « ss » ni « netstat » disponibles"
  elif [ -n "$line" ]; then
    proc="$(grep -o 'users:(("[^"]*"' <<<"$line" | cut -d'"' -f2)"
    addr="$(awk '{print $4}' <<<"$line")"
    ok "$label : $port/$proto en écoute sur $addr${proc:+ (processus : $proc)}"
    case "$addr" in 127.*|\[::1\]*|localhost*) warn "  écoute uniquement en local : mettre HTTP_HOST / HTTPS_HOST / TRACKER_HOST à 0.0.0.0";; esac
  else
    ko "$label : rien n'écoute sur $port/$proto (le serveur est-il lancé ? « npm start »)"
  fi
done

# ------------------------------------------------------------------
echo
echo "${B}2. Pare-feu${N}"
[ "$(id -u)" -ne 0 ] && warn "lancé sans sudo : le pare-feu peut ne pas être lisible"

FW="aucun"
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
  FW="ufw"
  rules="$(ufw status 2>/dev/null)"
  for entry in "${PORTS[@]}"; do
    read -r proto port label <<<"$entry"
    if grep -Eq "^${port}(/${proto})?[[:space:]].*ALLOW" <<<"$rules"; then ok "ufw autorise $port/$proto ($label)"
    else ko "ufw n'autorise pas $port/$proto ($label)"; fi
  done
elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
  FW="firewalld"
  for entry in "${PORTS[@]}"; do
    read -r proto port label <<<"$entry"
    if [ "$(firewall-cmd --query-port="$port/$proto" 2>/dev/null)" = yes ]; then ok "firewalld autorise $port/$proto ($label)"
    else ko "firewalld n'autorise pas $port/$proto ($label)"; fi
  done
elif command -v iptables >/dev/null 2>&1 && iptables -S INPUT >/dev/null 2>&1; then
  FW="iptables"
  policy="$(iptables -S INPUT | awk '/^-P INPUT/ {print $3}')"
  for entry in "${PORTS[@]}"; do
    read -r proto port label <<<"$entry"
    if iptables -C INPUT -p "$proto" --dport "$port" -j ACCEPT 2>/dev/null; then ok "iptables autorise $port/$proto ($label)"
    elif [ "$policy" = ACCEPT ] && ! iptables -S INPUT | grep -Eq -- "-j (DROP|REJECT)"; then ok "iptables : tout est accepté par défaut ($port/$proto)"
    else ko "iptables : pas de règle ACCEPT pour $port/$proto ($label)"; fi
  done
fi
[ "$FW" = "aucun" ] && ok "aucun pare-feu actif détecté (ufw, firewalld, iptables)"

# ------------------------------------------------------------------
echo
echo "${B}3. Test de connexion${N}"
target="${HOST:-127.0.0.1}"

tcp_connect() {
  timeout 3 bash -c "exec 3<>/dev/tcp/$1/$2" 2>/dev/null
}

if tcp_connect "$target" "$HTTP_PORT"; then
  code="$(command -v curl >/dev/null && curl -s -o /dev/null -w '%{http_code}' --max-time 3 "http://$target:$HTTP_PORT/api/server")"
  if [ "$code" = 401 ] || [ "$code" = 200 ]; then ok "Interface web joignable sur http://$target:$HTTP_PORT (MAirTrack répond)"
  else ok "Port $HTTP_PORT/tcp joignable sur $target${code:+ (HTTP $code)}"; fi
else
  ko "Port $HTTP_PORT/tcp injoignable sur $target"
fi
if [ "$HTTPS_ENABLED" != "false" ]; then
  if tcp_connect "$target" "$HTTPS_PORT"; then
    ok "Interface web HTTPS joignable sur https://$target:$HTTPS_PORT (certificat auto-signé : avertissement normal dans le navigateur)"
  else ko "Port HTTPS $HTTPS_PORT/tcp injoignable sur $target"; fi
fi
if [ "$TCP_ENABLED" != "false" ]; then
  if tcp_connect "$target" "$TCP_PORT"; then ok "Port Teltonika $TCP_PORT/tcp joignable sur $target"
  else ko "Port Teltonika $TCP_PORT/tcp injoignable sur $target"; fi
fi
[ "$UDP_ENABLED" != "false" ] && warn "UDP $UDP_PORT : impossible à tester de façon fiable (pas de connexion en UDP) ; vérifier les points 1 et 2"

if [ -n "$HOST" ]; then
  echo
  warn "Un test vers l'adresse publique depuis le serveur lui-même peut échouer à cause de la box (NAT loopback)."
  warn "Pour un test fiable, lancer ce script depuis une autre connexion (ex. partage 4G) ou un site de test de ports."
fi

# ------------------------------------------------------------------
echo
if [ "$FAILED" -eq 0 ]; then
  echo "${G}${B}Tout est en ordre.${N}"
else
  echo "${R}${B}Des problèmes ont été détectés.${N} Pour ouvrir les ports : sudo ./scripts/open-ports.sh"
fi
echo "Rappel : sur une box ou chez un hébergeur cloud, il faut aussi rediriger / autoriser ces ports"
echo "dans leur interface (redirection NAT, groupe de sécurité…)."
exit "$FAILED"
