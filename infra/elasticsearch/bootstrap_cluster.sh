#!/usr/bin/env bash
# Forma el clúster desde cero. BORRA los datos de los 3 nodos. Solo la primera vez (o para rehacerlo todo).
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
source "$DIR/nodes.env"
CA="$SECRETS_DIR/es-certs/ca.crt"; PASSF="$SECRETS_DIR/elastic.pass"
log() { echo "[$(date +%H:%M:%S)] $*"; }

read -rp "Esto BORRA los datos de los 3 nodos. Escribe BORRAR para seguir: " ok
[[ "$ok" == "BORRAR" ]] || { echo "Cancelado"; exit 1; }

# Contraseña de sudo: una sola vez para todo el proceso
read -rsp "Contraseña de sudo de g4 (se pide una sola vez): " SUDO_PASS; echo
export SUDO_PASS
for n in 1 2 3; do
  ip_var="NODE${n}_IP"
  printf '%s\n' "$SUDO_PASS" | ssh -o BatchMode=yes "g4@${!ip_var}" "sudo -S -p '' -v" 2>/dev/null || { echo "ERROR: contraseña de sudo incorrecta en g4-es-node-$n"; exit 1; }
done
log "Contraseña de sudo correcta en los 3 nodos"

if [[ ! -s "$PASSF" ]]; then
  ( umask 077; openssl rand -base64 48 | tr -dc 'A-Za-z0-9' | head -c 24 > "$PASSF" )
  log "Contraseña de elastic generada en $PASSF"
fi
PASS="$(cat "$PASSF")"
escurl() { curl -s --cacert "$CA" -K- "$@" <<< "user = \"elastic:$PASS\""; }

for n in 1 2 3; do "$DIR/deploy_es_node.sh" "$n" --bootstrap; done

log "Esperando a que se forme el clúster con los 3 nodos"
for i in $(seq 1 30); do
  if escurl "https://$NODE1_IP:9200/_cluster/health?wait_for_nodes=3&wait_for_status=green&timeout=10s" | grep -q '"status":"green"'; then break; fi
  if [[ $i == 30 ]]; then echo "ERROR: el clúster no se ha formado. En cada nodo: sudo journalctl -u elasticsearch -n 50"; exit 1; fi
  sleep 5
done

log "Fijando la contraseña de elastic en el clúster"
escurl -X POST "https://$NODE1_IP:9200/_security/user/elastic/_password" -H "Content-Type: application/json" -d "{\"password\":\"$PASS\"}" >/dev/null

log "Quitando cluster.initial_master_nodes de los 3 nodos"
for n in 1 2 3; do
  ip_var="NODE${n}_IP"
  printf '%s\n' "$SUDO_PASS" | ssh -o BatchMode=yes "g4@${!ip_var}" "sudo -S -p '' sed -i '/^cluster.initial_master_nodes/d' /etc/elasticsearch/elasticsearch.yml"
done
unset SUDO_PASS

escurl "https://$NODE1_IP:9200/_cat/nodes?v&h=name,ip,node.role,master,heap.percent,ram.percent"
log "Clúster formado. A partir de ahora: ./deploy_es_node.sh <n> [--wipe]"
