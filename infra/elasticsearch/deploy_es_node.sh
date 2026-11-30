#!/usr/bin/env bash
# Despliega (o redespliega) un nodo del clúster desde g4-logstash-kibana.
# Uso: ./deploy_es_node.sh <1|2|3> [--wipe]
#   --wipe       borra los datos locales del nodo (despliegue desde cero)
#   --bootstrap  solo lo usa bootstrap_cluster.sh la primera vez
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
source "$DIR/nodes.env"

N="${1:-}"
[[ "$N" =~ ^[123]$ ]] || { echo "Uso: $0 <1|2|3> [--wipe]"; exit 2; }
shift
WIPE=0; BOOTSTRAP=0
for a in "$@"; do
  case "$a" in
    --wipe) WIPE=1 ;;
    --bootstrap) BOOTSTRAP=1; WIPE=1 ;;
    *) echo "Opción desconocida: $a"; exit 2 ;;
  esac
done

IP_VAR="NODE${N}_IP"; IP="${!IP_VAR}"; NAME="g4-es-node-$N"
CERTS="$SECRETS_DIR/es-certs"; PASSF="$SECRETS_DIR/elastic.pass"
[[ -s "$PASSF" ]] || { echo "Falta $PASSF: ejecuta antes bootstrap_cluster.sh"; exit 1; }
PASS="$(cat "$PASSF")"
log() { echo "[$(date +%H:%M:%S)] $*"; }
escurl() { curl -s --cacert "$CERTS/ca.crt" -K- "$@" <<< "user = \"elastic:$PASS\""; }

# Contraseña de sudo: se pide una vez y se comprueba antes de tocar nada
if [[ -z "${SUDO_PASS:-}" ]]; then read -rsp "Contraseña de sudo de g4: " SUDO_PASS; echo; fi
printf '%s\n' "$SUDO_PASS" | ssh -o BatchMode=yes "g4@$IP" "sudo -S -p '' -v" 2>/dev/null || { echo "ERROR: contraseña de sudo incorrecta en $NAME"; exit 1; }

log "1/3 Copiando script, configuración y certificados a $NAME ($IP)"
ssh -o BatchMode=yes "g4@$IP" "rm -rf /tmp/bmt-es && mkdir -m 700 /tmp/bmt-es"
scp -q "$DIR/node_setup.sh" "$DIR/nodes.env" "$CERTS/ca.crt" "$CERTS/$NAME.crt" "$CERTS/$NAME.key" "$PASSF" "g4@$IP:/tmp/bmt-es/"

log "2/3 Instalando y configurando $NAME"
printf '%s\n' "$SUDO_PASS" | ssh -o BatchMode=yes "g4@$IP" "sudo -S -p '' bash /tmp/bmt-es/node_setup.sh $N $WIPE $BOOTSTRAP; rc=\$?; rm -rf /tmp/bmt-es; exit \$rc"

if [[ "$BOOTSTRAP" == 1 ]]; then log "Modo bootstrap: la espera la hace bootstrap_cluster.sh"; exit 0; fi

log "3/3 Esperando a que $NAME entre en el clúster y esté en verde"
for i in $(seq 1 60); do
  if escurl "https://$IP:9200/_cat/nodes?h=name" | grep -qx "$NAME"; then break; fi
  if [[ $i == 60 ]]; then echo "ERROR: $NAME no ha entrado en 5 min. En el nodo: sudo journalctl -u elasticsearch -n 50"; exit 1; fi
  sleep 5
done
escurl "https://$IP:9200/_cluster/health?wait_for_status=green&timeout=300s&pretty" | grep -E '"status"|number_of_nodes|unassigned_shards'
escurl "https://$IP:9200/_cat/nodes?v&h=name,ip,node.role,master,heap.percent,ram.percent"
log "OK: $NAME desplegado"
