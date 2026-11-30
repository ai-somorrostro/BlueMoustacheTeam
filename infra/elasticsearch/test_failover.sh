#!/usr/bin/env bash
# Prueba de alta disponibilidad: mata de golpe el proceso de Elasticsearch de un nodo (como un crash u OOM)
# y mide cuánto tarda el clúster en recuperarse solo, sin intervención. No borra ni escribe datos.
# Uso (en g4-lk, desde ~/bmt-infra/elasticsearch): bash test_failover.sh <1|2|3>
# Deja un log con el resultado en ~/bmt-infra/evidencias/ (sin secretos) para la documentación.
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
source "$DIR/nodes.env"

N="${1:-}"
[[ "$N" =~ ^[123]$ ]] || { echo "Uso: $0 <1|2|3>"; exit 2; }
IP_VAR="NODE${N}_IP"; IP="${!IP_VAR}"; NAME="g4-es-node-$N"
# Observador: el primer nodo que no es la víctima
for o in 1 2 3; do [[ "$o" == "$N" ]] && continue; OBS_VAR="NODE${o}_IP"; OBS="${!OBS_VAR}"; break; done

CERTS="$SECRETS_DIR/es-certs"; PASSF="$SECRETS_DIR/elastic.pass"
[[ -s "$PASSF" ]] || { echo "Falta $PASSF"; exit 1; }
PASS="$(cat "$PASSF")"
escurl() { curl -s --max-time 4 --cacert "$CERTS/ca.crt" -K- "$@" <<< "user = \"elastic:$PASS\""; }
health() { escurl "https://$OBS:9200/_cat/health?h=status,node.total,unassign" 2>/dev/null | tr -s ' ' | sed 's/ $//' || true; }
search_code() { escurl -o /dev/null -w '%{http_code}' "https://$OBS:9200/_search?size=0" 2>/dev/null || echo 000; }

EVID="$HOME/bmt-infra/evidencias"; mkdir -p "$EVID"
LOG="$EVID/failover-nodo$N-$(date +%Y%m%d-%H%M%S).log"
exec > >(tee -a "$LOG") 2>&1
log() { echo "[$(date +%H:%M:%S)] $*"; }

log "Prueba de failover: víctima $NAME ($IP), observador $OBS"

# Comprobaciones previas: clúster en verde y reinicio automático configurado en la víctima
H="$(health)"
[[ "$H" == "green 3 0" ]] || { log "ABORTO: el clúster no está en verde con 3 nodos (estado: '${H:-sin respuesta}')"; exit 1; }
R="$(ssh -o BatchMode=yes "g4@$IP" "systemctl show -p Restart --value elasticsearch")"
[[ "$R" == "on-failure" ]] || { log "ABORTO: $NAME tiene Restart=$R; redespliégalo con deploy_es_node.sh $N"; exit 1; }
log "Antes: $H · $NAME con Restart=$R"

if [[ -z "${SUDO_PASS:-}" ]]; then read -rsp "Contraseña de sudo de g4: " SUDO_PASS; echo; fi
printf '%s\n' "$SUDO_PASS" | ssh -o BatchMode=yes "g4@$IP" "sudo -S -p '' -v" 2>/dev/null || { log "ERROR: contraseña de sudo incorrecta en $NAME"; exit 1; }

# Simular el crash: SIGKILL al proceso principal (en LXC "systemctl kill" falla con los procesos auxiliares)
log "Matando con SIGKILL el proceso principal de Elasticsearch en $NAME"
printf '%s\n' "$SUDO_PASS" | ssh -o BatchMode=yes "g4@$IP" \
  "sudo -S -p '' sh -c 'PID=\$(systemctl show -p MainPID --value elasticsearch); [ \"\$PID\" -gt 0 ] && kill -9 \$PID && echo PID \$PID'"
unset SUDO_PASS
T0=$(date +%s); T_DOWN=""; T_BACK=""; T_GREEN=""; FAILED=0; CHECKS=0

printf '%-8s %-8s %-6s %-12s %s\n' "t (s)" "estado" "nodos" "sin asignar" "búsqueda"
for _ in $(seq 1 60); do
  sleep 5
  T=$(( $(date +%s) - T0 ))
  read -r st nodes unas <<< "$(health)"
  code="$(search_code)"; CHECKS=$((CHECKS + 1)); [[ "$code" == 200 ]] || FAILED=$((FAILED + 1))
  printf '%-8s %-8s %-6s %-12s HTTP %s\n' "+$T" "${st:--}" "${nodes:--}" "${unas:--}" "$code"
  if [[ -z "$T_DOWN" && "${nodes:-0}" -lt 3 ]]; then T_DOWN=$T; fi
  if [[ -n "$T_DOWN" && -z "$T_BACK" && "${nodes:-0}" -eq 3 ]]; then T_BACK=$T; fi
  if [[ -n "$T_BACK" && "$st" == green ]]; then T_GREEN=$T; break; fi
done

echo
log "RESULTADO"
echo "  Caída detectada:          ${T_DOWN:-no}${T_DOWN:+ s}"
echo "  Nodo de vuelta (3 nodos): ${T_BACK:-NO VOLVIÓ}${T_BACK:+ s}"
echo "  Clúster en verde:         ${T_GREEN:-NO}${T_GREEN:+ s}"
echo "  Búsquedas fallidas:       $FAILED de $CHECKS"
echo "  Log:                      $LOG"
if [[ -n "$T_GREEN" && "$FAILED" == 0 ]]; then
  log "OK: el clúster siguió dando servicio y se recuperó solo, sin intervención"
else
  log "FALLO: revisa en el nodo 'sudo journalctl -u elasticsearch -n 50'"; exit 1
fi
