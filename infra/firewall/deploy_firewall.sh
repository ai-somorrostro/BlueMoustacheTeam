#!/usr/bin/env bash
# deploy_firewall.sh · firewall nftables en los 3 nodos de Elasticsearch del grupo 4.
#   - 9300 (transporte): solo entre los nodos.
#   - 9200 (API REST): solo desde los nodos, g4-lk y la GPU (ES_CLIENTES en firewall.env).
#   - Todo lo demás (SSH incluido) no se toca: la cadena tiene policy accept.
# Se aplica nodo a nodo, con marcha atrás automática: si tras aplicar las reglas el clúster no sigue
# en verde con 3 nodos, no se confirma y el nodo se abre solo a los ROLLBACK_SEG segundos.
# Idempotente: relanzarlo sin cambios no toca nada.
#
# Uso (en g4-lk, como g4, SIN sudo, desde ~/bmt-infra/firewall; pide la contraseña de sudo una vez):
#   bash deploy_firewall.sh              aplica en los 3 nodos y verifica
#   bash deploy_firewall.sh --verify     solo comprobaciones
#   bash deploy_firewall.sh --rollback   EMERGENCIA: quita el firewall de los 3 nodos

set -euo pipefail
umask 077

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=firewall.env
source "$DIR/firewall.env"
SECRETS_DIR="${SECRETS_DIR:-$HOME/bmt-secrets}"
CA_CERT="$SECRETS_DIR/es-certs/ca.crt"
ELASTIC_PASS_FILE="$SECRETS_DIR/elastic.pass"
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=8)

MODO="aplicar"
case "${1:-}" in
  "")          ;;
  --verify)    MODO="verificar" ;;
  --rollback)  MODO="rollback" ;;
  -h|--help)   sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
  *)           echo "Opción desconocida: $1 (usa --help)"; exit 2 ;;
esac

DIR_EVID="$HOME/bmt-infra/evidencias"; mkdir -p "$DIR_EVID"
LOG="$DIR_EVID/$(date +%F)-firewall-$MODO.log"
exec > >(tee -a "$LOG") 2>&1

log()  { printf '\n\033[1;34m[*]\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m[ok]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[!]\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31m[x]\033[0m %s\n' "$*"; exit 1; }

[[ $EUID -ne 0 ]] || die "Lánzalo como g4, sin sudo (el script la pide una vez)."
[[ "$(hostname -s)" == "$CONTROL_HOST" ]] || die "Esta máquina es $(hostname -s), no $CONTROL_HOST."
for b in curl jq; do command -v "$b" >/dev/null || die "Falta '$b'"; done
[[ -r "$CA_CERT" ]] || die "No encuentro la CA en $CA_CERT"
[[ -r "$ELASTIC_PASS_FILE" ]] || die "No encuentro $ELASTIC_PASS_FILE"

TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

# ---------------------------------------------------------------- utilidades
en_nodo() {  # en_nodo IP "comando"  (con sudo; la contraseña va por stdin, nunca en la línea de comandos)
  printf '%s\n' "$SUDO_PASS" | ssh "${SSH_OPTS[@]}" "g4@$1" "sudo -S -p '' $2"
}

salud() {  # salud IP -> imprime "status nodos"
  curl -s --max-time 8 --cacert "$CA_CERT" \
    -K <(printf 'user = "elastic:%s"\n' "$(cat "$ELASTIC_PASS_FILE")") \
    "https://$1:9200/_cluster/health" | jq -r '"\(.status) \(.number_of_nodes)"' 2>/dev/null || echo "sin_respuesta 0"
}

puerto_abierto() {  # puerto_abierto IP PUERTO  (desde esta máquina)
  timeout 4 bash -c "</dev/tcp/$1/$2" 2>/dev/null
}

generar_reglas() {
  local nodos clientes
  nodos="$(echo "$ES_NODOS" | tr -s ' ' | sed 's/ /, /g')"
  clientes="$(echo "$ES_CLIENTES" | tr -s ' ' | sed 's/ /, /g')"
  cat > "$TMP/bmt-firewall.nft" <<EOF
#!/usr/sbin/nft -f
# Generado por infra/firewall/deploy_firewall.sh: no editar a mano (cambiar firewall.env).
# Reemplazo atómico de la tabla propia; no toca ninguna otra regla del sistema.
table inet bmt_filter
delete table inet bmt_filter
table inet bmt_filter {
	set es_nodos {
		type ipv4_addr
		elements = { $nodos }
	}
	set es_clientes {
		type ipv4_addr
		elements = { $clientes }
	}
	counter bloqueado_9200 { }
	counter bloqueado_9300 { }
	chain entrada {
		type filter hook input priority filter; policy accept;
		iif "lo" accept
		tcp dport 9300 ip saddr @es_nodos accept
		tcp dport 9300 counter name "bloqueado_9300" drop
		tcp dport 9200 ip saddr @es_nodos accept
		tcp dport 9200 ip saddr @es_clientes accept
		tcp dport 9200 counter name "bloqueado_9200" drop
	}
}
EOF
}

# ---------------------------------------------------------------- sudo una vez
if [[ "$MODO" != "verificar" ]]; then
  if [[ -z "${SUDO_PASS:-}" ]]; then read -rsp "Contraseña de sudo de g4: " SUDO_PASS; echo; fi
fi

# ---------------------------------------------------------------- rollback de emergencia
if [[ "$MODO" == "rollback" ]]; then
  for ip in $ES_NODOS; do
    log "Quitando el firewall de $ip"
    ssh "${SSH_OPTS[@]}" "g4@$ip" "rm -rf /tmp/bmt-fw && mkdir -m 700 /tmp/bmt-fw" \
      && scp -q "${SSH_OPTS[@]}" "$DIR/node_firewall.sh" "g4@$ip:/tmp/bmt-fw/" \
      && en_nodo "$ip" "bash /tmp/bmt-fw/node_firewall.sh rollback" \
      || warn "No se pudo en $ip"
  done
  ok "Firewall quitado. Estado del clúster: $(salud "${ES_NODOS%% *}")"
  exit 0
fi

# ---------------------------------------------------------------- aplicar, nodo a nodo
if [[ "$MODO" == "aplicar" ]]; then
  generar_reglas
  log "Reglas generadas (nodos: $ES_NODOS · clientes 9200: $ES_CLIENTES)"
  read -r st n < <(salud "${ES_NODOS%% *}")
  [[ "$st" == green && "$n" == 3 ]] || die "El clúster no está en verde con 3 nodos ($st $n): no se toca nada."

  for ip in $ES_NODOS; do
    log "Nodo $ip"
    printf '%s\n' "$SUDO_PASS" | ssh "${SSH_OPTS[@]}" "g4@$ip" "sudo -S -p '' -v" 2>/dev/null \
      || die "Contraseña de sudo incorrecta o sin acceso a $ip"
    ssh "${SSH_OPTS[@]}" "g4@$ip" "rm -rf /tmp/bmt-fw && mkdir -m 700 /tmp/bmt-fw"
    scp -q "${SSH_OPTS[@]}" "$TMP/bmt-firewall.nft" "$DIR/node_firewall.sh" "g4@$ip:/tmp/bmt-fw/"
    res="$(en_nodo "$ip" "bash /tmp/bmt-fw/node_firewall.sh apply /tmp/bmt-fw/bmt-firewall.nft $ROLLBACK_SEG")"
    echo "    $res"
    if [[ "$res" == SIN_CAMBIOS* ]]; then ok "$ip sin cambios: firewall intacto"; continue; fi

    # Comprobaciones antes de confirmar: SSH vivo, 9200 accesible desde g4-lk y clúster verde estable.
    sleep 20
    ssh "${SSH_OPTS[@]}" "g4@$ip" true || die "Sin SSH a $ip: en ${ROLLBACK_SEG}s se abre solo"
    puerto_abierto "$ip" 9200 || die "g4-lk no llega al 9200 de $ip: no se confirma (marcha atrás en curso)"
    estable=0
    for _ in 1 2 3 4; do
      read -r st n < <(salud "$ip")
      echo "    salud: $st $n"
      if [[ "$st" == green && "$n" == 3 ]]; then estable=$((estable+1)); else estable=0; fi
      (( estable >= 2 )) && break
      sleep 15
    done
    (( estable >= 2 )) || die "El clúster no se mantiene verde con 3 nodos tras aplicar en $ip: no se confirma (marcha atrás en curso)"

    # Si la confirmación falla, no se espera al temporizador: se deshace ya y se para el despliegue.
    if ! res="$(en_nodo "$ip" "bash /tmp/bmt-fw/node_firewall.sh confirm /tmp/bmt-fw/bmt-firewall.nft")" \
       || [[ "$res" != *CONFIRMADO* ]]; then
      echo "    $res"
      warn "Falló la confirmación en $ip: deshaciendo ya"
      en_nodo "$ip" "bash /tmp/bmt-fw/node_firewall.sh rollback" || true
      die "No se pudo dejar persistente el firewall en $ip (nodo abierto). Revisa: sudo journalctl -u bmt-firewall -n 30"
    fi
    echo "    $res"
    ssh "${SSH_OPTS[@]}" "g4@$ip" "rm -rf /tmp/bmt-fw"
    ok "$ip protegido y persistente"
  done
fi

# ---------------------------------------------------------------- verificación
log "Verificación"
OK=0; FALLOS=0
comprobar() {
  local d="$1"; shift
  if "$@" >/dev/null 2>&1; then echo "  [OK]    $d"; OK=$((OK+1)); else echo "  [FALLO] $d"; FALLOS=$((FALLOS+1)); fi
}
gpu_llega() {
  ssh "${SSH_OPTS[@]}" -p "$GPU_SSH_PORT" "g4@$GPU_SSH_HOST" "timeout 4 bash -c '</dev/tcp/$1/9200'"
}
read -r st n < <(salud "${ES_NODOS%% *}")
comprobar "clúster green con 3 nodos ($st $n)" test "$st $n" = "green 3"
for ip in $ES_NODOS; do
  echo "-- $ip"
  estado="$(ssh "${SSH_OPTS[@]}" "g4@$ip" "systemctl is-enabled bmt-firewall.service 2>/dev/null; systemctl is-active bmt-fw-rollback.timer 2>/dev/null" || true)"
  comprobar "servicio bmt-firewall enabled" grep -qx enabled <<<"$estado"
  comprobar "sin marcha atrás pendiente" bash -c "! grep -qx active <<<'$estado'"
  comprobar "g4-lk llega al 9200 (permitido)" puerto_abierto "$ip" 9200
  comprobar "la GPU llega al 9200 (permitido)" gpu_llega "$ip"
  comprobar "g4-lk NO llega al 9300 (bloqueado: no es nodo)" bash -c "! timeout 4 bash -c '</dev/tcp/$ip/9300' 2>/dev/null"
done
echo
echo "  Prueba manual desde el portátil (VPN), debe dar False:"
echo "    Test-NetConnection ${ES_NODOS%% *} -Port 9200 | Select-Object TcpTestSucceeded"
echo
ok "Resultado: $OK OK, $FALLOS FALLO · log en $LOG"
(( FALLOS == 0 ))
