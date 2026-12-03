#!/usr/bin/env bash
# =============================================================================
# install_prefect.sh · Blue Mustache Team · Prefect server en g4-gpu
#
# "Jefe de turno" que lanza los flows de la ingesta, los reintenta si fallan y
# apunta lo que pasa en su base de PostgreSQL (prefect). Solo en 127.0.0.1:4200,
# sin telemetría. Necesita antes infra/postgres/install_postgres.sh.
#
# Uso (en g4-gpu, como g4, SIN sudo; pide la contraseña de sudo):
#   bash install_prefect.sh            instala / actualiza y comprueba
#   bash install_prefect.sh --verify   solo comprueba
# =============================================================================
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VERSION="3.9.6"            # la misma que orquestacion/requirements.txt
VENV=/opt/prefect/venv
SECRETS="$HOME/bmt-secrets"

MODO="instalar"
[[ "${1:-}" == "--verify" ]] && MODO="verificar"
[[ $EUID -ne 0 ]] || { echo "Lánzalo como g4, sin sudo: bash $0"; exit 1; }

LOG="$HOME/bmt-infra/evidencias/$(date +%F)-prefect-$MODO.log"
mkdir -p "$(dirname "$LOG")"
exec > >(tee -a "$LOG") 2>&1
info()  { echo "$(date +%T) [INFO]  $*"; }
error() { echo "$(date +%T) [ERROR] $*"; exit 1; }

TMP="$(mktemp -d)"; chmod 700 "$TMP"
trap 'rm -rf "$TMP"' EXIT
export DO_NOT_TRACK=1      # tampoco el cliente de este script manda estadísticas

version_instalada() { "$VENV/bin/python" -c 'import prefect; print(prefect.__version__)' 2>/dev/null || true; }

instalar() {
  [[ -s "$SECRETS/postgres-prefect.env" ]] || error "falta ~/bmt-secrets/postgres-prefect.env: lanza antes infra/postgres/install_postgres.sh"
  local reiniciar=0

  info "== 1. Usuario y carpetas =="
  id prefect >/dev/null 2>&1 || sudo useradd --system --home-dir /var/lib/prefect --shell /usr/sbin/nologin prefect
  sudo install -d -o prefect -g prefect -m 750 /var/lib/prefect
  sudo install -d -o root -g prefect -m 750 /etc/prefect

  info "== 2. Prefect $VERSION en un venv de root (el servicio no puede modificarlo) =="
  [[ -x "$VENV/bin/python" ]] || sudo python3 -m venv "$VENV"
  if [[ "$(version_instalada)" == "$VERSION" ]]; then
    info "prefect $VERSION ya instalado"
  else
    sudo "$VENV/bin/pip" install -q --upgrade pip
    sudo "$VENV/bin/pip" install -q "prefect==$VERSION"
    reiniciar=1
  fi
  "$VENV/bin/pip" freeze > "$HOME/bmt-infra/evidencias/$(date +%F)-prefect-requirements.lock"

  info "== 3. Configuración (solo 127.0.0.1, sin telemetría) =="
  ( umask 077
    { printf '%s\n' "PREFECT_HOME=/var/lib/prefect" "PREFECT_SERVER_API_HOST=127.0.0.1" "PREFECT_SERVER_API_PORT=4200" \
        "PREFECT_SERVER_ANALYTICS_ENABLED=false" "DO_NOT_TRACK=1"
      cat "$SECRETS/postgres-prefect.env"; } > "$TMP/prefect.env" )
  if ! sudo cmp -s "$TMP/prefect.env" /etc/prefect/prefect.env; then
    sudo install -m 640 -o root -g prefect "$TMP/prefect.env" /etc/prefect/prefect.env
    info "actualizado /etc/prefect/prefect.env"; reiniciar=1
  fi
  if ! sudo cmp -s "$DIR/systemd/prefect-server.service" /etc/systemd/system/prefect-server.service; then
    sudo install -m 644 "$DIR/systemd/prefect-server.service" /etc/systemd/system/prefect-server.service
    sudo systemctl daemon-reload
    info "actualizado prefect-server.service"; reiniciar=1
  fi

  info "== 4. Servicio =="
  sudo systemctl enable --quiet prefect-server
  if ! systemctl is-active --quiet prefect-server; then
    sudo systemctl start prefect-server; info "prefect-server arrancado"
  elif (( reiniciar )); then
    sudo systemctl restart prefect-server; info "prefect-server reiniciado (hay cambios)"
  else
    info "sin cambios: prefect-server intacto"
  fi
  local _
  for _ in $(seq 1 30); do [[ "$(curl -s http://127.0.0.1:4200/api/health)" == true ]] && break; sleep 3; done
}

OK=0; FALLOS=0
comprobar() {  # "descripción" comando...
  local d="$1"; shift
  if "$@" >/dev/null 2>&1; then echo "  [OK]    $d"; OK=$((OK+1))
  else echo "  [FALLO] $d"; FALLOS=$((FALLOS+1)); fi
}

verificar() {
  info "== Comprobaciones =="
  comprobar "prefect-server activo y arranca con la máquina" bash -c "systemctl is-active --quiet prefect-server && systemctl is-enabled --quiet prefect-server"
  comprobar "systemd lo reinicia si se cae (Restart=on-failure)" test "$(systemctl show -p Restart --value prefect-server)" = on-failure
  comprobar "corre como el usuario prefect" test "$(ps -o user= -p "$(systemctl show -p MainPID --value prefect-server)" | tr -d ' ')" = prefect
  comprobar "versión $VERSION" test "$(version_instalada)" = "$VERSION"
  comprobar "venv propiedad de root (prefect no puede modificarlo)" test "$(stat -c %U "$VENV/bin/python3")" = root
  comprobar "4200 solo dentro de la GPU (127.0.0.1)" bash -c "ss -ltnH 'sport = :4200' | awk '{print \$4}' | grep -q . && ! ss -ltnH 'sport = :4200' | awk '{print \$4}' | grep -vqx '127.0.0.1:4200'"
  comprobar "la API responde (/api/health = true)" test "$(curl -s http://127.0.0.1:4200/api/health)" = true
  comprobar "guarda su estado en PostgreSQL (tablas en la base prefect)" bash -c \
    "test \"\$(PGPASSWORD=\"\$(cat $SECRETS/postgres/bmt_prefect.pass)\" psql -X -tA -h 127.0.0.1 -U bmt_prefect -d prefect -c \"SELECT count(*) FROM information_schema.tables WHERE table_schema='public'\")\" -gt 0"
  comprobar "telemetría desactivada" sudo grep -qx 'PREFECT_SERVER_ANALYTICS_ENABLED=false' /etc/prefect/prefect.env
  comprobar "configuración root:prefect 640" test "$(sudo stat -c '%U:%G %a' /etc/prefect/prefect.env)" = "root:prefect 640"
  echo
  info "Resultado: $OK OK, $FALLOS FALLO · log en $LOG"
  (( FALLOS == 0 ))
}

info "install_prefect.sh modo=$MODO prefect=$VERSION"
[[ "$MODO" == "instalar" ]] && instalar
verificar
