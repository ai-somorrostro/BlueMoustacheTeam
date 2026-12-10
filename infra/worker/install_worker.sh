#!/usr/bin/env bash
# =============================================================================
# install_worker.sh · worker de Prefect como servicio en g4-gpu · Blue Mustache Team
#
# El flow diario (ejecucion-diaria/diario, 03:00 Europe/Madrid) lo ejecuta un worker del pool vigilante-pool.
# Aquí el worker corre como servicio systemd con un usuario de sistema propio, no desde el home de nadie:
#   - usuario bmt-worker (sin shell ni contraseña), home /var/lib/bmt-worker
#   - código en /srv/bmt-worker/app (git archive del commit del repo, de root: el servicio no puede cambiarlo)
#   - solo /srv/bmt-worker/app/data escribible por bmt-worker (descargas, parquet, estado)
#   - secretos en /var/lib/bmt-worker/bmt-secrets (600): es-ingest.env, postgres-ingesta.env,
#     kafka-ingesta.env y es-certs/ca.crt
#   - venv en /opt/bmt-worker/venv (de root) con las versiones fijadas del repo
#   - el deployment se vuelve a registrar desde /srv/bmt-worker/app (deja de apuntar a un home personal)
# Idempotente: relanzarlo actualiza el código al commit del repo y reinicia el servicio. data/ se conserva.
#
# Uso (en g4-gpu, como g4, desde la raíz de un clon del repo en develop, p. ej. ~/bmt-api-src):
#   sudo bash infra/worker/install_worker.sh            instala / actualiza y verifica
#   sudo bash infra/worker/install_worker.sh --verify   solo comprobaciones
# Origen de los secretos: ~/bmt-secrets del usuario que lo lanza, o la carpeta de BMT_SECRETOS_ORIGEN.
# =============================================================================
set -euo pipefail

MODO="instalar"
case "${1:-}" in
  "")        ;;
  --verify)  MODO="verificar" ;;
  -h|--help) sed -n '2,22p' "$0"; exit 0 ;;
  *)         echo "Opción desconocida: $1 (usa --help)"; exit 2 ;;
esac
[[ $EUID -eq 0 ]] || { echo "Lánzalo con sudo: sudo bash $0 ${1:-}"; exit 1; }

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
USUARIO="${SUDO_USER:-root}"
HOME_USUARIO="$(getent passwd "$USUARIO" | cut -d: -f6)"
ORIGEN_SECRETOS="${BMT_SECRETOS_ORIGEN:-$HOME_USUARIO/bmt-secrets}"
SVC=bmt-worker
APP=/srv/bmt-worker/app
DATA="$APP/data"
VENV=/opt/bmt-worker/venv
HOME_SVC=/var/lib/bmt-worker
SECRETOS="$HOME_SVC/bmt-secrets"
FICHEROS_SECRETOS=(es-ingest.env postgres-ingesta.env kafka-ingesta.env)
REQUISITOS=(ingesta procesamiento mensajeria orquestacion postgres rag)
POOL=vigilante-pool
DEPLOYMENT=ejecucion-diaria/diario
API_PREFECT=http://127.0.0.1:4200/api

DIR_EVID="$HOME_USUARIO/bmt-infra/evidencias"
install -d -o "$USUARIO" -g "$USUARIO" -m 755 "$DIR_EVID"
LOG="$DIR_EVID/$(date +%F)-worker-$MODO.log"
exec > >(tee -a "$LOG") 2>&1
echo "== install_worker.sh $MODO · $(date -u '+%F %T') UTC · repo $REPO =="

OK=0; FALLOS=0
ok()    { echo "  OK    $*"; OK=$((OK + 1)); }
fallo() { echo "  FALLO $*"; FALLOS=$((FALLOS + 1)); }
die()   { echo "ERROR: $*"; exit 1; }
como_worker() { sudo -u "$SVC" -H env HOME="$HOME_SVC" PYTHONPATH="$APP" PREFECT_API_URL="$API_PREFECT" \
                PREFECT_HOME="$HOME_SVC/.prefect" DO_NOT_TRACK=1 PREFECT_SERVER_ANALYTICS_ENABLED=false "$@"; }

instalar() {
  echo "-- comprobaciones previas"
  git -C "$REPO" rev-parse --verify -q HEAD >/dev/null || die "$REPO no es un clon de git"
  [[ -z "$(git -C "$REPO" status --porcelain --untracked-files=no)" ]] || die "$REPO tiene cambios sin commitear"
  [[ -f "$REPO/orquestacion/worker.py" ]] || die "Falta orquestacion/worker.py (¿develop con la #32?)"
  for f in "${FICHEROS_SECRETOS[@]}" es-certs/ca.crt; do
    [[ -r "$ORIGEN_SECRETOS/$f" ]] || die "Falta $ORIGEN_SECRETOS/$f (usa BMT_SECRETOS_ORIGEN=/ruta si está en otra carpeta)"
  done
  systemctl is-active --quiet prefect-server || die "prefect-server no está activo"
  echo "   commit: $(git -C "$REPO" log --oneline -1)"

  echo "-- usuario de sistema $SVC"
  id "$SVC" &>/dev/null || useradd --system --home-dir "$HOME_SVC" --create-home --shell /usr/sbin/nologin "$SVC"
  passwd -l "$SVC" >/dev/null
  install -d -o "$SVC" -g "$SVC" -m 700 "$HOME_SVC" "$HOME_SVC/.prefect"

  echo "-- código en $APP (de root) y data/ escribible solo por $SVC"
  install -d -o root -g root -m 755 /srv/bmt-worker "$APP"
  find "$APP" -mindepth 1 -maxdepth 1 ! -name data -exec rm -rf {} +
  git -C "$REPO" archive HEAD | tar -x -C "$APP" --exclude='data/*'
  git -C "$REPO" rev-parse HEAD > "$APP/COMMIT"
  chown root:root "$APP"
  find "$APP" -mindepth 1 -maxdepth 1 ! -name data -exec chown -R root:root {} + -exec chmod -R u=rwX,go=rX {} +
  install -d -o "$SVC" -g "$SVC" -m 750 "$DATA"
  chown -R "$SVC:$SVC" "$DATA"; chmod -R u=rwX,g=rX,o= "$DATA"

  echo "-- venv con las versiones fijadas del repo (tarda la primera vez)"
  install -d -o root -g root -m 755 /opt/bmt-worker
  [[ -x "$VENV/bin/python" ]] || python3 -m venv "$VENV"
  local reqs=(); for r in "${REQUISITOS[@]}"; do reqs+=(-r "$APP/$r/requirements.txt"); done
  "$VENV/bin/pip" install --quiet --disable-pip-version-check "${reqs[@]}"
  "$VENV/bin/pip" check
  "$VENV/bin/pip" freeze > "$DIR_EVID/$(date +%F)-worker-requirements.lock"

  echo "-- secretos en $SECRETOS (600, solo $SVC; nunca se imprimen)"
  install -d -o "$SVC" -g "$SVC" -m 700 "$SECRETOS" "$SECRETOS/es-certs"
  for f in "${FICHEROS_SECRETOS[@]}"; do install -o "$SVC" -g "$SVC" -m 600 "$ORIGEN_SECRETOS/$f" "$SECRETOS/$f"; done
  install -o "$SVC" -g "$SVC" -m 644 "$ORIGEN_SECRETOS/es-certs/ca.crt" "$SECRETOS/es-certs/ca.crt"
  # Los .env del equipo traen rutas de /home/<usuario> que bmt-worker no puede leer: la CA pasa a su copia
  sed -i "s#^KAFKA_CA=.*#KAFKA_CA=$SECRETOS/es-certs/ca.crt#" "$SECRETOS/kafka-ingesta.env"

  echo "-- deployment re-registrado desde $APP (no desde un home personal)"
  ( cd "$APP" && como_worker "$VENV/bin/python" -m orquestacion.worker --desplegar )

  echo "-- servicio systemd"
  install -o root -g root -m 644 "$APP/infra/worker/systemd/$SVC.service" "/etc/systemd/system/$SVC.service"
  systemctl daemon-reload
  systemctl enable "$SVC" >/dev/null 2>&1
  systemctl restart "$SVC"
  echo -n "-- esperando a que el worker aparezca en el pool "
  for _ in $(seq 1 20); do
    trabajadores_online >/dev/null && break
    systemctl is-active --quiet "$SVC" || break
    echo -n "."; sleep 3
  done
  echo
  if trabajadores_online >/dev/null; then
    echo "LISTO: worker en línea en $POOL"
  else
    echo "NO ARRANCÓ. Últimas líneas del journal:"; journalctl -u "$SVC" -n 30 --no-pager; exit 1
  fi
}

trabajadores_online() {
  curl -s --max-time 5 -X POST "$API_PREFECT/work_pools/$POOL/workers/filter" -H 'Content-Type: application/json' \
       -d '{}' | python3 -c 'import json,sys; w=[x["name"] for x in json.load(sys.stdin) if x.get("status")=="ONLINE"]; print(" ".join(w)); sys.exit(0 if w else 1)'
}

verificar() {
  echo "-- verificación"
  [[ "$(getent passwd "$SVC" | cut -d: -f7)" == /usr/sbin/nologin ]] && ok "$SVC sin shell" || fallo "$SVC tiene shell"
  passwd -S "$SVC" | awk '{print $2}' | grep -q '^L' && ok "$SVC con contraseña bloqueada" || fallo "$SVC con contraseña"
  sudo -u "$SVC" test -w "$APP/orquestacion/flows.py" && fallo "$SVC puede modificar el código" || ok "$SVC no puede modificar el código"
  sudo -u "$SVC" test -w "$DATA" && ok "$SVC puede escribir en data/" || fallo "$SVC no puede escribir en data/"
  local f mal=0
  for f in "${FICHEROS_SECRETOS[@]}"; do
    [[ "$(stat -c '%U %a' "$SECRETOS/$f" 2>/dev/null)" == "$SVC 600" ]] || { fallo "$SECRETOS/$f no es $SVC 600"; mal=1; }
  done
  (( mal )) || ok "secretos 600 de $SVC (es-ingest, postgres-ingesta, kafka-ingesta)"
  [[ "$(stat -c '%a' "$SECRETOS")" == 700 ]] && ok "$SECRETOS 700" || fallo "$SECRETOS no es 700"
  grep -q -E '=/home/' "$SECRETOS"/*.env && fallo "algún .env de $SVC apunta a /home (bmt-worker no puede leerlo)" \
    || ok "ningún .env de $SVC apunta a /home"
  sudo -u "$SVC" test -r "$SECRETOS/es-certs/ca.crt" && ok "$SVC lee la CA" || fallo "$SVC no lee la CA"
  systemctl is-enabled --quiet "$SVC" && ok "$SVC habilitado al arranque" || fallo "$SVC no habilitado"
  systemctl is-active --quiet "$SVC" && ok "$SVC activo" || fallo "$SVC parado"
  [[ "$(systemctl show -p User --value "$SVC")" == "$SVC" ]] && ok "corre como $SVC" || fallo "no corre como $SVC"
  local w; w="$(trabajadores_online || true)"
  [[ -n "$w" ]] && ok "worker ONLINE en $POOL: $w" || fallo "ningún worker ONLINE en $POOL"
  local insp; insp="$(cd "$APP" && como_worker "$VENV/bin/prefect" deployment inspect "$DEPLOYMENT" 2>/dev/null || true)"
  grep -q "'directory': '$APP'" <<<"$insp" && ok "el deployment ejecuta desde $APP" \
    || fallo "el deployment no apunta a $APP (¿sigue en un home personal?)"
  grep -q "'cron': '0 3 \* \* \*'" <<<"$insp" && ok "programado a las 03:00 (Europe/Madrid)" || fallo "cron distinto de 0 3 * * *"
  ( cd "$APP" && como_worker "$VENV/bin/python" -c 'import orquestacion.flows, comprobador.comprobar' ) \
    && ok "el código de los flows importa con el venv del servicio" || fallo "fallan los imports de los flows"
  [[ -n "$(git -C "$REPO" rev-parse HEAD 2>/dev/null)" && "$(cat "$APP/COMMIT" 2>/dev/null)" == "$(git -C "$REPO" rev-parse HEAD)" ]] \
    && ok "código desplegado = commit $(cut -c1-7 "$APP/COMMIT")" || fallo "código desplegado distinto del repo"
  journalctl -u "$SVC" -n 50 -o cat --no-pager | grep -qi "worker.*start\|started\|polling" \
    && ok "el journal muestra el worker escuchando" || echo "  INFO  sin líneas de arranque en el journal todavía"
  local nivel; nivel="$(systemd-analyze security "$SVC" 2>/dev/null | tail -1 || true)"
  [[ -n "$nivel" ]] && echo "  INFO  systemd-analyze security: $nivel"
  echo "== $OK OK, $FALLOS FALLOS · log: $LOG =="
  (( FALLOS == 0 ))
}

[[ "$MODO" == "instalar" ]] && instalar
verificar
