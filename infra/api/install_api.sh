#!/usr/bin/env bash
# =============================================================================
# install_api.sh · API FastAPI del vigilante en g4-gpu · Blue Mustache Team
#
# Usuario de sistema bmt-api (sin shell ni contraseña), código en /opt/bmt-api (de root, el servicio no
# puede modificarlo), secretos en /var/lib/bmt-api/bmt-secrets (600, solo bmt-api) y servicio systemd
# endurecido en 127.0.0.1:8080 (el extremo del túnel SSH hacia Nginx).
# Idempotente: relanzarlo actualiza el código y las dependencias y reinicia el servicio.
#
# Uso (en g4-gpu, como g4, desde la raíz del repo, p. ej. ~/bmt-git):
#   sudo bash infra/api/install_api.sh            instala / actualiza y verifica
#   sudo bash infra/api/install_api.sh --verify   solo comprobaciones
#
# Secretos que copia de ~/bmt-secrets del usuario que lo lanza (nunca se imprimen):
#   es-api-reader.env (lectura de vigilante-*), es-api-historial.env (solo añadir al historial),
#   postgres-api.env (bmt_api, solo SELECT), postgres-explotabilidad.env (bmt_explotabilidad, solo INSERT),
#   ejecutor-admin.env (EJECUTOR_TOKEN_ADMIN/EJECUTOR_URL), vllm.env y es-certs/ca.crt.
# Usuarios de la API: /var/lib/bmt-api/bmt-secrets/api-usuarios.json (python -m api.crear_token).
# =============================================================================
set -euo pipefail

MODO="instalar"
case "${1:-}" in
  "")        ;;
  --verify)  MODO="verificar" ;;
  -h|--help) sed -n '2,19p' "$0"; exit 0 ;;
  *)         echo "Opción desconocida: $1 (usa --help)"; exit 2 ;;
esac
[[ $EUID -eq 0 ]] || { echo "Lánzalo con sudo: sudo bash $0 ${1:-}"; exit 1; }

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
USUARIO="${SUDO_USER:-root}"
HOME_USUARIO="$(getent passwd "$USUARIO" | cut -d: -f6)"
ORIGEN_SECRETOS="$HOME_USUARIO/bmt-secrets"
SVC=bmt-api
DIR_APP=/opt/bmt-api
HOME_SVC=/var/lib/bmt-api
SECRETOS="$HOME_SVC/bmt-secrets"
PAQUETES=(api rag postgres mensajeria)
FICHEROS_SECRETOS=(es-api-reader.env es-api-historial.env postgres-api.env postgres-explotabilidad.env ejecutor-admin.env vllm.env)

FECHA="$(date +%F)"
DIR_EVID="$HOME_USUARIO/bmt-infra/evidencias"
install -d -o "$USUARIO" -g "$USUARIO" -m 755 "$DIR_EVID"
LOG="$DIR_EVID/$FECHA-api-$MODO.log"
exec > >(tee -a "$LOG") 2>&1
echo "== install_api.sh $MODO · $(date -u '+%F %T') UTC · repo $REPO =="

OK=0; FALLOS=0
ok()    { echo "  OK    $*"; OK=$((OK + 1)); }
fallo() { echo "  FALLO $*"; FALLOS=$((FALLOS + 1)); }
die()   { echo "ERROR: $*"; exit 1; }

instalar() {
  echo "-- comprobaciones previas"
  for p in "${PAQUETES[@]}"; do [[ -f "$REPO/$p/__init__.py" ]] || die "Falta $REPO/$p (¿estás en la raíz del repo?)"; done
  for f in "${FICHEROS_SECRETOS[@]}" es-certs/ca.crt; do
    [[ -r "$ORIGEN_SECRETOS/$f" ]] || die "Falta $ORIGEN_SECRETOS/$f"
  done
  local ocupa
  ocupa="$(ss -ltnpH 'sport = :8080' 2>/dev/null || true)"
  if [[ -n "$ocupa" ]] && ! systemctl is-active --quiet "$SVC"; then
    echo "$ocupa"
    die "El puerto 8080 está ocupado por otro proceso (¿el http.server de prueba del túnel?). Páralo primero."
  fi

  echo "-- usuario de sistema $SVC"
  if ! id "$SVC" &>/dev/null; then
    useradd --system --home-dir "$HOME_SVC" --create-home --shell /usr/sbin/nologin "$SVC"
  fi
  passwd -l "$SVC" >/dev/null
  install -d -o "$SVC" -g "$SVC" -m 700 "$HOME_SVC"

  echo "-- código en $DIR_APP (de root, solo lectura para el servicio)"
  install -d -o root -g root -m 755 "$DIR_APP"
  for p in "${PAQUETES[@]}"; do rm -rf "${DIR_APP:?}/$p"; done
  tar -C "$REPO" --exclude=tests --exclude=eval --exclude=__pycache__ -cf - "${PAQUETES[@]}" | tar -C "$DIR_APP" -xf -
  chown -R root:root "$DIR_APP"/{api,rag,postgres,mensajeria}
  chmod -R u=rwX,go=rX "$DIR_APP"/{api,rag,postgres,mensajeria}

  echo "-- venv con versiones fijadas (api/requirements.txt)"
  [[ -x "$DIR_APP/venv/bin/python" ]] || python3 -m venv "$DIR_APP/venv"
  "$DIR_APP/venv/bin/pip" install --quiet --disable-pip-version-check -r "$DIR_APP/api/requirements.txt"
  "$DIR_APP/venv/bin/python" -m compileall -q "$DIR_APP"/{api,rag,postgres,mensajeria} >/dev/null || true

  echo "-- secretos en $SECRETOS (600, solo $SVC)"
  install -d -o "$SVC" -g "$SVC" -m 700 "$SECRETOS" "$SECRETOS/es-certs"
  for f in "${FICHEROS_SECRETOS[@]}"; do install -o "$SVC" -g "$SVC" -m 600 "$ORIGEN_SECRETOS/$f" "$SECRETOS/$f"; done
  install -o "$SVC" -g "$SVC" -m 644 "$ORIGEN_SECRETOS/es-certs/ca.crt" "$SECRETOS/es-certs/ca.crt"

  echo "-- servicio systemd"
  install -o root -g root -m 644 "$REPO/infra/api/systemd/$SVC.service" "/etc/systemd/system/$SVC.service"
  systemctl daemon-reload
  systemctl enable "$SVC" >/dev/null 2>&1

  if [[ ! -s "$SECRETOS/api-usuarios.json" ]]; then
    echo
    echo "AÚN NO HAY USUARIOS DE LA API. Crea el primero (el token sale UNA vez; no lo pegues en ningún chat):"
    echo "  sudo -u $SVC -H bash -c 'cd $DIR_APP && venv/bin/python -m api.crear_token --rol admin'"
    echo "y relanza: sudo bash infra/api/install_api.sh"
    exit 0
  fi
  systemctl restart "$SVC"
  echo -n "-- esperando a /salud "
  for _ in $(seq 1 30); do
    systemctl is-active --quiet "$SVC" || break
    curl -s -o /dev/null --max-time 2 http://127.0.0.1:8080/salud && break
    echo -n "."; sleep 2
  done
  echo
  if systemctl is-active --quiet "$SVC" && curl -s -o /dev/null --max-time 2 http://127.0.0.1:8080/salud; then
    echo "LISTO: la API responde en 127.0.0.1:8080"
  else
    echo "NO ARRANCÓ. Últimas líneas del journal:"
    journalctl -u "$SVC" -n 30 --no-pager
    exit 1
  fi
}

verificar() {
  echo "-- verificación"
  [[ "$(getent passwd "$SVC" | cut -d: -f7)" == /usr/sbin/nologin ]] && ok "$SVC sin shell" || fallo "$SVC tiene shell"
  passwd -S "$SVC" | awk '{print $2}' | grep -q '^L' && ok "$SVC con contraseña bloqueada" || fallo "$SVC con contraseña"
  sudo -u "$SVC" test -w "$DIR_APP/api/main.py" && fallo "$SVC puede modificar el código" || ok "$SVC no puede modificar el código"
  local f mal=0
  for f in "${FICHEROS_SECRETOS[@]}" api-usuarios.json; do
    [[ "$(stat -c '%U %a' "$SECRETOS/$f" 2>/dev/null)" == "$SVC 600" ]] || { fallo "$SECRETOS/$f no es $SVC 600"; mal=1; }
  done
  (( mal )) || ok "secretos y usuarios con permisos 600 de $SVC"
  [[ "$(stat -c '%a' "$SECRETOS")" == 700 ]] && ok "$SECRETOS 700" || fallo "$SECRETOS no es 700"
  grep -q '"token_sha256"' "$SECRETOS/api-usuarios.json" && ! grep -q 'bmtu_' "$SECRETOS/api-usuarios.json" \
    && ok "api-usuarios.json solo guarda huellas, no tokens" || fallo "api-usuarios.json con tokens en claro"
  systemctl is-enabled --quiet "$SVC" && ok "$SVC habilitado al arranque" || fallo "$SVC no habilitado"
  systemctl is-active --quiet "$SVC" && ok "$SVC activo" || fallo "$SVC parado"
  [[ "$(systemctl show -p User --value "$SVC")" == "$SVC" ]] && ok "corre como $SVC" || fallo "no corre como $SVC"
  local escucha
  escucha="$(ss -ltnH 'sport = :8080' | awk '{print $4}' | sort -u | tr '\n' ' ')"
  [[ "$escucha" == "127.0.0.1:8080 " ]] && ok "escucha solo en 127.0.0.1:8080" || fallo "escucha en: $escucha"
  local salud
  salud="$(curl -s --max-time 30 http://127.0.0.1:8080/salud || true)"
  [[ "$salud" == *'"estado":"ok"'* ]] && ok "/salud: $salud" || fallo "/salud: ${salud:-sin respuesta}"
  [[ "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' \
        -d '{"pregunta":"hola hola"}' http://127.0.0.1:8080/preguntar)" == 401 ]] \
    && ok "/preguntar sin token -> 401" || fallo "/preguntar sin token no da 401"
  [[ "$(curl -s -o /dev/null -w '%{http_code}' -H 'Authorization: Bearer falso' http://127.0.0.1:8080/yo)" == 401 ]] \
    && ok "token falso -> 401" || fallo "token falso no da 401"
  curl -s --max-time 5 http://127.0.0.1:8080/docs | grep -q '/api/openapi.json' \
    && ok "/docs apunta a /api/openapi.json (detrás de Nginx)" || fallo "/docs no apunta a /api/openapi.json"
  curl -sI --max-time 5 http://127.0.0.1:8080/salud | grep -qi '^server:' \
    && fallo "la respuesta revela la cabecera Server" || ok "sin cabecera Server"
  journalctl -u "$SVC" -n 20 -o cat --no-pager | grep -q '^{"ts"' && ok "logs en JSON en el journal" \
    || fallo "no hay logs JSON en el journal"
  local nivel
  nivel="$(systemd-analyze security "$SVC" 2>/dev/null | tail -1 || true)"
  [[ -n "$nivel" ]] && echo "  INFO  systemd-analyze security: $nivel"
  echo "== $OK OK, $FALLOS FALLOS · log: $LOG =="
  (( FALLOS == 0 ))
}

[[ "$MODO" == "instalar" ]] && instalar
verificar
