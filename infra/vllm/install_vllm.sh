#!/usr/bin/env bash
# =============================================================================
# install_vllm.sh · vLLM nativo (venv + systemd) en g4-gpu · Blue Mustache Team
#
# Dos servicios en la misma A800: vllm@llm (puerto 8000) y vllm@embed (8001),
# solo en 127.0.0.1, con API key, usuario sin privilegios y versión fijada.
# Idempotente: relanzarlo sin cambios no reinicia nada.
#
# Uso (en g4-gpu, como g4, desde ~/bmt-infra/vllm):
#   sudo bash install_vllm.sh                 instala / actualiza y verifica
#   sudo bash install_vllm.sh --verify        solo comprobaciones
#   sudo bash install_vllm.sh --rotate-key    nueva API key + reinicio + verificación
#
# Secretos: /etc/vllm/secret.env (root:vllm 640) y copia para el usuario que
# lanza el script en ~/bmt-secrets/vllm.env (600). Nunca en Git ni en el log.
# =============================================================================
set -euo pipefail

DIR_SCRIPT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=vllm.conf
source "$DIR_SCRIPT/vllm.conf"

MODO="instalar"
case "${1:-}" in
  "")            ;;
  --verify)      MODO="verificar" ;;
  --rotate-key)  MODO="rotar" ;;
  -h|--help)     sed -n '2,17p' "$0"; exit 0 ;;
  *)             echo "Opción desconocida: $1 (usa --help)"; exit 2 ;;
esac

[[ $EUID -eq 0 ]] || { echo "Lánzalo con sudo: sudo bash $0 ${1:-}"; exit 1; }
USUARIO="${SUDO_USER:-root}"
HOME_USUARIO="$(getent passwd "$USUARIO" | cut -d: -f6)"

# ---------------------------------------------------------------- log
FECHA="$(date +%F)"
DIR_EVID="$HOME_USUARIO/bmt-infra/evidencias"
install -d -o "$USUARIO" -g "$USUARIO" -m 755 "$DIR_EVID"
LOG="$DIR_EVID/$FECHA-vllm-$MODO.log"
touch "$LOG"; chown "$USUARIO:$USUARIO" "$LOG"
exec > >(tee -a "$LOG") 2>&1

TMP="$(mktemp -d)"; chmod 700 "$TMP"
trap 'rm -rf "$TMP"' EXIT

info()  { echo "$(date +%T) [INFO]  $*"; }
aviso() { echo "$(date +%T) [AVISO] $*"; }
error() { echo "$(date +%T) [ERROR] $*"; exit 1; }

OK=0; FALLOS=0
comprobar() {  # comprobar "descripción" comando...
  local desc="$1"; shift
  if "$@" >/dev/null 2>&1; then echo "  [OK]    $desc"; OK=$((OK+1))
  else echo "  [FALLO] $desc"; FALLOS=$((FALLOS+1)); fi
}

# Lee una variable de un .env sin ejecutarlo (quita comillas).
leer_var() {
  sed -n "s/^$2=//p" "$1" | tail -n1 | sed 's/^"\(.*\)"$/\1/'
}

REINICIAR_TODO=0
declare -A REINICIAR=()

# Copia un fichero solo si cambia. Devuelve 0 si lo ha cambiado.
instalar_si_cambia() {  # origen destino modo propietario:grupo
  if [[ -f "$2" ]] && cmp -s "$1" "$2"; then return 1; fi
  install -m "$3" -o "${4%%:*}" -g "${4##*:}" "$1" "$2"
  info "actualizado $2"
  return 0
}

# ---------------------------------------------------------------- 1. comprobaciones
comprobar_entorno() {
  info "== 1. Entorno =="
  command -v nvidia-smi >/dev/null || error "no hay nvidia-smi"
  nvidia-smi --query-gpu=name,driver_version,memory.total,memory.used --format=csv,noheader \
    | sed 's/^/  GPU: /'
  python3 -c 'import sys; assert sys.version_info >= (3, 11)' \
    || error "vLLM $VLLM_VERSION necesita Python >= 3.11"
  local libre_gb; libre_gb=$(df -BG --output=avail / | tail -n1 | tr -dc '0-9')
  (( libre_gb > 60 )) || error "solo quedan ${libre_gb} GB libres (hacen falta ~60)"
  info "Python $(python3 -V | cut -d' ' -f2), ${libre_gb} GB libres"

  local faltan=()
  dpkg -s python3-venv  >/dev/null 2>&1 || faltan+=(python3-venv)
  dpkg -s python3-dev   >/dev/null 2>&1 || faltan+=(python3-dev)
  dpkg -s build-essential >/dev/null 2>&1 || faltan+=(build-essential)  # Triton compila con gcc
  command -v curl >/dev/null || faltan+=(curl)
  if (( ${#faltan[@]} )); then
    info "instalando paquetes: ${faltan[*]} (espera si unattended-upgrades tiene dpkg)"
    DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=600 update -qq
    DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=600 install -y -qq "${faltan[@]}"
  fi
}

# ---------------------------------------------------------------- 2. usuario y carpetas
preparar_usuario() {
  info "== 2. Usuario y carpetas =="
  if ! id vllm >/dev/null 2>&1; then
    useradd --system --home-dir "$DATA_DIR" --shell /usr/sbin/nologin vllm
    info "creado usuario de sistema vllm"
  fi
  install -d -m 750 -o vllm -g vllm "$DATA_DIR" "$DATA_DIR/hf" "$DATA_DIR/cache"
  install -d -m 750 -o root -g vllm "$CONF_DIR"
  install -d -m 755 -o root -g root "$(dirname "$VENV_DIR")"
}

# ---------------------------------------------------------------- 3. venv
version_instalada() {
  "$VENV_DIR/bin/python" -c 'import vllm; print(vllm.__version__)' 2>/dev/null || true
}

instalar_venv() {
  info "== 3. venv con vllm==$VLLM_VERSION =="
  # El venv es de root: el servicio (usuario vllm) puede ejecutarlo pero no modificarlo.
  [[ -x "$VENV_DIR/bin/python" ]] || { python3 -m venv "$VENV_DIR"; info "venv creado en $VENV_DIR"; }
  local actual; actual="$(version_instalada)"
  if [[ "$actual" == "$VLLM_VERSION" ]]; then
    info "vllm $actual ya instalado: sin cambios"
  else
    info "instalando vllm==$VLLM_VERSION (antes: ${actual:-ninguna}); tarda varios minutos"
    "$VENV_DIR/bin/pip" install -q --upgrade pip
    "$VENV_DIR/bin/pip" install -q "vllm==$VLLM_VERSION"
    REINICIAR_TODO=1
  fi
  "$VENV_DIR/bin/pip" freeze > "$TMP/requirements.lock"
  instalar_si_cambia "$TMP/requirements.lock" "$DATA_DIR/requirements.lock" 644 root:root || true
  cp "$TMP/requirements.lock" "$DIR_EVID/$FECHA-vllm-requirements.lock"
  chown "$USUARIO:$USUARIO" "$DIR_EVID/$FECHA-vllm-requirements.lock"

  info "probando torch + CUDA en la GPU"
  "$VENV_DIR/bin/python" - <<'PY' || error "torch no puede usar la GPU (revisa driver/CUDA)"
import torch
assert torch.cuda.is_available(), "CUDA no disponible"
x = torch.randn(2048, 2048, device="cuda", dtype=torch.bfloat16)
(x @ x).sum().item()
print(f"  torch {torch.__version__} · CUDA {torch.version.cuda} · {torch.cuda.get_device_name(0)}")
PY
}

# ---------------------------------------------------------------- 4. configuración y secreto
generar_clave() {
  umask 077
  printf 'VLLM_API_KEY=bmt-%s\n' "$(openssl rand -hex 32)" > "$TMP/secret.env"
  install -m 640 -o root -g vllm "$TMP/secret.env" "$CONF_DIR/secret.env"
  REINICIAR_TODO=1
}

copiar_clave_usuario() {
  local dir="$HOME_USUARIO/bmt-secrets"
  install -d -m 700 -o "$USUARIO" -g "$USUARIO" "$dir"
  {
    cat "$CONF_DIR/secret.env"
    echo "VLLM_LLM_URL=http://127.0.0.1:$(leer_var "$DIR_SCRIPT/instancias/llm.env" VLLM_PUERTO)/v1"
    echo "VLLM_EMBED_URL=http://127.0.0.1:$(leer_var "$DIR_SCRIPT/instancias/embed.env" VLLM_PUERTO)/v1"
  } > "$TMP/usuario.env"
  install -m 600 -o "$USUARIO" -g "$USUARIO" "$TMP/usuario.env" "$dir/vllm.env"
  info "copia de la API key para $USUARIO en $dir/vllm.env (600)"
}

instalar_config() {
  info "== 4. Configuración =="
  cat > "$TMP/comun.env" <<EOF
HOME=$DATA_DIR
HF_HOME=$DATA_DIR/hf
XDG_CACHE_HOME=$DATA_DIR/cache
VLLM_CACHE_ROOT=$DATA_DIR/cache/vllm
# Sin descargas ni telemetría en ejecución: los modelos se bajan antes, desde el script.
HF_HUB_OFFLINE=1
HF_HUB_DISABLE_TELEMETRY=1
VLLM_NO_USAGE_STATS=1
VLLM_DO_NOT_TRACK=1
DO_NOT_TRACK=1
EOF
  instalar_si_cambia "$TMP/comun.env" "$CONF_DIR/comun.env" 640 root:vllm && REINICIAR_TODO=1

  local inst
  for inst in $INSTANCIAS; do
    instalar_si_cambia "$DIR_SCRIPT/instancias/$inst.env" "$CONF_DIR/$inst.env" 640 root:vllm \
      && REINICIAR[$inst]=1
  done

  if [[ "$MODO" == "rotar" ]]; then
    info "rotando la API key"; generar_clave
  elif [[ ! -s "$CONF_DIR/secret.env" ]]; then
    info "generando API key"; generar_clave
  else
    info "API key existente: se mantiene"
  fi
  copiar_clave_usuario
}

# ---------------------------------------------------------------- 5. modelos
descargar_modelos() {
  info "== 5. Modelos (caché en $DATA_DIR/hf) =="
  local inst modelo
  for inst in $INSTANCIAS; do
    modelo="$(leer_var "$CONF_DIR/$inst.env" VLLM_MODELO)"
    info "comprobando $modelo ($inst)"
    sudo -u vllm env HOME="$DATA_DIR" HF_HOME="$DATA_DIR/hf" HF_HUB_DISABLE_TELEMETRY=1 \
      "$VENV_DIR/bin/python" - "$modelo" <<'PY'
import sys
from huggingface_hub import snapshot_download
ruta = snapshot_download(
    sys.argv[1],
    # Solo pesos safetensors/bin y ficheros de configuración y tokenizer.
    ignore_patterns=["onnx/*", "*.onnx", "*.msgpack", "*.h5", "*.ot", "*.gguf",
                     "imgs/*", "*.png", "*.jpg"],
)
print(f"  listo en {ruta}")
PY
  done
}

# ---------------------------------------------------------------- 6. systemd
instalar_systemd() {
  info "== 6. systemd =="
  instalar_si_cambia "$DIR_SCRIPT/systemd/vllm@.service" /etc/systemd/system/vllm@.service 644 root:root \
    && REINICIAR_TODO=1
  install -d -m 755 /etc/systemd/system/vllm@.service.d
  # Si una ejecución anterior retiró el endurecimiento por el LXC, se respeta.
  if [[ -f "$CONF_DIR/.sin-endurecer" ]]; then
    aviso "endurecimiento desactivado en una ejecución anterior (LXC): no se instala"
  else
    instalar_si_cambia "$DIR_SCRIPT/systemd/10-endurecido.conf" \
      /etc/systemd/system/vllm@.service.d/10-endurecido.conf 644 root:root && REINICIAR_TODO=1
  fi
  systemctl daemon-reload
}

retirar_endurecimiento() {
  aviso "systemd no puede crear namespaces en este LXC (226/NAMESPACE): se retira 10-endurecido.conf"
  rm -f /etc/systemd/system/vllm@.service.d/10-endurecido.conf
  touch "$CONF_DIR/.sin-endurecer"
  systemctl daemon-reload
}

esperar_health() {  # instancia puerto
  local inst="$1" puerto="$2" t=0 estado
  while (( t < ESPERA_HEALTH )); do
    if curl -fsS "http://127.0.0.1:$puerto/health" >/dev/null 2>&1; then
      info "vllm@$inst responde en /health (${t}s)"; return 0
    fi
    estado="$(systemctl show -p ExecMainStatus --value "vllm@$inst")"
    if [[ "$estado" == "226" ]]; then return 226; fi
    if ! systemctl is-active --quiet "vllm@$inst" && [[ "$estado" != "0" ]]; then
      journalctl -u "vllm@$inst" -n 40 --no-pager
      error "vllm@$inst ha fallado (estado $estado); log arriba"
    fi
    sleep 10; t=$((t+10))
    (( t % 60 == 0 )) && info "esperando a vllm@$inst... ${t}s"
  done
  journalctl -u "vllm@$inst" -n 40 --no-pager
  error "vllm@$inst no responde tras ${ESPERA_HEALTH}s"
}

arrancar() {
  info "== 7. Servicios =="
  local inst puerto rc
  for inst in $INSTANCIAS; do
    puerto="$(leer_var "$CONF_DIR/$inst.env" VLLM_PUERTO)"
    systemctl enable --quiet "vllm@$inst"
    if systemctl is-active --quiet "vllm@$inst"; then
      if (( REINICIAR_TODO )) || [[ -n "${REINICIAR[$inst]:-}" ]]; then
        info "reiniciando vllm@$inst (hay cambios)"; systemctl restart "vllm@$inst"
      else
        info "vllm@$inst sin cambios: servicio intacto"; continue
      fi
    else
      if ss -ltnH "sport = :$puerto" | grep -q .; then
        error "el puerto $puerto ya lo usa otro proceso: $(ss -ltnpH "sport = :$puerto")"
      fi
      info "arrancando vllm@$inst (la primera vez tarda: compila y captura CUDA graphs)"
      systemctl reset-failed "vllm@$inst" 2>/dev/null || true
      systemctl start "vllm@$inst"
    fi
    # La siguiente instancia no arranca hasta que esta ha reservado su memoria.
    rc=0; esperar_health "$inst" "$puerto" || rc=$?
    if (( rc == 226 )); then
      retirar_endurecimiento
      systemctl reset-failed "vllm@$inst" 2>/dev/null || true
      systemctl restart "vllm@$inst"
      esperar_health "$inst" "$puerto" || error "vllm@$inst sigue sin arrancar"
    fi
  done
}

# ---------------------------------------------------------------- 8. verificación
peticion() {  # metodo puerto ruta [json] -> escribe cuerpo en $TMP/resp, devuelve código HTTP
  local args=(-sS -o "$TMP/resp" -w '%{http_code}' -X "$1" -H @"$TMP/auth")
  [[ -n "${4:-}" ]] && args+=(-H 'Content-Type: application/json' -d "$4")
  curl "${args[@]}" "http://127.0.0.1:$2$3"
}

verificar() {
  info "== 8. Verificación =="
  # La cabecera con la key va en un fichero 600: no aparece en ps ni en el log.
  ( umask 077; printf 'Authorization: Bearer %s\n' \
      "$(leer_var "$CONF_DIR/secret.env" VLLM_API_KEY)" > "$TMP/auth" )

  local inst puerto nombre pid codigo
  for inst in $INSTANCIAS; do
    puerto="$(leer_var "$CONF_DIR/$inst.env" VLLM_PUERTO)"
    nombre="$(leer_var "$CONF_DIR/$inst.env" VLLM_NOMBRE)"
    echo "-- vllm@$inst · $(leer_var "$CONF_DIR/$inst.env" VLLM_MODELO) · puerto $puerto"
    comprobar "servicio activo"     systemctl is-active --quiet "vllm@$inst"
    comprobar "arranca con el sistema" systemctl is-enabled --quiet "vllm@$inst"
    pid="$(systemctl show -p MainPID --value "vllm@$inst")"
    comprobar "proceso como usuario vllm" test "$(ps -o user= -p "$pid" 2>/dev/null | tr -d ' ')" = vllm
    comprobar "escucha solo en 127.0.0.1:$puerto" \
      bash -c "ss -ltnH 'sport = :$puerto' | awk '{print \$4}' | grep -qx '127.0.0.1:$puerto' \
               && ! ss -ltnH 'sport = :$puerto' | awk '{print \$4}' | grep -vqx '127.0.0.1:$puerto'"
    comprobar "/health sin key -> 200" \
      bash -c "test \"\$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:$puerto/health)\" = 200"
    comprobar "/v1/models sin key -> 401" \
      bash -c "test \"\$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:$puerto/v1/models)\" = 401"
    codigo="$(peticion GET "$puerto" /v1/models)"
    comprobar "/v1/models con key -> 200 y sirve $nombre" \
      bash -c "test '$codigo' = 200 && grep -q '\"$nombre\"' '$TMP/resp'"

    if [[ "$inst" == "llm" ]]; then
      codigo="$(peticion POST "$puerto" /v1/chat/completions \
        "{\"model\":\"$nombre\",\"temperature\":0,\"max_tokens\":20,
          \"chat_template_kwargs\":{\"enable_thinking\":false},
          \"messages\":[{\"role\":\"user\",\"content\":\"Responde solo con la palabra OK.\"}]}")"
      comprobar "chat/completions -> 200 con texto" \
        bash -c "test '$codigo' = 200 && python3 -c 'import json,sys; c=json.load(open(sys.argv[1]))[\"choices\"][0][\"message\"][\"content\"]; assert c and c.strip()' '$TMP/resp'"
      [[ "$codigo" == 200 ]] && python3 -c 'import json,sys; r=json.load(open(sys.argv[1])); print("  respuesta:", r["choices"][0]["message"]["content"].strip()[:60], "| tokens:", r["usage"]["total_tokens"])' "$TMP/resp"
    fi
    if [[ "$inst" == "embed" ]]; then
      codigo="$(peticion POST "$puerto" /v1/embeddings \
        "{\"model\":\"$nombre\",\"input\":[\"Ejecución remota de código en Apache HTTP Server\",\"Remote code execution in Apache HTTP Server\"]}")"
      comprobar "embeddings -> 200 con 2 vectores" \
        bash -c "test '$codigo' = 200 && python3 -c 'import json,sys; assert len(json.load(open(sys.argv[1]))[\"data\"]) == 2' '$TMP/resp'"
      if [[ "$codigo" == 200 ]]; then
        python3 - "$TMP/resp" <<'PY'
import json, math, sys
a, b = (d["embedding"] for d in json.load(open(sys.argv[1]))["data"])
cos = sum(x * y for x, y in zip(a, b)) / (math.hypot(*a) * math.hypot(*b))
print(f"  dimensiones: {len(a)} | similitud es-en de la misma frase: {cos:.3f}")
PY
      fi
    fi
  done

  echo "-- seguridad y versiones"
  comprobar "secret.env root:vllm 640" \
    test "$(stat -c '%U:%G %a' "$CONF_DIR/secret.env")" = "root:vllm 640"
  comprobar "copia de la key del usuario en 600" \
    test "$(stat -c '%a' "$HOME_USUARIO/bmt-secrets/vllm.env")" = 600
  comprobar "venv propiedad de root (vllm no puede modificarlo)" \
    test "$(stat -c '%U' "$VENV_DIR/bin/python3")" = root
  comprobar "vllm == $VLLM_VERSION" test "$(version_instalada)" = "$VLLM_VERSION"
  if [[ -f /etc/systemd/system/vllm@.service.d/10-endurecido.conf ]]; then
    echo "  endurecimiento systemd: ACTIVO ($(systemctl show -p ProtectSystem --value vllm@llm), NoNewPrivileges=$(systemctl show -p NoNewPrivileges --value vllm@llm))"
  else
    echo "  endurecimiento systemd: RETIRADO (el LXC no permite namespaces)"
  fi
  nvidia-smi --query-gpu=memory.used,memory.total,utilization.gpu --format=csv,noheader \
    | sed 's/^/  GPU (usada, total, uso): /'

  echo
  info "Resultado: $OK OK, $FALLOS FALLO · log en $LOG"
  (( FALLOS == 0 ))
}

# ---------------------------------------------------------------- main
info "install_vllm.sh modo=$MODO usuario=$USUARIO vllm=$VLLM_VERSION"
if [[ "$MODO" != "verificar" ]]; then
  comprobar_entorno
  preparar_usuario
  instalar_venv
  instalar_config
  descargar_modelos
  instalar_systemd
  arrancar
fi
verificar
