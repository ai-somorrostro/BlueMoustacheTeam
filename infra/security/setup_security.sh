#!/usr/bin/env bash
# setup_security.sh · Roles, usuarios personales y API keys de servicio del clúster bmt-vigilante.
# Idempotente: se puede lanzar las veces que haga falta y converge siempre al mismo estado.
#   - Roles (roles/*.json): se crean o actualizan siempre.
#   - Usuarios personales: se crean si no existen (contraseña inicial aleatoria en ~/bmt-secrets/users/);
#     si ya existen solo se actualizan roles y datos, nunca la contraseña.
#   - API keys de servicio: se crean si no hay una activa con ese nombre; si ya existe se actualizan
#     sus privilegios desde roles/*.json sin cambiar el secreto.
#   - Al final verifica los privilegios efectivos de cada API key (sin escribir datos).
#
# Uso (en g4-lk, como g4, sin sudo, desde ~/bmt-infra/security):
#   bash setup_security.sh                          aplicar todo y verificar
#   bash setup_security.sh --verify                 solo verificar privilegios de las API keys
#   bash setup_security.sh --rotate-keys            invalidar y regenerar las API keys de servicio
#   bash setup_security.sh --reset-password diego   nueva contraseña inicial para un usuario personal
#   bash setup_security.sh --rotate-elastic         rotar la contraseña del superusuario elastic

set -euo pipefail
umask 077

# ---------------------------------------------------------------- configuración
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROLES_DIR="$SCRIPT_DIR/roles"
SECRETS_DIR="${SECRETS_DIR:-$HOME/bmt-secrets}"
CA_CERT="${CA_CERT:-$SECRETS_DIR/es-certs/ca.crt}"
ELASTIC_PASS_FILE="$SECRETS_DIR/elastic.pass"
USERS_SECRETS="$SECRETS_DIR/users"
KEYS_SECRETS="$SECRETS_DIR/apikeys"
ES_HOSTS="${ES_HOSTS:-192.168.136.208 192.168.136.191 192.168.136.222}"
ES_PORT="${ES_PORT:-9200}"
API_KEY_EXPIRATION="${API_KEY_EXPIRATION:-60d}"
MANAGED_BY="infra/security/setup_security.sh"

# usuario | nombre visible | roles separados por comas
PERSONAL_USERS=(
  "inigo|Íñigo|bmt_admin,kibana_admin,monitoring_user"
  "diego|Diego|bmt_developer,monitoring_user"
  "sendoa|Sendoa|bmt_developer,monitoring_user"
)

# nombre de la API key | rol (roles/<rol>.json) | servicio que la usa
SERVICE_KEYS=(
  "bmt-logstash|bmt_logstash_writer|Logstash (Kafka -> Elasticsearch)"
  "bmt-api-reader|bmt_api_reader|API del vigilante / agente RAG"
  "bmt-api-historial|bmt_api_historial|API del vigilante (añade el historial de preguntas)"
  "bmt-ingest|bmt_ingest_writer|Flujos Prefect de ingesta y embeddings"
)

# Pruebas de mínimo privilegio: API key | índice de prueba | DEBE tener | NO debe tener
PRIVILEGE_CHECKS=(
  "bmt-api-reader|vigilante-cves|read|write,index,delete,delete_index,manage"
  "bmt-api-reader|scraping-log-2026.12.02||read"
  "bmt-api-reader|proxy-access-2026.12.02||read"
  # Historial de la API: solo añadir en vigilante-historial (auditoría), nada más en ningún índice
  "bmt-api-historial|vigilante-historial-000001|create_doc|read,index,delete,delete_index,manage"
  "bmt-api-historial|vigilante-conversaciones|create_doc|read,index,delete,delete_index,manage"
  "bmt-api-historial|vigilante-cves||create_doc,read,index"
  "bmt-ingest|vigilante-cves|read,index,create_index|delete,delete_index,manage"
  # ... y solo puede borrar documentos en vigilante-fragmentos (trozos sobrantes), nunca el índice
  "bmt-ingest|vigilante-fragmentos|read,index,delete|delete_index,manage"
  "bmt-ingest|proxy-access-2026.12.02||read"
  # Logstash: solo los 4 índices de datos que carga (con external_gte necesita index) ...
  "bmt-logstash|vigilante-cves|index,create_index,auto_configure|read,delete,delete_index,manage"
  "bmt-logstash|vigilante-cve-cpe|index,create_index|read,delete"
  "bmt-logstash|vigilante-incibe-avisos|index,create_index|read,delete"
  "bmt-logstash|vigilante-incibe-vulnerabilidades|index,create_index|read,delete"
  # ... ni embeddings ni historial (los escriben la ingesta y la API) ...
  "bmt-logstash|vigilante-fragmentos||create_doc,index,read"
  "bmt-logstash|vigilante-historial-000001||create_doc,index,read"
  # ... y logs solo en modo append: puede añadir, no reescribir, leer ni borrar
  "bmt-logstash|scraping-log-2026.12.02|create_doc,create_index,auto_configure|read,index,delete,delete_index,manage"
  "bmt-logstash|proxy-access-2026.12.02|create_doc,create_index,auto_configure|read,index,delete,delete_index"
  "bmt-logstash|logs-nginx.access-bmt||create_doc"
)

# Metricbeat: una API key por máquina (si una máquina se ve comprometida se revoca solo la suya).
# Los nombres tienen que coincidir con MB_HOSTS de infra/metricbeat/hosts.env.
METRICBEAT_HOSTS=(g4-logstash-kibana g4-es-node-1 g4-es-node-2 g4-es-node-3 g4-gpu)
for _mb_host in "${METRICBEAT_HOSTS[@]}"; do
  SERVICE_KEYS+=("bmt-metricbeat-$_mb_host|bmt_metricbeat_writer|Metricbeat en $_mb_host")
  PRIVILEGE_CHECKS+=(
    "bmt-metricbeat-$_mb_host|metricbeat-9.5.5|create_doc,auto_configure|read,index,delete,delete_index,manage"
    "bmt-metricbeat-$_mb_host|vigilante-cves||read,create_doc,index"
    "bmt-metricbeat-$_mb_host|.monitoring-es-8-mb|create_doc,auto_configure|read,index,delete,delete_index,manage"
  )
done
unset _mb_host

# ---------------------------------------------------------------- utilidades
log()  { printf '\033[1;34m[*]\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m[ok]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[!]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

usage() { sed -n '2,/^$/{s/^# \{0,1\}//;p}' "$0"; }

ROTATE_KEYS=0; ROTATE_ELASTIC=0; VERIFY_ONLY=0; RESET_USER=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --rotate-keys)    ROTATE_KEYS=1 ;;
    --rotate-elastic) ROTATE_ELASTIC=1 ;;
    --verify)         VERIFY_ONLY=1 ;;
    --reset-password) [[ -n "${2:-}" ]] || die "--reset-password necesita un usuario"; RESET_USER="$2"; shift ;;
    -h|--help)        usage; exit 0 ;;
    *)                die "Opción desconocida: $1 (usa --help)" ;;
  esac
  shift
done

for bin in curl jq openssl; do
  command -v "$bin" >/dev/null || die "Falta '$bin'. Instálalo con: sudo apt-get install -y $bin"
done
[[ -r "$CA_CERT" ]]           || die "No encuentro la CA en $CA_CERT"
[[ -r "$ELASTIC_PASS_FILE" ]] || die "No encuentro $ELASTIC_PASS_FILE"
[[ -d "$ROLES_DIR" ]]         || die "No encuentro $ROLES_DIR (sube la carpeta security entera)"
install -d -m 700 "$USERS_SECRETS" "$KEYS_SECRETS"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
RESP="$TMP_DIR/resp.json"
AUTH_CFG="$TMP_DIR/auth.cfg"

# Las credenciales van en un fichero de config de curl (-K), nunca en la línea de comandos (ps).
curl_quote() { local s="${1//\\/\\\\}"; s="${s//\"/\\\"}"; printf '"%s"' "$s"; }
set_basic_auth()  { printf 'user = %s\n'   "$(curl_quote "$1:$2")" > "$AUTH_CFG"; }
set_apikey_auth() { printf 'header = %s\n' "$(curl_quote "Authorization: ApiKey $1")" > "$AUTH_CFG"; }

# es MÉTODO RUTA [CUERPO] -> imprime el código HTTP y deja la respuesta en $RESP.
# El cuerpo se pasa por stdin para que contraseñas y claves no aparezcan en ps.
es() {
  local method="$1" path="$2" body="${3-}"
  local args=(-sS -o "$RESP" -w '%{http_code}' --cacert "$CA_CERT" -K "$AUTH_CFG"
              -X "$method" -H 'Content-Type: application/json' "$ES_URL$path")
  if [[ -n "$body" ]]; then
    printf '%s' "$body" | curl "${args[@]}" --data-binary @- 2>/dev/null || true
  else
    curl "${args[@]}" 2>/dev/null || true
  fi
}

resp() { cat "$RESP" 2>/dev/null || true; }

gen_pass() {
  local p
  p="$(openssl rand -base64 64 | tr -dc 'A-Za-z0-9')"
  printf '%s' "${p:0:${1:-24}}"
}

read_secret() { local s; s="$(<"$1")"; printf '%s' "${s%$'\r'}"; }

restore_elastic_auth() { set_basic_auth elastic "$ELASTIC_PASS"; }

# ---------------------------------------------------------------- conexión
pick_host() {
  local h status
  for h in $ES_HOSTS; do
    ES_URL="https://$h:$ES_PORT"
    if [[ "$(es GET /_cluster/health)" == 200 ]]; then
      status="$(jq -r .status "$RESP")"
      [[ "$status" != red ]] || die "Clúster en estado red: arréglalo antes de tocar la seguridad"
      ok "Conectado a $ES_URL (clúster $(jq -r .cluster_name "$RESP"), estado $status)"
      return 0
    fi
    warn "$h no responde o rechaza la contraseña de elastic; pruebo el siguiente nodo"
  done
  die "Ningún nodo responde con la contraseña de $ELASTIC_PASS_FILE"
}

# ---------------------------------------------------------------- elastic
rotate_elastic() {
  local pass code tmp="$ELASTIC_PASS_FILE.new"
  log "Rotando la contraseña de elastic"
  pass="$(gen_pass 32)"
  printf '%s\n' "$pass" > "$tmp"     # se guarda antes del cambio para no perderla nunca
  code="$(es POST /_security/user/elastic/_password "$(PW="$pass" jq -n '{password: $ENV.PW}')")"
  if [[ "$code" != 200 ]]; then
    rm -f "$tmp"
    die "No se pudo rotar elastic: HTTP $code $(resp)"
  fi
  mv -f "$tmp" "$ELASTIC_PASS_FILE"
  ELASTIC_PASS="$pass"
  restore_elastic_auth
  code="$(es GET /_security/_authenticate)"
  [[ "$code" == 200 ]] || die "La nueva contraseña de elastic no autentica (HTTP $code); está en $ELASTIC_PASS_FILE"
  ok "Contraseña de elastic rotada y guardada en $ELASTIC_PASS_FILE"
}

# ---------------------------------------------------------------- roles
apply_roles() {
  local f name code files
  log "Aplicando roles desde $ROLES_DIR"
  shopt -s nullglob
  files=("$ROLES_DIR"/*.json)
  shopt -u nullglob
  (( ${#files[@]} > 0 )) || die "No hay roles en $ROLES_DIR"
  for f in "${files[@]}"; do
    name="$(basename "$f" .json)"
    jq -e 'type == "object"' "$f" >/dev/null || die "JSON inválido: $f"
    code="$(es PUT "/_security/role/$name" "$(cat "$f")")"
    [[ "$code" == 200 ]] || die "Rol $name: HTTP $code $(resp)"
    if [[ "$(jq -r .role.created "$RESP")" == true ]]; then
      ok "Rol $name creado"
    else
      ok "Rol $name actualizado"
    fi
  done
}

# ---------------------------------------------------------------- usuarios personales
user_body() { # nombre_visible roles_csv [contraseña]
  PW="${3-}" jq -n --arg fn "$1" --arg roles "$2" --arg mb "$MANAGED_BY" '
    {full_name: $fn, roles: ($roles | split(",")), enabled: true,
     metadata: {proyecto: "bmt-vigilante", gestionado_por: $mb}}
    + (if $ENV.PW == "" then {} else {password: $ENV.PW} end)'
}

is_managed_user() {
  local e
  for e in "${PERSONAL_USERS[@]}"; do
    if [[ "${e%%|*}" == "$1" ]]; then return 0; fi
  done
  return 1
}

# Si el usuario ya cambió su contraseña inicial, se borra el fichero; si no, se avisa.
check_initial_pass() {
  local u="$1" f="$USERS_SECRETS/$1.initial.pass" code
  [[ -s "$f" ]] || return 0
  set_basic_auth "$u" "$(read_secret "$f")"
  code="$(es GET /_security/_authenticate)"
  restore_elastic_auth
  case "$code" in
    200) warn "$u sigue con la contraseña inicial: que la cambie en Kibana (avatar > Edit profile)" ;;
    401) rm -f "$f"; ok "$u ya cambió su contraseña: borro $f" ;;
    *)   warn "No pude comprobar la contraseña inicial de $u (HTTP $code)" ;;
  esac
}

apply_users() {
  local entry u fn roles code pass tmp
  log "Aplicando usuarios personales"
  for entry in "${PERSONAL_USERS[@]}"; do
    IFS='|' read -r u fn roles <<< "$entry"
    code="$(es GET "/_security/user/$u")"
    case "$code" in
      200)
        code="$(es PUT "/_security/user/$u" "$(user_body "$fn" "$roles")")"
        [[ "$code" == 200 ]] || die "Usuario $u: HTTP $code $(resp)"
        ok "Usuario $u ya existía: roles actualizados ($roles), contraseña sin tocar"
        check_initial_pass "$u"
        ;;
      404)
        pass="$(gen_pass 24)"
        tmp="$USERS_SECRETS/$u.initial.pass.tmp"
        printf '%s\n' "$pass" > "$tmp"
        code="$(es POST "/_security/user/$u" "$(user_body "$fn" "$roles" "$pass")")"
        if [[ "$code" != 200 ]]; then
          rm -f "$tmp"
          die "Usuario $u: HTTP $code $(resp)"
        fi
        mv -f "$tmp" "$USERS_SECRETS/$u.initial.pass"
        ok "Usuario $u creado ($roles). Contraseña inicial en $USERS_SECRETS/$u.initial.pass"
        ;;
      *) die "Usuario $u: HTTP $code $(resp)" ;;
    esac
  done
}

reset_password() {
  local u="$1" pass code tmp
  is_managed_user "$u" || die "$u no es un usuario personal gestionado por este script"
  pass="$(gen_pass 24)"
  tmp="$USERS_SECRETS/$u.initial.pass.tmp"
  printf '%s\n' "$pass" > "$tmp"
  code="$(es POST "/_security/user/$u/_password" "$(PW="$pass" jq -n '{password: $ENV.PW}')")"
  if [[ "$code" != 200 ]]; then
    rm -f "$tmp"
    die "No se pudo cambiar la contraseña de $u: HTTP $code $(resp)"
  fi
  mv -f "$tmp" "$USERS_SECRETS/$u.initial.pass"
  ok "Nueva contraseña inicial de $u en $USERS_SECRETS/$u.initial.pass (que la cambie al entrar)"
}

# ---------------------------------------------------------------- API keys de servicio
# Privilegios y metadatos de una key a partir de roles/<rol>.json
key_spec() { # rol servicio
  local f="$ROLES_DIR/$1.json"
  [[ -r "$f" ]] || die "No existe $f"
  jq -n --arg r "$1" --arg s "$2" --arg mb "$MANAGED_BY" --slurpfile d "$f" '
    {role_descriptors: {($r): ($d[0] | del(.description, .metadata))},
     metadata: {proyecto: "bmt-vigilante", servicio: $s, gestionado_por: $mb}}'
}

active_key_ids() { # nombre -> ids activos, uno por línea
  local code
  code="$(es GET "/_security/api_key?name=$1&owner=true&active_only=true")"
  case "$code" in
    200) jq -r '.api_keys[].id' "$RESP" ;;
    404) ;;
    *)   die "Consulta de la API key $1: HTTP $code $(resp)" ;;
  esac
}

create_key() { # nombre rol servicio
  local name="$1" role="$2" svc="$3" body code out="$KEYS_SECRETS/$1.env"
  body="$(key_spec "$role" "$svc" | jq --arg n "$name" --arg e "$API_KEY_EXPIRATION" '. + {name: $n, expiration: $e}')"
  code="$(es POST /_security/api_key "$body")"
  [[ "$code" == 200 ]] || die "API key $name: HTTP $code $(resp)"
  jq -r --arg n "$name" --arg s "$svc" '
    "# API key \($n) · \($s) · creada \(now | todate)",
    "ES_API_KEY_ID=\(.id)",
    "# Logstash (api_key => \"${ES_API_KEY}\") usa el formato id:clave",
    "ES_API_KEY=\(.id):\(.api_key)",
    "# Cliente Python (api_key=...) o cabecera Authorization: ApiKey <valor>",
    "ES_API_KEY_ENCODED=\(.encoded)"' "$RESP" > "$out.tmp"
  mv -f "$out.tmp" "$out"
  ok "API key $name creada (rol $role, caduca en $API_KEY_EXPIRATION) -> $out"
}

apply_keys() {
  local entry name role svc ids body code
  log "Aplicando API keys de servicio"
  for entry in "${SERVICE_KEYS[@]}"; do
    IFS='|' read -r name role svc <<< "$entry"
    ids="$(active_key_ids "$name")"

    if [[ -n "$ids" && "$ROTATE_KEYS" == 1 ]]; then
      code="$(es DELETE /_security/api_key "$(jq -n --arg n "$name" '{name: $n, owner: true}')")"
      [[ "$code" == 200 ]] || die "Invalidando $name: HTTP $code $(resp)"
      ok "API key $name anterior invalidada ($(jq '.invalidated_api_keys | length' "$RESP"))"
      ids=""
    fi

    if [[ -z "$ids" ]]; then
      create_key "$name" "$role" "$svc"
      continue
    fi

    # Ya existe: se actualizan privilegios y metadatos desde el JSON (el secreto no cambia)
    body="$(key_spec "$role" "$svc" | jq --arg ids "$ids" '. + {ids: ($ids | split("\n") | map(select(. != "")))}')"
    code="$(es POST /_security/api_key/_bulk_update "$body")"
    [[ "$code" == 200 ]] || die "Actualizando $name: HTTP $code $(resp)"
    if [[ "$(jq '.updated | length' "$RESP")" -gt 0 ]]; then
      ok "API key $name ya existía: privilegios actualizados desde roles/$role.json"
    else
      ok "API key $name ya existía y está al día"
    fi
    [[ -s "$KEYS_SECRETS/$name.env" ]] || \
      warn "API key $name activa pero sin secreto en $KEYS_SECRETS/$name.env: relanza con --rotate-keys"
  done
}

# ---------------------------------------------------------------- verificación
FAILS=0
check_priv() { # resultado esperado (true/false) índice privilegio etiqueta
  local got
  got="$(jq -r --arg i "$2" --arg p "$3" '.index[$i][$p] | if . == null then "?" else tostring end' "$RESP")"
  if [[ "$got" == "$1" ]]; then
    printf '   \033[1;32mOK\033[0m   %-15s %-24s %-14s = %s\n' "$4" "$2" "$3" "$got"
  else
    printf '   \033[1;31mFALLO\033[0m %-15s %-24s %-14s = %s (esperado %s)\n' "$4" "$2" "$3" "$got" "$1"
    FAILS=$((FAILS + 1))
  fi
}

verify_keys() {
  local entry name idx must mustnot f enc code body p arr
  log "Verificando privilegios efectivos de las API keys (_has_privileges, no escribe nada)"
  for entry in "${PRIVILEGE_CHECKS[@]}"; do
    IFS='|' read -r name idx must mustnot <<< "$entry"
    f="$KEYS_SECRETS/$name.env"
    if [[ ! -s "$f" ]]; then
      warn "Sin secreto para $name ($f): no se puede verificar"; FAILS=$((FAILS + 1)); continue
    fi
    enc="$(sed -n 's/^ES_API_KEY_ENCODED=//p' "$f" | tr -d '\r')"
    set_apikey_auth "$enc"
    body="$(jq -n --arg i "$idx" --arg a "$must" --arg b "$mustnot" '
      {index: [{names: [$i], privileges: (($a + "," + $b) | split(",") | map(select(. != "")))}]}')"
    code="$(es POST /_security/user/_has_privileges "$body")"
    restore_elastic_auth
    if [[ "$code" != 200 ]]; then
      warn "$name: _has_privileges devolvió HTTP $code $(resp)"; FAILS=$((FAILS + 1)); continue
    fi
    IFS=',' read -ra arr <<< "$must"
    for p in "${arr[@]}"; do [[ -z "$p" ]] || check_priv true  "$idx" "$p" "$name"; done
    IFS=',' read -ra arr <<< "$mustnot"
    for p in "${arr[@]}"; do [[ -z "$p" ]] || check_priv false "$idx" "$p" "$name"; done
  done

  code="$(es GET "/_security/user/$(printf '%s\n' "${PERSONAL_USERS[@]}" | cut -d'|' -f1 | paste -sd,)")"
  if [[ "$code" == 200 ]]; then
    log "Usuarios personales en el clúster:"
    jq -r 'to_entries[] | "   \(.key): roles=\(.value.roles | join(",")) enabled=\(.value.enabled)"' "$RESP"
  fi

  if (( FAILS > 0 )); then
    die "$FAILS comprobaciones de privilegios han fallado"
  fi
  ok "Todas las comprobaciones de mínimo privilegio pasan"
}

# ---------------------------------------------------------------- main
ELASTIC_PASS="$(read_secret "$ELASTIC_PASS_FILE")"
restore_elastic_auth
pick_host

if (( VERIFY_ONLY )); then verify_keys; exit 0; fi
if (( ROTATE_ELASTIC )); then rotate_elastic; fi
if [[ -n "$RESET_USER" ]]; then reset_password "$RESET_USER"; exit 0; fi

apply_roles
apply_users
apply_keys
verify_keys

cat <<EOF

Secretos generados (permisos 600, nunca a Git ni a chats):
  $USERS_SECRETS/<usuario>.initial.pass   contraseñas iniciales (se borran solas al relanzar tras cambiarlas)
  $KEYS_SECRETS/<key>.env                 API keys de servicio
El usuario elastic queda solo para emergencias y para este script.
EOF
