#!/usr/bin/env bash
# deploy_metricbeat.sh · Metricbeat en las 5 máquinas del grupo 4 (clúster bmt-vigilante).
# Idempotente: se puede relanzar siempre; solo reinstala o reinicia lo que ha cambiado.
#   1. Descarga una vez el .deb en g4-lk y verifica su sha512 (las máquinas no descargan nada).
#   2. Plantilla, ILM y dashboards: solo si faltan (o con --setup). Se cargan desde g4-lk con elastic,
#      ANTES de arrancar ningún Metricbeat, para que metricbeat-* nazca como data stream con su mapping.
#   3. En cada máquina: paquete (apt-mark hold), config en /etc/metricbeat, API key propia en el keystore.
#   4. Alerta en Kibana: regla "Elasticsearch query" de disco + conector Server log (crea o actualiza).
#   5. Verifica que llegan métricas de cada máquina y de cada módulo esperado.
#
# Uso (en g4-lk, como g4, SIN sudo, desde ~/bmt-infra/metricbeat; pide la contraseña de sudo una vez):
#   bash deploy_metricbeat.sh                     todas las máquinas + setup si falta + alerta + verificación
#   bash deploy_metricbeat.sh g4-es-node-2 ...    solo esas máquinas
#   bash deploy_metricbeat.sh --setup             fuerza recargar plantilla, ILM y dashboards
#   bash deploy_metricbeat.sh --verify            solo comprobar que llegan métricas de las 5
#   bash deploy_metricbeat.sh --test-alert        umbral de la alerta al 1 % para verla saltar
#                                                 (relanza con --alert-only para dejarla como estaba)
#   bash deploy_metricbeat.sh --alert-only        solo crear/actualizar la alerta
#
# Requisito: API keys bmt-metricbeat-<máquina> creadas con infra/security/setup_security.sh.

set -euo pipefail
umask 077

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=hosts.env
source "$DIR/hosts.env"
SECRETS_DIR="${SECRETS_DIR:-$HOME/bmt-secrets}"
CA_CERT="${CA_CERT:-$SECRETS_DIR/es-certs/ca.crt}"
ELASTIC_PASS_FILE="$SECRETS_DIR/elastic.pass"
KEYS_DIR="$SECRETS_DIR/apikeys"
DL_DIR="$DIR/.descargas"
DEB="metricbeat-${MB_VERSION}-amd64.deb"
DEB_URL="https://artifacts.elastic.co/downloads/beats/metricbeat/$DEB"
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=8)
# IDs fijos (UUID v4) para que la alerta se actualice en vez de duplicarse
CONNECTOR_ID="6c1f0d2e-5b7a-4c3e-9f21-8a4d2b7e1c01"
RULE_ID="b7e3a9d4-2f6c-4e81-a5d0-3c9f7e2b1a42"            # disco
HEALTH_RULE_ID="4d8a2c6e-91b3-4f57-8e0a-6b2f9c1d7e53"     # salud del clúster (yellow/red)

log()  { printf '\n\033[1;34m[*]\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m[ok]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[!]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[x]\033[0m %s\n' "$*" >&2; exit 1; }
usage() { sed -n '2,/^$/{s/^# \{0,1\}//;p}' "$0"; }

FORCE_SETUP=0; VERIFY_ONLY=0; TEST_ALERT=0; ALERT_ONLY=0; SELECTED=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --setup)      FORCE_SETUP=1 ;;
    --verify)     VERIFY_ONLY=1 ;;
    --test-alert) TEST_ALERT=1; ALERT_ONLY=1 ;;
    --alert-only) ALERT_ONLY=1 ;;
    -h|--help)    usage; exit 0 ;;
    -*)           die "Opción desconocida: $1 (usa --help)" ;;
    *)            SELECTED+=("$1") ;;
  esac
  shift
done

# ---------------------------------------------------------------- comprobaciones
[[ $EUID -ne 0 ]] || die "Lánzalo como g4, sin sudo (el script la pide cuando hace falta)."
[[ "$(hostname -s)" == "$CONTROL_HOST" ]] || die "Esta máquina es $(hostname -s), no $CONTROL_HOST."
for bin in curl jq sha512sum dpkg-deb tar; do command -v "$bin" >/dev/null || die "Falta '$bin'"; done
[[ -r "$CA_CERT" ]] || die "No encuentro la CA en $CA_CERT"
[[ -r "$ELASTIC_PASS_FILE" ]] || die "No encuentro $ELASTIC_PASS_FILE"
[[ "$ALERT_DISK_PCT" =~ ^0?\.[0-9]+$ ]] || die "ALERT_DISK_PCT debe ser una fracción (p. ej. 0.85)"

TARGETS=()
if (( ${#SELECTED[@]} == 0 )); then
  TARGETS=("${MB_HOSTS[@]}")
else
  for s in "${SELECTED[@]}"; do
    found=0
    for e in "${MB_HOSTS[@]}"; do
      if [[ "${e%%|*}" == "$s" ]]; then TARGETS+=("$e"); found=1; fi
    done
    (( found )) || die "Máquina desconocida: $s (mira MB_HOSTS en hosts.env)"
  done
fi

TMP_DIR="$(mktemp -d)"
SUDO_KEEPALIVE=""
cleanup() {
  [[ -z "$SUDO_KEEPALIVE" ]] || kill "$SUDO_KEEPALIVE" 2>/dev/null || true
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT
RESP="$TMP_DIR/resp.json"
AUTH_CFG="$TMP_DIR/auth.cfg"

# Credenciales en fichero de config de curl (-K): nunca en la línea de comandos (ps)
quote() { local s="${1//\\/\\\\}"; s="${s//\"/\\\"}"; printf '"%s"' "$s"; }
ES_PASS="$(<"$ELASTIC_PASS_FILE")"; ES_PASS="${ES_PASS%$'\r'}"
printf 'user = %s\n' "$(quote "elastic:$ES_PASS")" > "$AUTH_CFG"

# es / kbn MÉTODO RUTA [CUERPO] -> imprime el código HTTP y deja la respuesta en $RESP
http() {
  local base="$1" method="$2" path="$3" body="${4-}"
  local args=(-sS -o "$RESP" -w '%{http_code}' --max-time 60 --cacert "$CA_CERT" -K "$AUTH_CFG"
              -X "$method" -H 'Content-Type: application/json' -H 'kbn-xsrf: true' "$base$path")
  if [[ -n "$body" ]]; then
    printf '%s' "$body" | curl "${args[@]}" --data-binary @- 2>/dev/null || true
  else
    curl "${args[@]}" 2>/dev/null || true
  fi
}
es()  { http "$ES_URL" "$@"; }
kbn() { http "$KIBANA_URL${KIBANA_BASEPATH:-}" "$@"; }
resp() { cat "$RESP" 2>/dev/null || true; }

pick_host() {
  local h
  for h in $ES_HOSTS; do
    ES_URL="https://$h:9200"
    if [[ "$(es GET /_cluster/health)" == 200 ]]; then
      ok "Conectado a $ES_URL (estado $(jq -r .status "$RESP"))"; return 0
    fi
    warn "$h no responde; pruebo el siguiente nodo"
  done
  die "Ningún nodo responde con la contraseña de $ELASTIC_PASS_FILE"
}

# ---------------------------------------------------------------- verificación
expected_modules() { # rol -> módulos esperados
  case "$1" in
    es)     echo "system elasticsearch http" ;;
    kibana) echo "system kibana" ;;
    *)      echo "system" ;;
  esac
}

verify() {
  local tries="${1:-8}" i e name ip port role m missing code
  local body='{"size":0,"query":{"range":{"@timestamp":{"gte":"now-3m"}}},
    "aggs":{"h":{"terms":{"field":"host.name","size":20},
      "aggs":{"m":{"terms":{"field":"event.module","size":10}},"t":{"max":{"field":"@timestamp"}}}}}}'
  log "Verificando que llegan métricas (últimos 3 min)"
  for ((i = 1; i <= tries; i++)); do
    missing=()
    code="$(es POST '/metricbeat-*/_search' "$body")"
    for e in "${TARGETS[@]}"; do
      IFS='|' read -r name ip port role <<< "$e"
      for m in $(expected_modules "$role"); do
        if [[ "$code" != 200 ]] || ! jq -e --arg h "$name" --arg m "$m" \
             '.aggregations.h.buckets[] | select(.key == $h) | .m.buckets[] | select(.key == $m)' "$RESP" >/dev/null; then
          missing+=("$name/$m")
        fi
      done
    done
    if (( ${#missing[@]} == 0 )); then break; fi
    if (( i < tries )); then
      printf '   faltan: %s · espero 15 s (%d/%d)\n' "${missing[*]}" "$i" "$tries"; sleep 15
    fi
  done
  [[ "$code" != 200 ]] || jq -r '.aggregations.h.buckets[] |
    "   \(.key)\tdocs=\(.doc_count)\tmódulos=\([.m.buckets[].key] | join(","))\túltimo=\(.t.value_as_string)"' "$RESP"
  (( ${#missing[@]} == 0 )) || die "Faltan métricas de: ${missing[*]} (en la máquina: sudo journalctl -u metricbeat -n 50)"
  ok "Llegan métricas de todas las máquinas y módulos esperados"
}

# ---------------------------------------------------------------- alerta
# upsert_rule ID NOMBRE PARAMS_JSON MENSAJE -> crea o actualiza una regla .es-query con acción Server log
upsert_rule() {
  local id="$1" name="$2" params="$3" msg="$4" action body code
  action="$(jq -n --arg id "$CONNECTOR_ID" --arg m "$msg" '{group: "query matched", id: $id,
            params: {level: "warn", message: $m},
            frequency: {summary: false, notify_when: "onActionGroupChange", throttle: null}}')"
  body="$(jq -n --arg n "$name" --argjson params "$params" --argjson a "$action" '{name: $n,
            tags: ["bmt-vigilante", "metricbeat"], schedule: {interval: "1m"}, params: $params, actions: [$a]}')"
  code="$(kbn GET "/api/alerting/rule/$id")"
  case "$code" in
    200)
      code="$(kbn PUT "/api/alerting/rule/$id" "$body")"
      [[ "$code" == 200 ]] || die "Actualizando la regla '$name': HTTP $code $(resp)"
      ok "Regla '$name' actualizada" ;;
    404)
      body="$(jq '. + {rule_type_id: ".es-query", consumer: "stackAlerts", enabled: true}' <<< "$body")"
      code="$(kbn POST "/api/alerting/rule/$id" "$body")"
      [[ "$code" == 200 ]] || die "Creando la regla '$name': HTTP $code $(resp)"
      ok "Regla '$name' creada" ;;
    *) die "Consultando la regla '$name': HTTP $code $(resp)" ;;
  esac
}

# es_query_params QUERY_JSON VENTANA_MIN -> params de una regla .es-query sobre metricbeat-*
es_query_params() {
  jq -n --arg q "$1" --argjson w "$2" '{searchType: "esQuery", index: ["metricbeat-*"], timeField: "@timestamp",
     esQuery: $q, size: 20, threshold: [0], thresholdComparator: ">",
     timeWindowSize: $w, timeWindowUnit: "m", aggType: "count", groupBy: "all"}'
}

apply_alert() {
  local pct="$ALERT_DISK_PCT" code query
  if (( TEST_ALERT )); then pct=0.01; fi
  log "Alertas en Kibana (disco con umbral $pct y salud del clúster)"

  code="$(kbn GET "/api/actions/connector/$CONNECTOR_ID")"
  case "$code" in
    200) ok "Conector Server log ya existe" ;;
    404)
      code="$(kbn POST "/api/actions/connector/$CONNECTOR_ID" \
        '{"name":"BMT · Log del servidor (kibana.log)","connector_type_id":".server-log","config":{},"secrets":{}}')"
      [[ "$code" == 200 ]] || die "Creando el conector: HTTP $code $(resp)"
      ok "Conector Server log creado" ;;
    *) die "Kibana no responde en $KIBANA_URL (HTTP $code $(resp))" ;;
  esac

  # 1) Disco por encima del umbral
  query="$(jq -cn --argjson p "$pct" '{query: {bool: {filter: [
            {term: {"metricset.name": "filesystem"}},
            {range: {"system.filesystem.used.pct": {gte: $p}}}]}}}')"
  upsert_rule "$RULE_ID" "BMT · Disco por encima del umbral" "$(es_query_params "$query" 5)" \
    "[BMT] Disco >= $pct (fracción) en los últimos 5 min: {{context.value}} medidas. {{#context.hits}}{{_source.host.name}} {{_source.system.filesystem.mount_point}} {{_source.system.filesystem.used.pct}}; {{/context.hits}}"

  # 2) Clúster en yellow o red visto por cualquier nodo (p. ej. un nodo caído)
  query='{"query":{"bool":{"filter":[{"exists":{"field":"http.es_health.status"}}],"must_not":[{"term":{"http.es_health.status":"green"}}]}}}'
  upsert_rule "$HEALTH_RULE_ID" "BMT · Clúster Elasticsearch no está en verde" "$(es_query_params "$query" 2)" \
    "[BMT] Clúster bmt-vigilante NO verde (últimos 2 min, {{context.value}} medidas): {{#context.hits}}{{_source.host.name}} ve {{_source.http.es_health.status}} con {{_source.http.es_health.number_of_nodes}} nodos y {{_source.http.es_health.unassigned_shards}} shards sin asignar; {{/context.hits}}"

  if (( TEST_ALERT )); then warn "Modo prueba: en 1-2 min verás la alerta de disco en Kibana y en /var/log/kibana/kibana.log. Después: bash deploy_metricbeat.sh --alert-only"; fi
  return 0
}

# ---------------------------------------------------------------- paquete
fetch_deb() {
  log "Paquete $DEB (descarga única en g4-lk, sha512 verificado)"
  mkdir -p "$DL_DIR"
  if [[ ! -s "$DL_DIR/$DEB" ]]; then
    curl -fSL --retry 3 -o "$DL_DIR/$DEB.part" "$DEB_URL"
    mv -f "$DL_DIR/$DEB.part" "$DL_DIR/$DEB"
  fi
  curl -fsSL --retry 3 -o "$DL_DIR/$DEB.sha512" "$DEB_URL.sha512"
  ( cd "$DL_DIR" && sha512sum -c --quiet "$DEB.sha512" ) || { rm -f "$DL_DIR/$DEB"; die "El sha512 no coincide: paquete borrado, no instalo nada."; }
  ok "sha512 correcto"
}

# ---------------------------------------------------------------- plantilla, ILM y dashboards
setup_needed() {
  (( FORCE_SETUP )) && return 0
  [[ "$(es GET "/_index_template/metricbeat-$MB_VERSION")" == 200 ]] || return 0
  local code
  code="$(kbn GET '/api/saved_objects/_find?type=dashboard&search_fields=title&search=%22Metricbeat%20System%22&per_page=1')"
  [[ "$code" == 200 ]] || die "Kibana no responde en $KIBANA_URL (HTTP $code)"
  [[ "$(jq -r .total "$RESP")" -gt 0 ]] || return 0
  return 1
}

run_setup() {
  log "Cargando plantilla, ILM y dashboards (binario del .deb extraído, sin sudo; tarda 1-3 min)"
  local x="$TMP_DIR/mb-setup" home cfg hosts_yaml
  mkdir -p "$x/root" "$x/data" "$x/conf"
  dpkg-deb -x "$DL_DIR/$DEB" "$x/root"
  home="$x/root/usr/share/metricbeat"
  cfg="$x/conf/setup.yml"
  hosts_yaml="$(printf '"https://%s:9200",' $ES_HOSTS)"; hosts_yaml="${hosts_yaml%,}"
  {
    echo "output.elasticsearch:"
    echo "  hosts: [$hosts_yaml]"
    echo "  username: \"elastic\""
    echo "  password: $(quote "$ES_PASS")"
    echo "  ssl.certificate_authorities: [\"$CA_CERT\"]"
    echo "setup.kibana:"
    echo "  host: \"$KIBANA_URL\""
    echo "  path: \"${KIBANA_BASEPATH:-}\""
    echo "  username: \"elastic\""
    echo "  password: $(quote "$ES_PASS")"
    echo "  ssl.certificate_authorities: [\"$CA_CERT\"]"
    echo "logging.to_stderr: true"
    echo "logging.level: warning"
    echo "metricbeat.modules: [{module: system, metricsets: [uptime]}]"
  } > "$cfg"
  chmod 600 "$cfg"
  "$home/bin/metricbeat" setup --index-management --dashboards \
    --path.home "$home" --path.config "$x/conf" --path.data "$x/data" --path.logs "$x/data" -c "$cfg" \
    || die "metricbeat setup ha fallado"
  rm -rf "$x"
  ok "Plantilla metricbeat-$MB_VERSION, ILM y dashboards cargados"
}

# ---------------------------------------------------------------- despliegue por máquina
stage_host() { # nombre rol clave -> carpeta con todo lo que necesita la máquina
  local name="$1" role="$2" key="$3" st="$TMP_DIR/stage-$1" hosts_yaml
  install -d -m 700 "$st/modules"
  hosts_yaml="$(printf '"https://%s:9200", ' $ES_HOSTS)"; hosts_yaml="${hosts_yaml%, }"
  sed -e "s|__ES_HOSTS__|$hosts_yaml|" -e "s|__ROLE__|$role|g" "$DIR/config/metricbeat.yml" > "$st/metricbeat.yml"
  cp "$DIR/config/modules/system.yml" "$st/modules/"
  case "$role" in
    es)     cp "$DIR/config/modules/elasticsearch.yml" "$DIR/config/modules/elasticsearch-xpack.yml" "$DIR/config/modules/cluster_health.yml" "$st/modules/" ;;
    kibana) cp "$DIR/config/modules/kibana.yml" "$st/modules/" ;;
  esac
  cp "$DIR/node_metricbeat.sh" "$st/"
  cp "$CA_CERT" "$st/ca.crt"
  ln -s "$DL_DIR/$DEB" "$st/$DEB"
  printf '%s' "$key" > "$st/apikey"
  printf '%s' "$st"
}

deploy_host() {
  local name ip port role keyf key st
  IFS='|' read -r name ip port role <<< "$1"
  log "Máquina $name ($ip, rol $role)"
  keyf="$KEYS_DIR/bmt-metricbeat-$name.env"
  [[ -s "$keyf" ]] || die "Falta $keyf: lanza antes infra/security/setup_security.sh"
  key="$(sed -n 's/^ES_API_KEY=//p' "$keyf" | tr -d '\r')"
  [[ "$key" == *:* ]] || die "ES_API_KEY con formato raro en $keyf"
  st="$(stage_host "$name" "$role" "$key")"

  if [[ "$ip" == local ]]; then
    [[ "$(hostname -s)" == "$name" ]] || die "'local' solo vale para $(hostname -s)"
    sudo -n bash "$st/node_metricbeat.sh" "$MB_VERSION" "$name" || die "Ha fallado la instalación en $name (salida justo encima)"
  else
    local S=(ssh "${SSH_OPTS[@]}" -p "$port" "g4@$ip")
    "${S[@]}" true 2>/dev/null || die "No entro por SSH a g4@$ip:$port con la clave de control (README, paso de SSH)"
    printf '%s\n' "$SUDO_PASS" | "${S[@]}" "sudo -S -p '' -v" 2>/dev/null || die "Contraseña de sudo incorrecta en $name"
    tar -C "$st" -chf - . | "${S[@]}" "rm -rf /tmp/bmt-mb && mkdir -m 700 /tmp/bmt-mb && tar -C /tmp/bmt-mb -xf -"
    printf '%s\n' "$SUDO_PASS" | "${S[@]}" \
      "sudo -S -p '' bash /tmp/bmt-mb/node_metricbeat.sh $MB_VERSION $name; rc=\$?; rm -rf /tmp/bmt-mb; exit \$rc" \
      || die "Ha fallado la instalación en $name (salida justo encima). Relanza solo esa: bash deploy_metricbeat.sh $name"
  fi
  rm -rf "$st"
}

# ---------------------------------------------------------------- main
pick_host

if (( VERIFY_ONLY )); then verify 1; exit 0; fi
if (( ALERT_ONLY )); then apply_alert; exit 0; fi

if [[ -z "${SUDO_PASS:-}" ]]; then read -rsp "Contraseña de sudo de g4: " SUDO_PASS; echo; fi
printf '%s\n' "$SUDO_PASS" | sudo -S -p '' -v 2>/dev/null || die "Contraseña de sudo incorrecta en $(hostname -s)"
( while true; do sudo -n true; sleep 50; kill -0 "$$" 2>/dev/null || exit; done ) &
SUDO_KEEPALIVE=$!

fetch_deb
if setup_needed; then run_setup; else ok "Plantilla y dashboards ya cargados (usa --setup para forzar)"; fi
for e in "${TARGETS[@]}"; do deploy_host "$e"; done
apply_alert
verify 8

cat <<FIN

Dashboards: Kibana > Dashboards > "[Metricbeat System] Host overview ECS" y "[Metricbeat System] Overview ECS".
Alertas:    Kibana > Stack Management > Rules > "BMT · Disco por encima del umbral" y "BMT · Clúster Elasticsearch no está en verde".
FIN
