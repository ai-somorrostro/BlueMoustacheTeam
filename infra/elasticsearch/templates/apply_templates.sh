#!/usr/bin/env bash
# Carga templates e ILM en el clúster; la API key de Logstash no puede gestionarlos.
set -euo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SECRETS_DIR="${SECRETS_DIR:-$HOME/bmt-secrets}"
CA_CERT="${CA_CERT:-$SECRETS_DIR/es-certs/ca.crt}"
ELASTIC_PASS_FILE="${ELASTIC_PASS_FILE:-$SECRETS_DIR/elastic.pass}"
ES_HOSTS="${ES_HOSTS:-https://192.168.136.208:9200 https://192.168.136.191:9200 https://192.168.136.222:9200}"
MODE="${1:-apply}"

die() { printf '[templates] ERROR: %s\n' "$*" >&2; exit 1; }
log() { printf '[templates] %s\n' "$*"; }

for tool in curl jq; do
  command -v "$tool" >/dev/null || die "Falta $tool."
done
[[ "$EUID" -ne 0 ]] || die "Ejecuta el script como g4, sin sudo."
[[ -r "$CA_CERT" ]] || die "No se encuentra la CA: $CA_CERT"
[[ -r "$ELASTIC_PASS_FILE" ]] || die "No se encuentra elastic.pass: $ELASTIC_PASS_FILE"
[[ "$MODE" == "apply" || "$MODE" == "--verify" ]] || die "Uso: $0 [--verify]"

read -r -a ES_HOST_ARRAY <<< "$ES_HOSTS"
[[ "${#ES_HOST_ARRAY[@]}" -gt 0 ]] || die "ES_HOSTS está vacío."

CURL_AUTH="$(mktemp)"
HTTP_BODY="$(mktemp)"
trap 'rm -f "$CURL_AUTH" "$HTTP_BODY"' EXIT
chmod 600 "$CURL_AUTH" "$HTTP_BODY"

curl_auth() {
  local password="$1"
  password=${password//\\/\\\\}
  password=${password//\"/\\\"}
  printf 'user = "elastic:%s"\n' "$password"
}
curl_auth "$(<"$ELASTIC_PASS_FILE")" > "$CURL_AUTH"

HTTP_STATUS=""
es_request() {
  local method="$1" path="$2" payload="${3:-}" host code
  for host in "${ES_HOST_ARRAY[@]}"; do
    if [[ -n "$payload" ]]; then
      code="$(curl --silent --show-error --cacert "$CA_CERT" --config "$CURL_AUTH" \
        --max-time 20 -o "$HTTP_BODY" -w '%{http_code}' \
        -H 'Content-Type: application/json' -X "$method" \
        --data-binary "@$payload" "$host$path" || true)"
    else
      code="$(curl --silent --show-error --cacert "$CA_CERT" --config "$CURL_AUTH" \
        --max-time 20 -o "$HTTP_BODY" -w '%{http_code}' \
        -X "$method" "$host$path" || true)"
    fi
    if [[ "$code" =~ ^2[0-9][0-9]$ || "$code" == "404" ]]; then
      HTTP_STATUS="$code"
      return 0
    fi
    [[ -n "$code" && "$code" != "000" ]] && {
      cat "$HTTP_BODY" >&2
      die "$method $path devolvió HTTP $code en $host."
    }
    log "Sin respuesta de $host; pruebo el siguiente nodo."
  done
  die "No se pudo contactar ningún nodo Elasticsearch para $method $path."
}

verify_template() {
  local name="$1" pattern="$2"
  es_request GET "/_index_template/$name"
  [[ "$HTTP_STATUS" == "200" ]] || die "No existe la plantilla $name."
  jq -e --arg name "$name" --arg pattern "$pattern" '
    .index_templates | any(
      .name == $name
      and (.index_template.index_patterns | index($pattern) != null)
      and .index_template.template.mappings.dynamic == "strict"
    )
  ' "$HTTP_BODY" >/dev/null || die "La plantilla $name no coincide con su patrón o no usa dynamic=strict."
  log "Verificada plantilla $name ($pattern)"
}

verify_policy() {
  local name="$1"
  es_request GET "/_ilm/policy/$name"
  [[ "$HTTP_STATUS" == "200" ]] || die "No existe la política ILM $name."
  jq -e --arg name "$name" '.[$name].policy.phases != null' "$HTTP_BODY" >/dev/null \
    || die "No se pudo verificar la política ILM $name."
  log "Verificada política ILM $name"
}

if [[ "$MODE" == "apply" ]]; then
  for policy in \
    bmt-scraping-log-delete-30d \
    bmt-proxy-access-delete-30d \
    bmt-vigilante-historial-rollover-90d \
    bmt-vigilante-incibe-rollover-sin-borrado; do
    file="$SCRIPT_DIR/policies/${policy#bmt-}.json"
    [[ -s "$file" ]] || die "Falta el fichero de política $file."
    log "Aplicando política $policy"
    es_request PUT "/_ilm/policy/$policy" "$file"
    [[ "$HTTP_STATUS" == "200" ]] || die "No se pudo aplicar $policy (HTTP $HTTP_STATUS)."
    jq -e '.acknowledged == true' "$HTTP_BODY" >/dev/null || die "El clúster no confirmó $policy."
  done

  for name in \
    vigilante-cves \
    vigilante-incibe \
    vigilante-cve-cpe \
    vigilante-fragmentos \
    scraping-log \
    proxy-access \
    vigilante-historial \
    vigilante-conversaciones \
    vigilante-explotabilidad-traza; do
    file="$SCRIPT_DIR/$name.json"
    [[ -s "$file" ]] || die "Falta el fichero de plantilla $file."
    log "Aplicando plantilla $name"
    es_request PUT "/_index_template/$name" "$file"
    [[ "$HTTP_STATUS" == "200" ]] || die "No se pudo aplicar $name (HTTP $HTTP_STATUS)."
    jq -e '.acknowledged == true' "$HTTP_BODY" >/dev/null || die "El clúster no confirmó $name."
  done

  es_request GET "/_alias/vigilante-historial"
  if [[ "$HTTP_STATUS" == "404" ]]; then
    log "Creando índice inicial y alias write vigilante-historial"
    es_request PUT "/vigilante-historial-000001" "$SCRIPT_DIR/vigilante-historial-bootstrap.json"
    [[ "$HTTP_STATUS" == "200" ]] || die "No se pudo crear el índice inicial de vigilante-historial."
    jq -e '.acknowledged == true' "$HTTP_BODY" >/dev/null || die "El clúster no confirmó el índice inicial."
  else
    jq -e '
      [to_entries[] | .value.aliases["vigilante-historial"].is_write_index == true]
      | any
    ' "$HTTP_BODY" >/dev/null || die "El alias vigilante-historial existe pero no tiene índice write."
    log "El alias write vigilante-historial ya existe; se conserva."
  fi

  # Índice de eventos de conversaciones: se crea aquí porque la key de la API solo tiene create_doc
  # (sin create_index), así no puede crear índices por su cuenta.
  es_request GET "/vigilante-conversaciones"
  if [[ "$HTTP_STATUS" == "404" ]]; then
    log "Creando índice vigilante-conversaciones"
    es_request PUT "/vigilante-conversaciones"
    [[ "$HTTP_STATUS" == "200" ]] || die "No se pudo crear vigilante-conversaciones (HTTP $HTTP_STATUS)."
  else
    log "El índice vigilante-conversaciones ya existe; se conserva."
  fi
fi

verify_template vigilante-cves vigilante-cves
verify_template vigilante-incibe vigilante-incibe-avisos
verify_template vigilante-incibe vigilante-incibe-vulnerabilidades
verify_template vigilante-cve-cpe vigilante-cve-cpe
verify_template vigilante-fragmentos vigilante-fragmentos
verify_template scraping-log 'scraping-log-*'
verify_template proxy-access 'proxy-access-*'
verify_template vigilante-historial 'vigilante-historial-*'
verify_template vigilante-conversaciones vigilante-conversaciones
verify_template vigilante-explotabilidad-traza vigilante-explotabilidad-traza
verify_policy bmt-scraping-log-delete-30d
verify_policy bmt-proxy-access-delete-30d
verify_policy bmt-vigilante-historial-rollover-90d
verify_policy bmt-vigilante-incibe-rollover-sin-borrado

es_request GET "/_alias/vigilante-historial"
[[ "$HTTP_STATUS" == "200" ]] || die "No existe el alias vigilante-historial."
jq -e '
  [to_entries[] | .value.aliases["vigilante-historial"].is_write_index == true]
  | any
' "$HTTP_BODY" >/dev/null || die "El alias vigilante-historial no tiene un índice de escritura."
es_request GET "/vigilante-conversaciones"
[[ "$HTTP_STATUS" == "200" ]] || die "No existe el índice vigilante-conversaciones."
log "Plantillas, políticas ILM, alias inicial e índice de conversaciones verificados."
