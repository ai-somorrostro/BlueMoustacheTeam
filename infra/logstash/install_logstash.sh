#!/usr/bin/env bash
# Install and configure Logstash 9.5.5 on g4-logstash-kibana.
set -euo pipefail
umask 077

readonly VERSION="9.5.5"
readonly SHA512="d4a2181b320bce20f08f85fc5861b43f9f6f209c43dd244b3948ffbfeb6851e7f72dbb27e41c1e09ed92d6fe8fcee529248b7514a044ba43561c7ab5ec9cdedf"
readonly HOSTNAME_EXPECTED="g4-logstash-kibana"
readonly SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly SECRETS_DIR="${SECRETS_DIR:-$HOME/bmt-secrets}"
readonly API_KEY_FILE="${API_KEY_FILE:-$SECRETS_DIR/apikeys/bmt-logstash.env}"
readonly CA_CERT="${CA_CERT:-$SECRETS_DIR/es-certs/ca.crt}"
readonly DOWNLOAD_DIR="${DOWNLOAD_DIR:-$HOME/bmt-infra/logstash/.descargas}"
readonly LOGSTASH_SETTINGS="/etc/logstash"
readonly LOGSTASH_BIN="/usr/share/logstash/bin"
readonly STATE_FILE="/var/lib/logstash/.bmt-logstash-api-key.sha256"
readonly ENV_STATE_FILE="/var/lib/logstash/.bmt-logstash-env.sha256"
readonly ES_HOSTS=(
  "https://192.168.136.208:9200"
  "https://192.168.136.191:9200"
  "https://192.168.136.222:9200"
)

MODE="${1:-install}"
CHANGED=false
SYSTEMD_CHANGED=false

log() { printf '[logstash] %s\n' "$*"; }
die() { printf '[logstash] ERROR: %s\n' "$*" >&2; exit 1; }

[[ "$EUID" -ne 0 ]] || die "Ejecuta el script como g4, sin sudo."
[[ "$(hostname -s)" == "$HOSTNAME_EXPECTED" ]] || die "Esta máquina es $(hostname -s), no $HOSTNAME_EXPECTED."
[[ "$MODE" == "install" || "$MODE" == "--verify" ]] || die "Uso: $0 [--verify]"
for tool in curl dpkg-query sha512sum sha256sum stat python3 sudo systemctl apt-mark; do
  command -v "$tool" >/dev/null || die "Falta $tool."
done
[[ -s "$CA_CERT" ]] || die "Falta la CA del clúster: $CA_CERT"
[[ -s "$API_KEY_FILE" ]] || die "Falta la API key: $API_KEY_FILE"
[[ -O "$API_KEY_FILE" ]] || die "La API key debe pertenecer al usuario que ejecuta el instalador."
API_KEY_MODE="$(stat -c '%a' "$API_KEY_FILE")"
(( (8#$API_KEY_MODE & 077) == 0 )) || die "La API key debe ser privada (sin permisos para grupo u otros)."

mapfile -t API_KEY_LINES < <(grep -E '^ES_API_KEY=' "$API_KEY_FILE" || true)
[[ "${#API_KEY_LINES[@]}" -eq 1 ]] || die "$API_KEY_FILE debe contener exactamente una línea ES_API_KEY=id:api_key."
API_KEY="${API_KEY_LINES[0]#ES_API_KEY=}"
[[ "$API_KEY" == *:* && "$API_KEY" != *[$' \t\r\n']* ]] || die "ES_API_KEY debe tener el formato id:api_key sin espacios."

sudo -v
( while sleep 50; do sudo -n true || exit; done ) &
SUDO_KEEPALIVE=$!
trap 'kill "$SUDO_KEEPALIVE" 2>/dev/null || true' EXIT

install_if_changed() {
  local source="$1" destination="$2" owner="$3" group="$4" mode="$5"
  if sudo test -f "$destination" && sudo cmp -s "$source" "$destination"; then
    log "Sin cambios: $destination"
    return
  fi
  sudo install -D -o "$owner" -g "$group" -m "$mode" "$source" "$destination"
  CHANGED=true
  if [[ "$destination" == /etc/systemd/system/logstash.service.d/override.conf ]]; then
    SYSTEMD_CHANGED=true
  fi
  log "Actualizado: $destination"
}

check_elasticsearch_tls() {
  local host status
  for host in "${ES_HOSTS[@]}"; do
    status="$(curl --silent --show-error --max-time 10 --cacert "$CA_CERT" \
      -o /dev/null -w '%{http_code}' "$host" || true)"
    [[ "$status" == "401" ]] || die "No se pudo validar TLS/conexión con $host (HTTP ${status:-sin respuesta}; esperado 401)."
  done
}

verify_kafka_security() {
  local truststore_path keys
  sudo test -r "$LOGSTASH_SETTINGS/logstash.env" || die "Falta $LOGSTASH_SETTINGS/logstash.env."
  truststore_path="$(sudo sed -n "s/^KAFKA_SSL_TRUSTSTORE_LOCATION=//p" "$LOGSTASH_SETTINGS/logstash.env")"
  [[ -n "$truststore_path" ]] || die "Falta KAFKA_SSL_TRUSTSTORE_LOCATION en logstash.env."
  sudo -u logstash test -r "$truststore_path" \
    || die "El usuario logstash no puede leer el truststore Kafka: $truststore_path."
  keys="$(sudo "$LOGSTASH_BIN/logstash-keystore" --path.settings "$LOGSTASH_SETTINGS" list)"
  grep -Fxq kafka_sasl_jaas_config <<<"$keys" \
    || die "Falta KAFKA_SASL_JAAS_CONFIG en el keystore de Logstash."
  grep -Fxq kafka_ssl_truststore_password <<<"$keys" \
    || die "Falta KAFKA_SSL_TRUSTSTORE_PASSWORD en el keystore de Logstash."
}

verify_installation() {
  local status stats nginx_access_log
  sudo test -r "$LOGSTASH_SETTINGS/logstash.env" || die "Falta $LOGSTASH_SETTINGS/logstash.env."
  verify_kafka_security
  status="$(sudo systemctl is-active logstash 2>/dev/null || true)"
  [[ "$status" == "active" ]] || die "El servicio Logstash no está activo (estado: ${status:-desconocido})."
  check_elasticsearch_tls

  stats="$(curl --silent --show-error --fail --max-time 5 http://127.0.0.1:9600/_node/stats/pipelines)" \
    || die "La API de monitorización de Logstash no responde en localhost:9600."
  nginx_access_log="$(sudo sed -n "s/^NGINX_ACCESS_LOG=//p" "$LOGSTASH_SETTINGS/logstash.env")"
  NGINX_ACCESS_LOG_FOR_VERIFY="$nginx_access_log" python3 -c '
import json, sys
data = json.load(sys.stdin)
pipelines = data.get("pipelines", {})
required = {
    "vigilante-cves",
    "vigilante-cve-cpe",
    "vigilante-incibe-avisos",
    "vigilante-incibe-vulnerabilidades",
    "vigilante-scraping-log",
    "vigilante-proxy-access",
    "vigilante-explotabilidad-traza",
}
missing = required - pipelines.keys()
if missing:
    raise SystemExit("Pipelines no cargados: " + ", ".join(sorted(missing)))
expected_outputs = {
    "vigilante-cves": "es_vigilante_cves",
    "vigilante-cve-cpe": "es_vigilante_cve_cpe",
    "vigilante-incibe-avisos": "es_vigilante_incibe_avisos",
    "vigilante-incibe-vulnerabilidades": "es_vigilante_incibe_vulnerabilidades",
    "vigilante-scraping-log": "es_scraping_log",
    "vigilante-explotabilidad-traza": "es_vigilante_explotabilidad_traza",
}
nginx_log = __import__("os").environ.get("NGINX_ACCESS_LOG_FOR_VERIFY", "")
if nginx_log and __import__("os").path.isfile(nginx_log) and __import__("os").path.getsize(nginx_log):
    expected_outputs["vigilante-proxy-access"] = "es_proxy_access"
for pipeline_id, output_id in expected_outputs.items():
    outputs = pipelines[pipeline_id].get("plugins", {}).get("outputs", [])
    output = next((p for p in outputs if p.get("id") == output_id), None)
    if output is None:
        raise SystemExit(f"{pipeline_id}: no está cargado el output {output_id}")
    events = output.get("events", {})
    if events.get("out", 0) < 1:
        raise SystemExit(f"{pipeline_id}: {output_id} aún no ha indexado documentos")
    if events.get("failed", 0):
        raise SystemExit(f"{pipeline_id}: {output_id} registra errores de salida")
if "vigilante-proxy-access" not in expected_outputs:
    print("Proxy pendiente: no hay access.log de Nginx no vacío.")
print("Pipelines cargados y outputs Elasticsearch con eventos entregados.")
' <<<"$stats" || die "La comprobación de pipelines/eventos ha fallado."
  log "Servicio activo, API local disponible y TLS validado contra los tres nodos."
}

if [[ "$MODE" == "--verify" ]]; then
  installed_version="$(dpkg-query -W -f='${Version}' logstash 2>/dev/null || true)"
  [[ "$installed_version" == *"$VERSION"* ]] || die "Se requiere Logstash $VERSION (instalado: ${installed_version:-no instalado})."
  verify_installation
  exit 0
fi

if ! dpkg-query -W -f='${Version}' logstash 2>/dev/null | grep -Eq '(^|:)9\.5\.5(-|$)'; then
  mkdir -p "$DOWNLOAD_DIR"
  deb="logstash-${VERSION}-amd64.deb"
  url="https://artifacts.elastic.co/downloads/logstash/$deb"
  [[ -s "$DOWNLOAD_DIR/$deb" ]] || curl --fail --location --show-error --output "$DOWNLOAD_DIR/$deb" "$url"
  printf '%s  %s\n' "$SHA512" "$DOWNLOAD_DIR/$deb" | sha512sum --check --status \
    || die "El SHA-512 del paquete Logstash no coincide; no se instalará."
  sudo dpkg -i "$DOWNLOAD_DIR/$deb"
  sudo apt-mark hold logstash >/dev/null
  CHANGED=true
  log "Instalado Logstash $VERSION y fijado con apt-mark hold."
else
  log "Logstash $VERSION ya está instalado."
  if ! apt-mark showhold | grep -Fxq logstash; then
    sudo apt-mark hold logstash >/dev/null
    CHANGED=true
    log "Fijado Logstash con apt-mark hold."
  fi
fi

sudo install -d -o root -g logstash -m 750 "$LOGSTASH_SETTINGS" "$LOGSTASH_SETTINGS/pipeline" "$LOGSTASH_SETTINGS/certs"
sudo install -d -o logstash -g logstash -m 750 \
  /var/lib/logstash /var/lib/logstash/import /var/lib/logstash/sincedb \
  /var/lib/logstash/dead-letter /var/log/logstash
install_if_changed "$SCRIPT_DIR/config/logstash.yml" "$LOGSTASH_SETTINGS/logstash.yml" root logstash 640
install_if_changed "$SCRIPT_DIR/pipelines.yml" "$LOGSTASH_SETTINGS/pipelines.yml" root logstash 640
install_if_changed "$SCRIPT_DIR/logstash.env.example" "$LOGSTASH_SETTINGS/logstash.env.example" root root 644
if ! sudo test -s "$LOGSTASH_SETTINGS/logstash.env"; then
  sudo install -o root -g logstash -m 640 "$SCRIPT_DIR/logstash.env.example" "$LOGSTASH_SETTINGS/logstash.env"
  CHANGED=true
  log "Creado $LOGSTASH_SETTINGS/logstash.env; revisa sus variables no secretas."
fi

shopt -s nullglob
PIPELINE_FILES=("$SCRIPT_DIR"/pipeline/*.conf)
shopt -u nullglob
(( ${#PIPELINE_FILES[@]} > 0 )) || die "No hay pipelines .conf en $SCRIPT_DIR/pipeline."
for source in "${PIPELINE_FILES[@]}"; do
  install_if_changed "$source" "$LOGSTASH_SETTINGS/pipeline/$(basename "$source")" root logstash 640
done
shopt -s nullglob
RUBY_FILES=("$SCRIPT_DIR"/ruby/*.rb)
shopt -u nullglob
(( ${#RUBY_FILES[@]} > 0 )) || die "No hay scripts Ruby en $SCRIPT_DIR/ruby."
sudo install -d -o root -g logstash -m 750 "$LOGSTASH_SETTINGS/ruby"
for source in "${RUBY_FILES[@]}"; do
  install_if_changed "$source" "$LOGSTASH_SETTINGS/ruby/$(basename "$source")" root logstash 640
done
install_if_changed "$SCRIPT_DIR/systemd/logstash-override.conf" \
  /etc/systemd/system/logstash.service.d/override.conf root root 644

sudo install -d -o root -g logstash -m 750 "$LOGSTASH_SETTINGS/certs"
if ! sudo cmp -s "$CA_CERT" "$LOGSTASH_SETTINGS/certs/ca.crt"; then
  sudo install -o root -g logstash -m 640 "$CA_CERT" "$LOGSTASH_SETTINGS/certs/ca.crt"
  CHANGED=true
  log "Actualizada la CA del clúster."
fi

JVM_OPTIONS="$LOGSTASH_SETTINGS/jvm.options"
sudo test -f "$JVM_OPTIONS" || die "No existe $JVM_OPTIONS tras instalar Logstash."
HEAP_CURRENT="$(sudo grep -E '^-Xm[sx]' "$JVM_OPTIONS" || true)"
if [[ "$HEAP_CURRENT" != $'-Xms1g\n-Xmx1g' ]]; then
  sudo sed -i -E '/^-Xm[sx][0-9]+[mMgG]$/d' "$JVM_OPTIONS"
  printf '%s\n' '-Xms1g' '-Xmx1g' | sudo tee -a "$JVM_OPTIONS" >/dev/null
  CHANGED=true
  log "Heap configurado en 1 GB."
fi

if ! sudo test -e "$LOGSTASH_SETTINGS/logstash.keystore"; then
  printf 'y\n' | sudo "$LOGSTASH_BIN/logstash-keystore" --path.settings "$LOGSTASH_SETTINGS" create
  CHANGED=true
fi
KEY_HASH="$(printf '%s' "$API_KEY" | sha256sum | cut -d' ' -f1)"
STORED_HASH="$(sudo cat "$STATE_FILE" 2>/dev/null || true)"
KEYS="$(sudo "$LOGSTASH_BIN/logstash-keystore" --path.settings "$LOGSTASH_SETTINGS" list)"
if [[ "$STORED_HASH" != "$KEY_HASH" ]] || ! grep -Fxq es_api_key <<<"$KEYS"; then
  if grep -Fxq es_api_key <<<"$KEYS"; then
    sudo "$LOGSTASH_BIN/logstash-keystore" --path.settings "$LOGSTASH_SETTINGS" remove ES_API_KEY
  fi
  printf '%s\n' "$API_KEY" | sudo "$LOGSTASH_BIN/logstash-keystore" \
    --path.settings "$LOGSTASH_SETTINGS" add ES_API_KEY
  printf '%s\n' "$KEY_HASH" | sudo tee "$STATE_FILE" >/dev/null
  sudo chown root:logstash "$STATE_FILE"
  sudo chmod 640 "$STATE_FILE"
  CHANGED=true
  log "API key cargada en el keystore de Logstash."
fi
unset API_KEY API_KEY_LINES KEY_HASH STORED_HASH KEYS
sudo chown logstash:logstash "$LOGSTASH_SETTINGS/logstash.keystore"
sudo chmod 600 "$LOGSTASH_SETTINGS/logstash.keystore"
verify_kafka_security

ENV_HASH="$(sudo sha256sum "$LOGSTASH_SETTINGS/logstash.env" | cut -d' ' -f1)"
STORED_ENV_HASH="$(sudo cat "$ENV_STATE_FILE" 2>/dev/null || true)"
if [[ "$STORED_ENV_HASH" != "$ENV_HASH" ]]; then
  printf '%s\n' "$ENV_HASH" | sudo tee "$ENV_STATE_FILE" >/dev/null
  sudo chown root:logstash "$ENV_STATE_FILE"
  sudo chmod 640 "$ENV_STATE_FILE"
  CHANGED=true
  log "Variables no secretas del servicio cambiaron; se aplicarán al reiniciar."
fi

if ! sudo systemctl is-enabled --quiet logstash; then
  sudo systemctl enable logstash >/dev/null
fi
if [[ "$SYSTEMD_CHANGED" == true ]]; then
  sudo systemctl daemon-reload
fi

if [[ "$CHANGED" == true ]]; then
  sudo -u logstash bash -c '
    set -a
    source /etc/logstash/logstash.env
    set +a
    exec /usr/share/logstash/bin/logstash --path.settings /etc/logstash --config.test_and_exit
  ' || die "La validación de configuración falló; Logstash no se reiniciará."
fi
if [[ "$CHANGED" == true ]] || ! sudo systemctl is-active --quiet logstash; then
  sudo systemctl restart logstash
  log "Logstash reiniciado por cambios o porque estaba detenido."
else
  log "Sin cambios; se conserva el proceso Logstash activo."
fi

for _ in {1..30}; do
  if curl --silent --fail --max-time 2 http://127.0.0.1:9600/ >/dev/null; then
    break
  fi
  sleep 2
done
curl --silent --show-error --fail --max-time 5 http://127.0.0.1:9600/ >/dev/null \
  || die "Logstash no inició su API en localhost:9600; consulta journalctl -u logstash."

log "Instalación finalizada. Ejecuta '$0 --verify' después de que los productores publiquen eventos."
