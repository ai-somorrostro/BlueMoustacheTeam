#!/usr/bin/env bash
# =============================================================================
# install_kibana.sh · Blue Mustache Team · Reto 1
# Instala Kibana en g4-logstash-kibana y lo conecta al clúster bmt-vigilante
# (3 nodos) con TLS verificado y el usuario kibana_system.
#
# Uso (como g4, SIN sudo; pide la contraseña de sudo una vez):
#   ./install_kibana.sh                    # instalación / re-ejecución idempotente
#   ./install_kibana.sh --rotate-password  # además rota la contraseña de kibana_system
# =============================================================================
set -euo pipefail

# --- Parámetros ---------------------------------------------------------------
KIBANA_VERSION="9.5.5"
KIBANA_HOSTNAME="g4-logstash-kibana"
KIBANA_IP="192.168.136.231"
KIBANA_HEAP_MB=1024          # 6 GB en la máquina y también llevará Logstash
ES_HOSTS=(
  "https://192.168.136.208:9200"
  "https://192.168.136.191:9200"
  "https://192.168.136.222:9200"
)

SECRETS_DIR="$HOME/bmt-secrets"
CA_CRT="${CA_CRT:-$SECRETS_DIR/es-certs/ca.crt}"
CA_KEY="${CA_KEY:-$SECRETS_DIR/es-certs/ca.key}"
ELASTIC_PASS_FILE="$SECRETS_DIR/elastic.pass"
KBN_PASS_FILE="$SECRETS_DIR/kibana_system.pass"
KBN_KEYS_FILE="$SECRETS_DIR/kibana-encryption-keys.env"
KBN_CERTS_DIR="$SECRETS_DIR/kibana-certs"
DL_DIR="$HOME/bmt-infra/kibana/.descargas"

KBN_CONF="/etc/kibana"
KBN_BIN="/usr/share/kibana/bin"

ROTATE=false
[[ "${1:-}" == "--rotate-password" ]] && ROTATE=true

# --- Utilidades ---------------------------------------------------------------
log() { printf '\n\033[1;34m[kibana]\033[0m %s\n' "$*"; }
die() { printf '\n\033[1;31m[ERROR]\033[0m %s\n' "$*" >&2; exit 1; }

# Credenciales por fichero de config de curl (no aparecen en `ps`)
curl_auth() {
  local u="$1" p="$2"
  p=${p//\\/\\\\}; p=${p//\"/\\\"}
  printf 'user = "%s:%s"\n' "$u" "$p"
}

# es_curl MÉTODO RUTA [CUERPO_JSON] → prueba los nodos en orden hasta que uno responda
es_curl() {
  local method="$1" path="$2" body="${3:-}" h
  for h in "${ES_HOSTS[@]}"; do
    if [[ -n "$body" ]]; then
      curl -sS --fail-with-body --max-time 15 --cacert "$CA_CRT" \
        -K <(curl_auth elastic "$ES_PASS") -X "$method" \
        -H 'Content-Type: application/json' \
        --data-binary @<(printf '%s' "$body") "$h$path" && return 0
    else
      curl -sS --fail-with-body --max-time 15 --cacert "$CA_CRT" \
        -K <(curl_auth elastic "$ES_PASS") -X "$method" "$h$path" && return 0
    fi
    echo "  (falló $h, pruebo el siguiente)" >&2
  done
  return 1
}

# kibana-keystore siempre sobre /etc/kibana
kks() { sudo env KBN_PATH_CONF="$KBN_CONF" "$KBN_BIN/kibana-keystore" "$@"; }

# --- 1/8 Comprobaciones -------------------------------------------------------
log "1/8 Comprobaciones previas"
[[ $EUID -ne 0 ]] || die "Lánzalo como g4, sin sudo (el script lo pide cuando hace falta)."
[[ "$(hostname -s)" == "$KIBANA_HOSTNAME" ]] || die "Esta máquina es $(hostname -s), no $KIBANA_HOSTNAME."
for f in "$CA_CRT" "$CA_KEY" "$ELASTIC_PASS_FILE"; do
  [[ -s "$f" ]] || die "Falta $f (si la CA tiene otro nombre: CA_CRT=... CA_KEY=... ./install_kibana.sh)"
done
command -v python3 >/dev/null || die "Falta python3."
ES_PASS="$(<"$ELASTIC_PASS_FILE")"

sudo -v
( while true; do sudo -n true; sleep 50; kill -0 "$$" 2>/dev/null || exit; done ) &
SUDO_KEEPALIVE=$!
trap 'kill "$SUDO_KEEPALIVE" 2>/dev/null || true' EXIT

# --- 2/8 Clúster --------------------------------------------------------------
log "2/8 Comprobando TLS de cada nodo y salud del clúster"
for h in "${ES_HOSTS[@]}"; do
  code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 --cacert "$CA_CRT" "$h" || true)
  [[ "$code" == "401" ]] && echo "  OK  $h (TLS verificado, pide auth)" \
    || die "$h devuelve '$code' (esperaba 401). Revisa red o certificados."
done
health="$(es_curl GET '/_cluster/health?filter_path=cluster_name,status,number_of_nodes')" \
  || die "No consigo autenticarme como elastic. ¿Está bien elastic.pass?"
echo "  $health"
grep -q '"number_of_nodes":3' <<<"$health" || echo "  AVISO: el clúster no ve los 3 nodos."

# --- 3/8 Instalación ----------------------------------------------------------
log "3/8 Instalando Kibana $KIBANA_VERSION"
if [[ "$(dpkg-query -W -f='${Version}' kibana 2>/dev/null || true)" == "$KIBANA_VERSION" ]]; then
  echo "  Ya instalado, sigo."
else
  mkdir -p "$DL_DIR"
  deb="kibana-${KIBANA_VERSION}-amd64.deb"
  url="https://artifacts.elastic.co/downloads/kibana/$deb"
  [[ -s "$DL_DIR/$deb" ]] || curl -fSL -o "$DL_DIR/$deb" "$url"
  curl -fsSL -o "$DL_DIR/$deb.sha512" "$url.sha512"
  ( cd "$DL_DIR" && sha512sum -c "$deb.sha512" ) || die "El sha512 no coincide. No instalo."
  sudo dpkg -i "$DL_DIR/$deb"
  sudo apt-mark hold kibana
fi

# --- 4/8 Usuario kibana_system ------------------------------------------------
log "4/8 Contraseña de kibana_system"
mkdir -p "$SECRETS_DIR" && chmod 700 "$SECRETS_DIR"
if [[ ! -s "$KBN_PASS_FILE" || "$ROTATE" == true ]]; then
  NEW_PASS="$(openssl rand -hex 16)"
  ( umask 077; printf '%s\n' "$NEW_PASS" > "$KBN_PASS_FILE.tmp" )
  es_curl POST /_security/user/kibana_system/_password "{\"password\":\"$NEW_PASS\"}" >/dev/null \
    || { rm -f "$KBN_PASS_FILE.tmp"; die "No se pudo cambiar la contraseña de kibana_system."; }
  mv "$KBN_PASS_FILE.tmp" "$KBN_PASS_FILE"
  echo "  Contraseña nueva guardada en $KBN_PASS_FILE"
else
  echo "  Reutilizo la existente (usa --rotate-password para cambiarla)."
fi
KBN_PASS="$(<"$KBN_PASS_FILE")"
curl -sS --fail --max-time 10 --cacert "$CA_CRT" -K <(curl_auth kibana_system "$KBN_PASS") \
  "${ES_HOSTS[0]}/_security/_authenticate?filter_path=username" | grep -q kibana_system \
  && echo "  kibana_system se autentica OK" || die "kibana_system no se autentica."

# --- 5/8 Certificado HTTPS de Kibana ------------------------------------------
log "5/8 Certificado TLS de Kibana (firmado por la CA del equipo)"
mkdir -p "$KBN_CERTS_DIR" && chmod 700 "$KBN_CERTS_DIR"
if [[ ! -s "$KBN_CERTS_DIR/kibana.crt" ]]; then
  cat > "$KBN_CERTS_DIR/kibana.cnf" <<CNF
[req]
distinguished_name = dn
prompt = no
[dn]
CN = $KIBANA_HOSTNAME
O = Blue Mustache Team
[ext]
basicConstraints = CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:$KIBANA_HOSTNAME,DNS:localhost,IP:$KIBANA_IP,IP:127.0.0.1
CNF
  ( umask 077
    openssl req -new -newkey rsa:3072 -nodes \
      -keyout "$KBN_CERTS_DIR/kibana.key" -out "$KBN_CERTS_DIR/kibana.csr" \
      -config "$KBN_CERTS_DIR/kibana.cnf"
    openssl x509 -req -in "$KBN_CERTS_DIR/kibana.csr" \
      -CA "$CA_CRT" -CAkey "$CA_KEY" -set_serial "0x$(openssl rand -hex 16)" \
      -days 825 -sha256 -extfile "$KBN_CERTS_DIR/kibana.cnf" -extensions ext \
      -out "$KBN_CERTS_DIR/kibana.crt" )
  rm -f "$KBN_CERTS_DIR/kibana.csr"
else
  echo "  Ya existe, lo reutilizo."
fi
openssl verify -CAfile "$CA_CRT" "$KBN_CERTS_DIR/kibana.crt" >/dev/null || die "El certificado no valida contra la CA."
sudo install -d -o root -g kibana -m 750 "$KBN_CONF/certs"
sudo install -o root -g kibana -m 640 "$CA_CRT"                  "$KBN_CONF/certs/ca.crt"
sudo install -o root -g kibana -m 640 "$KBN_CERTS_DIR/kibana.crt" "$KBN_CONF/certs/kibana.crt"
sudo install -o root -g kibana -m 640 "$KBN_CERTS_DIR/kibana.key" "$KBN_CONF/certs/kibana.key"

# --- 6/8 Keystore (secretos fuera del yml) ------------------------------------
log "6/8 Keystore: contraseña y claves de cifrado"
# Las claves se generan UNA vez y se guardan en bmt-secrets: si se reinstala Kibana
# con claves nuevas, los saved objects cifrados (conectores, alertas) quedan ilegibles.
if [[ ! -s "$KBN_KEYS_FILE" ]]; then
  ( umask 077
    { echo "xpack.security.encryptionKey=$(openssl rand -hex 32)"
      echo "xpack.encryptedSavedObjects.encryptionKey=$(openssl rand -hex 32)"
      echo "xpack.reporting.encryptionKey=$(openssl rand -hex 32)"; } > "$KBN_KEYS_FILE" )
fi
sudo test -f "$KBN_CONF/kibana.keystore" || kks create >/dev/null
printf '%s' "$KBN_PASS" | kks add elasticsearch.password --stdin --force >/dev/null
while IFS='=' read -r k v; do
  [[ -n "$k" ]] || continue
  printf '%s' "$v" | kks add "$k" --stdin --force >/dev/null
done < "$KBN_KEYS_FILE"
sudo chown root:kibana "$KBN_CONF/kibana.keystore"
sudo chmod 660 "$KBN_CONF/kibana.keystore"
echo "  Claves en el keystore:"; kks list | sed 's/^/    /'

# --- 7/8 Configuración --------------------------------------------------------
log "7/8 kibana.yml y heap"
sudo test -f "$KBN_CONF/kibana.yml.orig" || sudo cp -a "$KBN_CONF/kibana.yml" "$KBN_CONF/kibana.yml.orig"
hosts_yaml=$(printf '"%s", ' "${ES_HOSTS[@]}"); hosts_yaml="[${hosts_yaml%, }]"
sudo tee "$KBN_CONF/kibana.yml" >/dev/null <<YML
# Gestionado por install_kibana.sh · NO editar a mano (se sobrescribe)
# Secretos (elasticsearch.password y claves xpack.*) en kibana.keystore

# --- Servidor (HTTPS) ---
server.port: 5601
# Solo en localhost: se entra por Nginx (https://$KIBANA_IP/kibana), infra/nginx
server.host: "127.0.0.1"
server.name: "$KIBANA_HOSTNAME"
server.publicBaseUrl: "https://$KIBANA_IP/kibana"
server.basePath: "/kibana"
server.rewriteBasePath: true
server.securityResponseHeaders.disableEmbedding: true
server.ssl.enabled: true
server.ssl.certificate: $KBN_CONF/certs/kibana.crt
server.ssl.key: $KBN_CONF/certs/kibana.key
server.ssl.supportedProtocols: ["TLSv1.2", "TLSv1.3"]
server.securityResponseHeaders.strictTransportSecurity: "max-age=31536000"

# --- Conexión a Elasticsearch (TLS verificado contra la CA propia) ---
elasticsearch.hosts: $hosts_yaml
elasticsearch.username: "kibana_system"
elasticsearch.ssl.certificateAuthorities: ["$KBN_CONF/certs/ca.crt"]
elasticsearch.ssl.verificationMode: full

# --- Logs ---
logging.appenders.file:
  type: file
  fileName: /var/log/kibana/kibana.log
  layout:
    type: json
logging.root:
  appenders: [default, file]
pid.file: /run/kibana/kibana.pid

# --- Todo en local: sin telemetría ---
telemetry.optIn: false
telemetry.allowChangingOptInStatus: false
YML
sudo chown root:kibana "$KBN_CONF/kibana.yml"
sudo chmod 660 "$KBN_CONF/kibana.yml"
sudo sed -i '/--max-old-space-size/d' "$KBN_CONF/node.options"
echo "--max-old-space-size=$KIBANA_HEAP_MB" | sudo tee -a "$KBN_CONF/node.options" >/dev/null

# --- 8/8 Arranque -------------------------------------------------------------
log "8/8 Arrancando Kibana (el primer arranque con 2 vCPU tarda unos minutos)"
sudo systemctl daemon-reload
sudo systemctl enable kibana >/dev/null 2>&1
sudo systemctl restart kibana
st=""
for _ in $(seq 1 40); do
  st=$(curl -s --max-time 5 --cacert "$CA_CRT" -K <(curl_auth elastic "$ES_PASS") \
        https://localhost:5601/kibana/api/status \
      | python3 -c 'import sys,json; print(json.load(sys.stdin)["status"]["overall"]["level"])' 2>/dev/null || true)
  [[ "$st" == "available" ]] && break
  printf '.'; sleep 10
done
echo
if [[ "$st" != "available" ]]; then
  sudo journalctl -u kibana -n 30 --no-pager || true
  sudo tail -n 20 /var/log/kibana/kibana.log || true
  die "Kibana no llegó a 'available' en ~7 min (estado: '${st:-sin respuesta}')."
fi

log "Kibana $KIBANA_VERSION disponible en https://$KIBANA_IP/kibana (a través de Nginx; 5601 solo en localhost)"
echo "  Conectado a: ${ES_HOSTS[*]}"
echo "  Secretos:    $KBN_PASS_FILE, $KBN_KEYS_FILE, $KBN_CERTS_DIR/"
