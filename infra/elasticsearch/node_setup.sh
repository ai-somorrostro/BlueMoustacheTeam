#!/usr/bin/env bash
# Se ejecuta como root dentro del nodo. Lo lanza deploy_es_node.sh: no usar a mano.
set -euo pipefail
N="$1"; WIPE="$2"; BOOTSTRAP="$3"
SRC=/tmp/bmt-es
source "$SRC/nodes.env"
NAME="g4-es-node-$N"; IP_VAR="NODE${N}_IP"; IP="${!IP_VAR}"
CONF=/etc/elasticsearch
log() { echo "[$NAME $(date +%H:%M:%S)] $*"; }

# 1. Paquete oficial con la versión fijada
if [[ "$(dpkg-query -W -f='${Version}' elasticsearch 2>/dev/null || true)" != "$ES_VERSION" ]]; then
  log "Instalando Elasticsearch $ES_VERSION"
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ca-certificates curl gnupg apt-transport-https
  curl -fsSL https://artifacts.elastic.co/GPG-KEY-elasticsearch | gpg --dearmor --yes -o /usr/share/keyrings/elasticsearch-keyring.gpg
  echo "deb [signed-by=/usr/share/keyrings/elasticsearch-keyring.gpg] https://artifacts.elastic.co/packages/9.x/apt stable main" > /etc/apt/sources.list.d/elastic-9.x.list
  apt-get update -qq
  apt-mark unhold elasticsearch >/dev/null 2>&1 || true
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --allow-downgrades "elasticsearch=$ES_VERSION"
  apt-mark hold elasticsearch >/dev/null
else
  log "Elasticsearch $ES_VERSION ya instalado"
fi

# 1b. Si faltan ficheros de configuración del paquete (borrados a mano), reinstalar restaurándolos
if [[ ! -f "$CONF/jvm.options" || ! -f "$CONF/log4j2.properties" ]]; then
  log "Faltan ficheros de configuración del paquete: reinstalando"
  apt-mark unhold elasticsearch >/dev/null 2>&1 || true
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --reinstall -o Dpkg::Options::=--force-confmiss "elasticsearch=$ES_VERSION"
  apt-mark hold elasticsearch >/dev/null
fi

# 2. Parar el servicio
systemctl stop elasticsearch 2>/dev/null || true

# 3. Borrar datos si es un despliegue desde cero
if [[ "$WIPE" == 1 ]]; then log "Borrando datos locales del nodo"; rm -rf /var/lib/elasticsearch/*; fi

# 4. Certificados de nuestra CA (se quitan los que autogenera el paquete)
rm -rf "$CONF/certs"
install -d -o root -g elasticsearch -m 750 "$CONF/certs-bmt"
install -o root -g elasticsearch -m 640 "$SRC/ca.crt" "$CONF/certs-bmt/ca.crt"
install -o root -g elasticsearch -m 640 "$SRC/$NAME.crt" "$CONF/certs-bmt/node.crt"
install -o root -g elasticsearch -m 640 "$SRC/$NAME.key" "$CONF/certs-bmt/node.key"

# 5. Keystore limpio con la contraseña inicial de elastic
rm -f "$CONF/elasticsearch.keystore"
/usr/share/elasticsearch/bin/elasticsearch-keystore create >/dev/null
tr -d '\n' < "$SRC/elastic.pass" | /usr/share/elasticsearch/bin/elasticsearch-keystore add -x bootstrap.password
chown root:elasticsearch "$CONF/elasticsearch.keystore"; chmod 660 "$CONF/elasticsearch.keystore"

# 6. Heap
install -d "$CONF/jvm.options.d"
printf -- "-Xms%s\n-Xmx%s\n" "$ES_HEAP" "$ES_HEAP" > "$CONF/jvm.options.d/heap.options"

# 7. elasticsearch.yml (igual en los 3 nodos salvo nombre e IP)
cat > "$CONF/elasticsearch.yml" <<EOF
# Generado por deploy_es_node.sh - no editar a mano
cluster.name: $CLUSTER_NAME
node.name: $NAME
node.roles: [ master, data, ingest ]
path.data: /var/lib/elasticsearch
path.logs: /var/log/elasticsearch
network.host: [ "_local_", "$IP" ]
network.publish_host: $IP
http.port: 9200
transport.port: 9300
discovery.seed_hosts: [ "$NODE1_IP:9300", "$NODE2_IP:9300", "$NODE3_IP:9300" ]
xpack.security.enabled: true
xpack.security.transport.ssl.enabled: true
xpack.security.transport.ssl.verification_mode: full
xpack.security.transport.ssl.key: certs-bmt/node.key
xpack.security.transport.ssl.certificate: certs-bmt/node.crt
xpack.security.transport.ssl.certificate_authorities: [ "certs-bmt/ca.crt" ]
xpack.security.http.ssl.enabled: true
xpack.security.http.ssl.key: certs-bmt/node.key
xpack.security.http.ssl.certificate: certs-bmt/node.crt
xpack.security.http.ssl.certificate_authorities: [ "certs-bmt/ca.crt" ]
EOF
if [[ "$BOOTSTRAP" == 1 ]]; then
  echo 'cluster.initial_master_nodes: [ "g4-es-node-1", "g4-es-node-2", "g4-es-node-3" ]' >> "$CONF/elasticsearch.yml"
fi
chown root:elasticsearch "$CONF/elasticsearch.yml"; chmod 660 "$CONF/elasticsearch.yml"

# 7b. Reinicio automático: si el proceso muere (crash, OOM) systemd lo relanza a los 30 s.
#     Un "systemctl stop" manual no lo relanza. Si falla 5 veces en 10 min deja de intentarlo.
install -d /etc/systemd/system/elasticsearch.service.d
cat > /etc/systemd/system/elasticsearch.service.d/10-autorestart.conf <<'EOF'
# Generado por deploy_es_node.sh - no editar a mano
[Unit]
StartLimitIntervalSec=600
StartLimitBurst=5

[Service]
Restart=on-failure
RestartSec=30s
EOF

# 8. Arrancar
systemctl daemon-reload
systemctl enable elasticsearch >/dev/null 2>&1
systemctl start elasticsearch
log "Servicio: $(systemctl is-active elasticsearch) · $(systemctl show -p Restart elasticsearch)"
