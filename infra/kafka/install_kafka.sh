#!/usr/bin/env bash
# =============================================================================
# install_kafka.sh · Blue Mustache Team · Kafka (KRaft, 1 nodo) en g4-logstash-kibana
#
# "Cinta transportadora" entre la ingesta (GPU) y Logstash:
#   - puerta CLIENTES 192.168.136.231:9093 con TLS + usuario y contraseña (SCRAM)
#   - puertas INTERNO 127.0.0.1:9092 y CONTROLLER 127.0.0.1:9094 solo dentro de la máquina
#   - 5 topics, 2 usuarios con permisos mínimos (ACL) y firewall: al 9093 solo la GPU
# Idempotente: si no hay cambios, no reinicia nada.
#
# Uso (en g4-lk, como g4, SIN sudo; pide la contraseña de sudo):
#   bash install_kafka.sh            instala / actualiza y comprueba
#   bash install_kafka.sh --verify   solo comprueba
# =============================================================================
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VERSION="4.3.2"
PAQUETE="kafka_2.13-$VERSION"
IP="192.168.136.231"
GPU_SSH=(ssh -p 2204 -o BatchMode=yes g4@192.168.136.211)
TOPICS="vigilante.cves vigilante.incibe.avisos vigilante.incibe.vulnerabilidades vigilante.scraping.log vigilante.dlq"

SECRETS="$HOME/bmt-secrets"
CA_CRT="$SECRETS/es-certs/ca.crt"
CA_KEY="$SECRETS/es-certs/ca.key"
CERTS="$SECRETS/kafka-certs"
USERS="$SECRETS/kafka-users"
DESCARGAS="$HOME/bmt-infra/kafka/.descargas"

K=/opt/kafka/bin
B=127.0.0.1:9092          # puerta INTERNA (administración)
C=$IP:9093                # puerta CLIENTES (la que usan los programas)
export LOG_DIR=/tmp/kafka-cli

MODO="instalar"
[[ "${1:-}" == "--verify" ]] && MODO="verificar"
[[ $EUID -ne 0 ]] || { echo "Lánzalo como g4, sin sudo: bash $0"; exit 1; }

LOG="$HOME/bmt-infra/evidencias/$(date +%F)-kafka-$MODO.log"
mkdir -p "$(dirname "$LOG")"
exec > >(tee -a "$LOG") 2>&1

info()  { echo "$(date +%T) [INFO]  $*"; }
error() { echo "$(date +%T) [ERROR] $*"; exit 1; }

TMP="$(mktemp -d)"; chmod 700 "$TMP"
trap 'rm -rf "$TMP"' EXIT

REINICIAR=0
# Copia un fichero solo si es distinto del que ya hay. Devuelve 0 si lo ha cambiado.
copiar() {  # origen destino permisos dueño:grupo
  if sudo test -f "$2" && sudo cmp -s "$1" "$2"; then return 1; fi
  sudo install -m "$3" -o "${4%%:*}" -g "${4##*:}" "$1" "$2"
  info "actualizado $2"
  return 0
}

instalar() {
  info "== 1. Java y usuario kafka =="
  if ! dpkg -s openjdk-17-jre-headless >/dev/null 2>&1; then
    sudo apt-get -o DPkg::Lock::Timeout=600 update -qq
    sudo apt-get -o DPkg::Lock::Timeout=600 install -y -qq openjdk-17-jre-headless
  fi
  id kafka >/dev/null 2>&1 || sudo useradd --system --home-dir /var/lib/kafka --shell /usr/sbin/nologin kafka

  info "== 2. Kafka $VERSION (descarga verificada con SHA-512) =="
  if [[ "$("$K/kafka-topics.sh" --version 2>/dev/null || true)" == "$VERSION" ]]; then
    info "Kafka $VERSION ya instalado"
  else
    mkdir -p "$DESCARGAS"; cd "$DESCARGAS"
    local base
    for base in https://downloads.apache.org/kafka https://archive.apache.org/dist/kafka; do
      curl -fsSLO "$base/$VERSION/$PAQUETE.tgz" && curl -fsSLO "$base/$VERSION/$PAQUETE.tgz.sha512" && break
    done
    # Huella publicada por Apache (se quitan nombre, espacios y mayúsculas) contra la calculada con sha512sum
    local esperado calculado
    esperado="$(sed "s/$PAQUETE\.tgz//; s/[*:]//g" "$PAQUETE.tgz.sha512" | tr -d ' \t\r\n' | tr 'A-F' 'a-f')"
    calculado="$(sha512sum "$PAQUETE.tgz" | cut -d' ' -f1)"
    [[ "$esperado" == "$calculado" ]] || error "la huella SHA-512 de $PAQUETE.tgz no coincide"
    sudo tar -xzf "$PAQUETE.tgz" -C /opt
    sudo chown -R root:root "/opt/$PAQUETE"
    sudo ln -sfn "/opt/$PAQUETE" /opt/kafka
    cd - >/dev/null
    REINICIAR=1
  fi
  sudo install -d -o kafka -g kafka -m 750 /var/lib/kafka /var/log/kafka
  sudo install -d -o root -g kafka -m 750 /etc/kafka /etc/kafka/tls

  info "== 3. Certificado (CA del equipo) y almacenes de claves =="
  ( umask 077; mkdir -p "$CERTS"; cd "$CERTS"
    [[ -s keystore.pass ]]   || openssl rand -hex 24 > keystore.pass
    [[ -s truststore.pass ]] || openssl rand -hex 24 > truststore.pass
    if [[ -f kafka.crt ]] && openssl verify -CAfile "$CA_CRT" kafka.crt >/dev/null 2>&1 \
       && openssl x509 -in kafka.crt -noout -checkend 2592000 >/dev/null; then
      echo "$(date +%T) [INFO]  certificado válido más de 30 días: se mantiene"
    else
      echo "$(date +%T) [INFO]  generando certificado y keystore nuevos"
      openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out kafka.key
      openssl req -new -key kafka.key -subj "/CN=g4-logstash-kibana/O=Blue Mustache Team/OU=Kafka" -out kafka.csr
      openssl x509 -req -in kafka.csr -CA "$CA_CRT" -CAkey "$CA_KEY" -CAserial "$(dirname "$CA_CRT")/ca.srl" \
        -days 360 -sha256 -extfile "$DIR/config/kafka.ext" -out kafka.crt
      rm -f kafka.keystore.p12
    fi
    [[ -f kafka.keystore.p12 ]] || openssl pkcs12 -export -in kafka.crt -inkey kafka.key -certfile "$CA_CRT" \
      -name kafka -out kafka.keystore.p12 -passout file:keystore.pass
    [[ -f kafka.truststore.jks ]] || keytool -importcert -noprompt -alias bmt-ca -file "$CA_CRT" \
      -keystore kafka.truststore.jks -storetype JKS -storepass:file truststore.pass )
  copiar "$CERTS/kafka.keystore.p12" /etc/kafka/tls/kafka.keystore.p12 640 root:kafka && REINICIAR=1

  info "== 4. Configuración =="
  ( umask 077; sed "s|__KEYSTORE_PASS__|$(cat "$CERTS/keystore.pass")|" "$DIR/config/server.properties" > "$TMP/server.properties" )
  copiar "$TMP/server.properties" /etc/kafka/server.properties 640 root:kafka && REINICIAR=1
  if ! sudo test -f /var/lib/kafka/datos/meta.properties; then
    info "formateando la carpeta de datos (solo la primera vez)"
    sudo -u kafka env LOG_DIR=/var/log/kafka "$K/kafka-storage.sh" format --standalone \
      -t "$("$K/kafka-storage.sh" random-uuid)" -c /etc/kafka/server.properties >/dev/null
  fi

  info "== 5. Firewall (al 9093 solo la GPU y la propia máquina) =="
  local fw=0
  copiar "$DIR/firewall/bmt-firewall.nft"     /etc/bmt-firewall.nft                     644 root:root && fw=1
  copiar "$DIR/firewall/bmt-firewall.service" /etc/systemd/system/bmt-firewall.service 644 root:root && fw=1
  info "== 6. Servicio systemd =="
  copiar "$DIR/systemd/kafka.service" /etc/systemd/system/kafka.service 644 root:root && REINICIAR=1
  sudo systemctl daemon-reload
  sudo systemctl enable --quiet bmt-firewall kafka
  if (( fw )) || ! systemctl is-active --quiet bmt-firewall; then
    sudo systemctl restart bmt-firewall; info "firewall cargado"
  fi
  if ! systemctl is-active --quiet kafka; then
    sudo systemctl start kafka; info "kafka arrancado"
  elif (( REINICIAR )); then
    sudo systemctl restart kafka; info "kafka reiniciado (hay cambios)"
  else
    info "sin cambios: kafka intacto"
  fi

  for _ in $(seq 1 30); do "$K/kafka-topics.sh" --bootstrap-server $B --list >/dev/null 2>&1 && break; sleep 2; done

  info "== 7. Topics, usuarios y permisos =="
  local t u existentes
  existentes="$("$K/kafka-topics.sh" --bootstrap-server $B --list 2>/dev/null)"
  for t in $TOPICS; do
    grep -qx "$t" <<<"$existentes" && continue
    "$K/kafka-topics.sh" --bootstrap-server $B --create --topic "$t" --partitions 1 --replication-factor 1 >/dev/null 2>&1
    info "topic $t creado"
  done
  ( umask 077; mkdir -p "$USERS" )
  existentes="$("$K/kafka-configs.sh" --bootstrap-server $B --describe --entity-type users 2>/dev/null)"
  for u in bmt-ingesta bmt-logstash; do
    if [[ -s "$USERS/$u.pass" ]] && grep -q "'$u'" <<<"$existentes"; then continue; fi
    ( umask 077; [[ -s "$USERS/$u.pass" ]] || openssl rand -hex 24 > "$USERS/$u.pass" )
    "$K/kafka-configs.sh" --bootstrap-server $B --alter --entity-type users --entity-name "$u" \
      --add-config "SCRAM-SHA-512=[password=$(cat "$USERS/$u.pass")]" 2>&1 | sed -E 's/password=[0-9a-f]+/password=****/g'
  done
  # Las ACL se pueden volver a añadir sin duplicarse
  acl() { "$K/kafka-acls.sh" --bootstrap-server $B --add "$@" >/dev/null; }
  # Permiso antiguo por prefijo (vigilante.*): se retira en favor de la lista exacta (revisión de Diego, PR #15)
  "$K/kafka-acls.sh" --bootstrap-server $B --remove --force --allow-principal User:bmt-ingesta \
    --operation Write --operation Describe --topic vigilante. --resource-pattern-type prefixed >/dev/null 2>&1 || true
  local topics_args=(); for t in $TOPICS; do topics_args+=(--topic "$t"); done
  acl --allow-principal User:bmt-ingesta --operation Write --operation Describe "${topics_args[@]}"
  acl --allow-principal User:bmt-ingesta --operation Read --topic vigilante.cves --topic vigilante.incibe.avisos --topic vigilante.incibe.vulnerabilidades --topic vigilante.dlq
  acl --allow-principal User:bmt-ingesta --operation Read --group bmt-ingesta- --resource-pattern-type prefixed
  acl --allow-principal User:bmt-logstash --operation Read --operation Describe --topic vigilante.cves --topic vigilante.incibe.avisos --topic vigilante.incibe.vulnerabilidades --topic vigilante.scraping.log
  acl --allow-principal User:bmt-logstash --operation Write --operation Describe --topic vigilante.dlq
  acl --allow-principal User:bmt-logstash --operation Read --group logstash-vigilante- --resource-pattern-type prefixed
  info "permisos (ACL) aplicados"

  info "== 8. Credenciales para cada programa (ficheros 600, nunca en Git) =="
  ( umask 077
    for u in bmt-ingesta bmt-logstash; do
      printf '%s\n' "security.protocol=SASL_SSL" "sasl.mechanism=SCRAM-SHA-512" \
        "sasl.jaas.config=org.apache.kafka.common.security.scram.ScramLoginModule required username=\"$u\" password=\"$(cat "$USERS/$u.pass")\";" \
        "ssl.truststore.type=PEM" "ssl.truststore.location=$CA_CRT" > "$USERS/$u.client.properties"
    done
    printf '%s\n' "# Para el keystore de Logstash (infra/logstash/README.md)" \
      "KAFKA_SASL_JAAS_CONFIG=org.apache.kafka.common.security.scram.ScramLoginModule required username=\"bmt-logstash\" password=\"$(cat "$USERS/bmt-logstash.pass")\";" \
      "KAFKA_SSL_TRUSTSTORE_PASSWORD=$(cat "$CERTS/truststore.pass")" \
      "# Truststore: sudo install -o root -g logstash -m 640 ~/bmt-secrets/kafka-certs/kafka.truststore.jks /etc/logstash/certs/kafka.truststore.jks" \
      > "$SECRETS/kafka-logstash.env"
    printf '%s\n' "KAFKA_BOOTSTRAP_SERVERS=$C" "KAFKA_SECURITY_PROTOCOL=SASL_SSL" "KAFKA_SASL_MECHANISM=SCRAM-SHA-512" \
      "KAFKA_USUARIO=bmt-ingesta" "KAFKA_PASSWORD=$(cat "$USERS/bmt-ingesta.pass")" \
      "KAFKA_CA=/home/g4/bmt-secrets/es-certs/ca.crt" > "$TMP/kafka-ingesta.env" )
  info "Logstash (Diego): ~/bmt-secrets/kafka-logstash.env en g4-lk"
  if "${GPU_SSH[@]}" 'umask 077; mkdir -p ~/bmt-secrets; cat > ~/bmt-secrets/kafka-ingesta.env' < "$TMP/kafka-ingesta.env"; then
    info "ingesta (Sendoa): ~/bmt-secrets/kafka-ingesta.env en g4-gpu"
  else
    info "AVISO: no se pudo copiar kafka-ingesta.env a la GPU (relanza cuando haya conexión)"
  fi
}

OK=0; FALLOS=0
comprobar() {  # "descripción" comando...
  local d="$1"; shift
  if "$@" >/dev/null 2>&1; then echo "  [OK]    $d"; OK=$((OK+1))
  else echo "  [FALLO] $d"; FALLOS=$((FALLOS+1)); fi
}
# Prueba con un usuario real por la puerta CLIENTES: ¿le dejan o le deniegan?
permiso() {  # "descripción" permitido|denegado comando...
  local d="$1" e="$2" out r; shift 2
  out=$(timeout 60 "$@" 2>&1 || true)
  if grep -qE 'AuthorizationException|Not authorized|Authentication failed|SaslAuthenticationException' <<<"$out"; then r=denegado; else r=permitido; fi
  if [[ "$r" == "$e" ]]; then echo "  [OK]    $d -> $r"; OK=$((OK+1))
  else echo "  [FALLO] $d -> $r (esperado $e)"; FALLOS=$((FALLOS+1)); fi
}
escucha() {  # puerto dirección -> escucha solo en esa dirección
  local d; d="$(ss -ltnH "sport = :$1" | awk '{print $4}' | sed 's/^\[::ffff://; s/\]//')"
  [[ -n "$d" ]] && ! grep -vqx "$2:$1" <<<"$d"
}

verificar() {
  info "== Comprobaciones =="
  local I="$USERS/bmt-ingesta.client.properties" L="$USERS/bmt-logstash.client.properties" mala="$TMP/mala.properties" t
  sed 's/password="[0-9a-f]*"/password="incorrecta"/' "$I" > "$mala"
  comprobar "kafka activo y arranca con la máquina" bash -c "systemctl is-active --quiet kafka && systemctl is-enabled --quiet kafka"
  comprobar "systemd lo reinicia si se cae (Restart=on-failure)" test "$(systemctl show -p Restart --value kafka)" = on-failure
  comprobar "corre como el usuario kafka" test "$(ps -o user= -p "$(systemctl show -p MainPID --value kafka)" | tr -d ' ')" = kafka
  comprobar "versión $VERSION" test "$("$K/kafka-topics.sh" --version 2>/dev/null)" = "$VERSION"
  comprobar "9093 (CLIENTES) solo en $IP" escucha 9093 "$IP"
  comprobar "9092 (INTERNO) solo en 127.0.0.1" escucha 9092 127.0.0.1
  comprobar "9094 (CONTROLLER) solo en 127.0.0.1" escucha 9094 127.0.0.1
  local lista; lista="$("$K/kafka-topics.sh" --bootstrap-server $B --list 2>/dev/null)"
  for t in $TOPICS; do comprobar "topic $t" grep -qx "$t" <<<"$lista"; done
  comprobar "firewall: al 9093 solo la GPU y la propia máquina" bash -c "sudo nft list table inet bmt_filter | grep -q 'tcp dport 9093 ip saddr @kafka_clientes accept'"
  comprobar "secretos en 600 y server.properties root:kafka 640" bash -c \
    "test \"\$(stat -c %a $USERS/bmt-ingesta.pass $USERS/bmt-logstash.pass $CERTS/keystore.pass $CERTS/truststore.pass | sort -u)\" = 600 && test \"\$(sudo stat -c '%U:%G %a' /etc/kafka/server.properties)\" = 'root:kafka 640'"
  permiso "ingesta deja un mensaje en la DLQ" permitido bash -c "echo '{\"prueba\":\"permisos\"}' | $K/kafka-console-producer.sh --bootstrap-server $C --topic vigilante.dlq --producer.config $I"
  permiso "ingesta lee la DLQ" permitido "$K/kafka-console-consumer.sh" --bootstrap-server $C --topic vigilante.dlq --group bmt-ingesta-prueba --from-beginning --max-messages 1 --timeout-ms 20000 --consumer.config "$I"
  permiso "ingesta NO puede escribir en un topic que no está en la lista" denegado bash -c "echo '{\"prueba\":\"no\"}' | $K/kafka-console-producer.sh --bootstrap-server $C --topic vigilante.otro --producer.config $I"
  permiso "logstash lee vigilante.scraping.log" permitido "$K/kafka-console-consumer.sh" --bootstrap-server $C --topic vigilante.scraping.log --group logstash-vigilante-prueba --from-beginning --max-messages 1 --timeout-ms 15000 --consumer.config "$L"
  permiso "logstash lee vigilante.cves" permitido "$K/kafka-console-consumer.sh" --bootstrap-server $C --topic vigilante.cves --group logstash-vigilante-prueba --from-beginning --max-messages 1 --timeout-ms 15000 --consumer.config "$L"
  permiso "logstash NO puede escribir en vigilante.cves" denegado bash -c "echo '{\"prueba\":\"no\"}' | $K/kafka-console-producer.sh --bootstrap-server $C --topic vigilante.cves --producer.config $L"
  permiso "logstash NO puede usar un grupo ajeno" denegado "$K/kafka-console-consumer.sh" --bootstrap-server $C --topic vigilante.cves --group otro-grupo --max-messages 1 --timeout-ms 15000 --consumer.config "$L"
  permiso "contraseña incorrecta: no entra" denegado bash -c "echo x | $K/kafka-console-producer.sh --bootstrap-server $C --topic vigilante.dlq --producer.config $mala"
  comprobar "la GPU llega al 9093 con TLS verificado por la CA" bash -c \
    "${GPU_SSH[*]} \"echo | openssl s_client -connect $C -CAfile ~/bmt-secrets/es-certs/ca.crt -verify_return_error 2>/dev/null\" | grep -q 'Verify return code: 0 (ok)'"
  echo
  info "Resultado: $OK OK, $FALLOS FALLO · log en $LOG"
  (( FALLOS == 0 ))
}

info "install_kafka.sh modo=$MODO kafka=$VERSION"
[[ "$MODO" == "instalar" ]] && instalar
verificar
