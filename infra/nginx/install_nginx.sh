#!/usr/bin/env bash
# =============================================================================
# install_nginx.sh · Blue Mustache Team · proxy inverso en g4-logstash-kibana
#
# Única entrada al vigilante: HTTPS con certificado de la CA del equipo,
# /kibana hacia Kibana (127.0.0.1:5601) y el resto cerrado.
# Idempotente: si no hay cambios, no toca nada.
#
# Uso (en g4-lk, como g4, SIN sudo; pide la contraseña de sudo):
#   bash install_nginx.sh            instala / actualiza y comprueba
#   bash install_nginx.sh --verify   solo comprueba
# =============================================================================
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IP="192.168.136.231"
CA_CRT="$HOME/bmt-secrets/es-certs/ca.crt"
CA_KEY="$HOME/bmt-secrets/es-certs/ca.key"
CERTS="$HOME/bmt-secrets/nginx-certs"
TLS="/etc/nginx/tls"

MODO="instalar"
[[ "${1:-}" == "--verify" ]] && MODO="verificar"
[[ $EUID -ne 0 ]] || { echo "Lánzalo como g4, sin sudo: bash $0"; exit 1; }

LOG="$HOME/bmt-infra/evidencias/$(date +%F)-nginx-$MODO.log"
mkdir -p "$(dirname "$LOG")"
exec > >(tee -a "$LOG") 2>&1

info()  { echo "$(date +%T) [INFO]  $*"; }
error() { echo "$(date +%T) [ERROR] $*"; exit 1; }

CAMBIOS=0
# Copia un fichero solo si es distinto del que ya hay
copiar() {  # origen destino permisos
  if sudo test -f "$2" && sudo cmp -s "$1" "$2"; then return 0; fi
  sudo install -m "$3" -o root -g root "$1" "$2"
  info "actualizado $2"
  CAMBIOS=1
}

instalar() {
  info "== 1. Paquete =="
  if ! dpkg -s nginx >/dev/null 2>&1; then
    sudo apt-get -o DPkg::Lock::Timeout=600 update -qq
    sudo apt-get -o DPkg::Lock::Timeout=600 install -y -qq nginx
  fi
  info "$(nginx -v 2>&1)"

  info "== 2. Certificado del proxy (firmado por la CA del equipo) =="
  if [[ -f "$CERTS/bmt-proxy.crt" ]] \
     && openssl verify -CAfile "$CA_CRT" "$CERTS/bmt-proxy.crt" >/dev/null 2>&1 \
     && openssl x509 -in "$CERTS/bmt-proxy.crt" -noout -checkend 2592000 >/dev/null; then
    info "certificado válido más de 30 días: se mantiene"
  else
    info "generando certificado nuevo"
    ( umask 077; mkdir -p "$CERTS"; cd "$CERTS"
      openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out bmt-proxy.key
      openssl req -new -key bmt-proxy.key -subj "/CN=g4-logstash-kibana/O=Blue Mustache Team" -out bmt-proxy.csr
      openssl x509 -req -in bmt-proxy.csr -CA "$CA_CRT" -CAkey "$CA_KEY" -CAserial "$(dirname "$CA_CRT")/ca.srl" \
        -days 360 -sha256 -extfile "$DIR/conf/bmt-proxy.ext" -out bmt-proxy.crt )
  fi
  sudo install -d -m 750 -o root -g root "$TLS"
  copiar "$CERTS/bmt-proxy.crt" "$TLS/bmt-proxy.crt" 644
  copiar "$CERTS/bmt-proxy.key" "$TLS/bmt-proxy.key" 600
  copiar "$CA_CRT"              "$TLS/bmt-ca.crt"    644

  info "== 3. Configuración =="
  copiar "$DIR/conf/bmt-endurecimiento.conf" /etc/nginx/conf.d/bmt-endurecimiento.conf 644
  copiar "$DIR/conf/bmt-logformat.conf"      /etc/nginx/conf.d/bmt-logformat.conf      644
  copiar "$DIR/conf/bmt-limites.conf"        /etc/nginx/conf.d/bmt-limites.conf        644
  copiar "$DIR/conf/bmt-cabeceras.conf"      /etc/nginx/snippets/bmt-cabeceras.conf    644
  copiar "$DIR/sites/bmt-default"            /etc/nginx/sites-available/bmt-default    644
  copiar "$DIR/sites/bmt-proxy"              /etc/nginx/sites-available/bmt-proxy      644
  sudo install -d -m 755 -o root -g root /var/www/bmt /var/www/bmt/chat
  local f
  for f in index.html chat.css chat.js; do copiar "$DIR/chat/$f" "/var/www/bmt/chat/$f" 644; done
  local s
  for s in bmt-default bmt-proxy; do
    if [[ ! -L /etc/nginx/sites-enabled/$s ]]; then
      sudo ln -s "/etc/nginx/sites-available/$s" "/etc/nginx/sites-enabled/$s"; CAMBIOS=1
    fi
  done
  if [[ -e /etc/nginx/sites-enabled/default ]]; then
    sudo rm /etc/nginx/sites-enabled/default; info "quitada la página de bienvenida"; CAMBIOS=1
  fi

  info "== 4. Reinicio automático (systemd) =="
  sudo install -d -m 755 /etc/systemd/system/nginx.service.d
  local antes=$CAMBIOS
  copiar "$DIR/systemd/10-reinicio.conf" /etc/systemd/system/nginx.service.d/10-reinicio.conf 644
  (( CAMBIOS > antes )) && sudo systemctl daemon-reload

  info "== 5. Logstash puede leer el access.log =="
  if id logstash >/dev/null 2>&1; then
    if id -nG logstash | tr ' ' '\n' | grep -qx adm; then
      info "logstash ya está en el grupo adm"
    else
      sudo usermod -aG adm logstash
      info "logstash añadido al grupo adm"
      if systemctl is-active --quiet logstash; then sudo systemctl restart logstash; info "logstash reiniciado para que lo note"; fi
    fi
  else
    info "Logstash aún no está instalado: relanza este script después de instalarlo"
  fi

  info "== 6. Aplicar =="
  sudo nginx -t
  sudo systemctl enable --quiet nginx
  if ! systemctl is-active --quiet nginx; then
    sudo systemctl start nginx; info "nginx arrancado"
  elif (( CAMBIOS )); then
    sudo systemctl reload nginx; info "nginx recargado con la configuración nueva"
  else
    info "sin cambios: nginx intacto"
  fi
}

OK=0; FALLOS=0
comprobar() {  # "descripción" comando...
  local d="$1"; shift
  if "$@" >/dev/null 2>&1; then echo "  [OK]    $d"; OK=$((OK+1))
  else echo "  [FALLO] $d"; FALLOS=$((FALLOS+1)); fi
}
codigo() { curl -s -o /dev/null -w '%{http_code}' --cacert "$CA_CRT" "$@"; }

verificar() {
  info "== Comprobaciones =="
  comprobar "nginx activo y arranca con la máquina" bash -c "systemctl is-active --quiet nginx && systemctl is-enabled --quiet nginx"
  comprobar "systemd lo reinicia si se cae (Restart=on-failure)" test "$(systemctl show -p Restart --value nginx)" = on-failure
  comprobar "HTTP redirige a https://$IP/" test "$(curl -s -o /dev/null -w '%{redirect_url}' "http://$IP/kibana")" = "https://$IP/kibana"
  comprobar "HTTPS con certificado verificado por la CA (/salud 200)" test "$(codigo "https://$IP/salud")" = 200
  comprobar "ruta desconocida -> 404" test "$(codigo "https://$IP/otra")" = 404
  comprobar "no anuncia la versión de Nginx" bash -c "curl -sI --cacert '$CA_CRT' https://$IP/salud | tr -d '\\r' | grep -qix 'server: nginx'"
  comprobar "TLS 1.1 rechazado" bash -c "echo | timeout 10 openssl s_client -connect $IP:443 -tls1_1 -cipher 'DEFAULT:@SECLEVEL=0' 2>/dev/null | grep -q 'Cipher is (NONE)'"
  comprobar "TLS 1.3 aceptado" bash -c "echo | timeout 10 openssl s_client -connect $IP:443 -tls1_3 2>/dev/null | grep -q 'TLSv1.3'"
  comprobar "Kibana responde a través del proxy (/kibana/api/status 200)" test "$(codigo "https://$IP/kibana/api/status")" = 200
  comprobar "/api sin barra -> 301 a /api/" test "$(codigo "https://$IP/api")" = 301
  comprobar "/api/ pasa al túnel de la GPU (/api/salud no es el 404 de Nginx)" test "$(codigo "https://$IP/api/salud")" != 404
  comprobar "/chat sin barra -> 301 a /chat/" test "$(codigo "https://$IP/chat")" = 301
  comprobar "/chat/ sirve la página (200)" test "$(codigo "https://$IP/chat/")" = 200
  comprobar "/chat/ con CSP (solo 'self', sin inline)" bash -c "curl -sI --cacert '$CA_CRT' https://$IP/chat/ | tr -d '\r' | grep -qi \"^content-security-policy: default-src 'none'; script-src 'self'\""
  comprobar "/chat/chat.js servido como JavaScript" bash -c "curl -sI --cacert '$CA_CRT' https://$IP/chat/chat.js | tr -d '\r' | grep -qi '^content-type: .*javascript'"
  # Estado de la API (informativo, no cuenta como fallo: la API real llega el Ma 8). Revisión de Diego.
  local api; api="$(codigo "https://$IP/api/salud")"
  if ! ss -ltnH 'sport = :8080' | grep -q .; then echo "  [INFO]  /api/salud -> $api: túnel CAÍDO (nada escucha en 127.0.0.1:8080 de g4-lk)"
  elif [[ "$api" == 200 ]]; then echo "  [INFO]  /api/salud -> 200: túnel y API funcionando"
  elif [[ "$api" == 429 ]]; then echo "  [INFO]  /api/salud -> 429: el rate limiting está frenando esta IP (otra comprobación reciente); repite en 1 minuto"
  else echo "  [INFO]  /api/salud -> $api: el túnel está arriba pero la API de la GPU no responde"; fi
  comprobar "rate limiting: una ráfaga de 40 peticiones a /api/ recibe 429" bash -c \
    "for i in \$(seq 40); do curl -s -o /dev/null -w '%{http_code}\n' --cacert '$CA_CRT' https://$IP/api/salud; done | grep -q '^429$'"
  # Con token (revisión de Diego en la #43): /api/yo exige token, así que esto prueba el límite en peticiones
  # autenticadas. Desde una sola IP no se puede separar el límite por token del límite por IP (los dos son de
  # 30/min); por eso se comprueba además que la zona por token usa el token normalizado y no la cabecera entera.
  comprobar "rate limiting con token: una ráfaga de 40 peticiones a /api/yo con 'Bearer' recibe 429" bash -c \
    "for i in \$(seq 40); do curl -s -o /dev/null -w '%{http_code}\n' --cacert '$CA_CRT' -H 'Authorization: Bearer bmtu_prueba_limite' https://$IP/api/yo; done | grep -q '^429$'"
  comprobar "límite por token con la clave normalizada (\$bmt_token, no la cabecera entera)" bash -c \
    "sudo nginx -T 2>/dev/null | grep -q 'limit_req_zone \$bmt_token zone=bmt_api_token'"
  comprobar "8080 (túnel) no está abierto a la red, solo en 127.0.0.1" bash -c "! ss -ltnH 'sport = :8080' | awk '{print \$4}' | grep -vq '^127.0.0.1:'"
  comprobar "Kibana (5601) solo escucha en 127.0.0.1" bash -c "ss -ltnH 'sport = :5601' | awk '{print \$4}' | grep -q . && ! ss -ltnH 'sport = :5601' | awk '{print \$4}' | grep -vq '^127.0.0.1:'"
  comprobar "access.log en el formato de Logstash (log_format vigilante)" bash -c \
    "curl -s -o /dev/null --cacert '$CA_CRT' https://$IP/otra; sleep 1; sudo tail -n 1 /var/log/nginx/access.log | grep -qE '^[0-9.]+ [^ ]+ \\[[^]]+\\] \"GET /otra HTTP/[0-9.]+\" 404 [0-9]+ [0-9.]+$'"
  if id logstash >/dev/null 2>&1; then
    comprobar "logstash puede leer el access.log" sudo -u logstash test -r /var/log/nginx/access.log
  fi
  comprobar "clave del proxy root:root 600" test "$(sudo stat -c '%U:%G %a' "$TLS/bmt-proxy.key")" = "root:root 600"
  comprobar "certificado válido más de 30 días" openssl x509 -in "$CERTS/bmt-proxy.crt" -noout -checkend 2592000
  echo
  info "Resultado: $OK OK, $FALLOS FALLO · log en $LOG"
  (( FALLOS == 0 ))
}

info "install_nginx.sh modo=$MODO"
[[ "$MODO" == "instalar" ]] && instalar
verificar
