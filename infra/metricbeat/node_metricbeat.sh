#!/usr/bin/env bash
# node_metricbeat.sh · Lo ejecuta deploy_metricbeat.sh como root en cada máquina. No lanzar a mano.
# Uso: node_metricbeat.sh <versión> <hostname esperado>
# Espera en su misma carpeta: metricbeat-<versión>-amd64.deb, metricbeat.yml, modules/*.yml, ca.crt, apikey
set -euo pipefail
umask 077

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VERSION="${1:?versión}"; EXPECTED="${2:?hostname}"
CONF=/etc/metricbeat
MODS="$CONF/bmt-modules.d"
KEYSTORE=/var/lib/metricbeat/metricbeat.keystore
KEY_MARK="$CONF/.bmt-apikey.sha256"
H="$(hostname -s)"
log() { printf '   [%s] %s\n' "$H" "$*"; }
die() { printf '   [%s] ERROR: %s\n' "$H" "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "necesita root"
[[ "$H" == "$EXPECTED" ]] || die "esta máquina es $H, esperaba $EXPECTED"
for f in "metricbeat-$VERSION-amd64.deb" metricbeat.yml ca.crt apikey; do
  [[ -s "$SRC/$f" ]] || die "falta $SRC/$f"
done

state_hash() {
  { cat "$CONF/metricbeat.yml" "$CONF/certs/ca.crt" "$KEY_MARK" 2>/dev/null || true
    cat "$MODS"/*.yml 2>/dev/null || true; } | sha256sum | cut -c1-64
}

# 1) Paquete. Si apt/dpkg está ocupado (p. ej. unattended-upgrades) se espera hasta 10 min en vez de fallar.
wait_dpkg() {
  local i
  command -v fuser >/dev/null || return 0
  for i in $(seq 1 60); do
    fuser /var/lib/dpkg/lock-frontend /var/lib/dpkg/lock >/dev/null 2>&1 || return 0
    (( i == 1 )) && log "dpkg ocupado por otro proceso ($(pgrep -a 'apt|dpkg|unattended' | head -1)); espero"
    sleep 10
  done
  die "dpkg sigue ocupado tras 10 min; mira: ps -ef | grep -E 'apt|dpkg'"
}

cur="$(dpkg-query -W -f='${Version}' metricbeat 2>/dev/null || true)"
if [[ "$cur" != "$VERSION" ]]; then
  wait_dpkg
  apt-mark unhold metricbeat >/dev/null 2>&1 || true
  # --force-confold: nunca pregunta por metricbeat.yml (lo sobrescribimos justo después)
  dpkg -i --force-confold "$SRC/metricbeat-$VERSION-amd64.deb" >/dev/null
  apt-mark hold metricbeat >/dev/null
  log "metricbeat $VERSION instalado (antes: ${cur:-ninguno}), apt-mark hold"
else
  log "metricbeat $VERSION ya instalado"
fi
# El hold se asegura siempre (si una ejecución anterior se cortó, puede faltar)
if ! apt-mark showhold | grep -qx metricbeat; then
  wait_dpkg
  apt-mark hold metricbeat >/dev/null
  log "apt-mark hold aplicado"
fi
PKG_CHANGED=0; [[ "$cur" == "$VERSION" ]] || PKG_CHANGED=1

before="$(state_hash)"

# 2) Configuración (root:root, 600; Metricbeat exige que no sea escribible por otros)
install -d -m 755 "$CONF/certs"
install -m 644 -o root -g root "$SRC/ca.crt" "$CONF/certs/ca.crt"
install -m 600 -o root -g root "$SRC/metricbeat.yml" "$CONF/metricbeat.yml"
install -d -m 750 "$MODS"
for f in "$MODS"/*.yml; do   # quita módulos que ya no tocan en esta máquina
  [[ -e "$f" ]] || continue
  [[ -e "$SRC/modules/$(basename "$f")" ]] || { rm -f "$f"; log "módulo $(basename "$f" .yml) retirado"; }
done
for f in "$SRC"/modules/*.yml; do
  install -m 600 -o root -g root "$f" "$MODS/$(basename "$f")"
done

# 3) API key en el keystore (solo se reescribe si cambia)
[[ -f "$KEYSTORE" ]] || metricbeat keystore create >/dev/null
new_mark="$(sha256sum < "$SRC/apikey" | cut -c1-64)"
if [[ "$(cat "$KEY_MARK" 2>/dev/null || true)" != "$new_mark" ]] || ! metricbeat keystore list | grep -qx ES_API_KEY \
   || ! metricbeat keystore list | grep -qx ES_API_KEY_B64; then
  metricbeat keystore add ES_API_KEY --stdin --force < "$SRC/apikey" >/dev/null
  # Misma key en base64 (id:clave) para módulos que solo aceptan cabecera Authorization: ApiKey (módulo http)
  base64 -w0 < "$SRC/apikey" | metricbeat keystore add ES_API_KEY_B64 --stdin --force >/dev/null
  printf '%s\n' "$new_mark" > "$KEY_MARK"; chmod 600 "$KEY_MARK"
  log "API key guardada en el keystore"
fi

after="$(state_hash)"

# 4) Comprobaciones antes de (re)arrancar
metricbeat test config >/dev/null || die "metricbeat test config falla"
if ! out="$(metricbeat test output 2>&1)"; then
  log "AVISO: 'metricbeat test output' no pasa en todos los nodos (puede ser la red con algún nodo):"
  printf '%s\n' "$out" | grep -Ei 'error|fail' | head -5 | sed 's/^/      /' || true
fi

# 5) Servicio: solo se reinicia si algo cambió o no está activo
systemctl enable metricbeat >/dev/null 2>&1
if [[ "$before" != "$after" || "$PKG_CHANGED" == 1 ]] || ! systemctl is-active --quiet metricbeat; then
  systemctl restart metricbeat
  log "servicio reiniciado"
else
  log "sin cambios: servicio intacto"
fi
sleep 3
systemctl is-active --quiet metricbeat || { journalctl -u metricbeat -n 30 --no-pager; die "metricbeat no arranca"; }
log "OK: metricbeat activo ($(systemctl show -p Restart --value metricbeat) en caso de fallo), módulos: $(cd "$MODS" && ls *.yml | sed 's/\.yml//' | paste -sd,)"
