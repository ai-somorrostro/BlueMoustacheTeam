#!/usr/bin/env bash
# node_firewall.sh · se ejecuta EN cada nodo de Elasticsearch, con sudo, lanzado por deploy_firewall.sh.
#   apply <fichero.nft> <seg>  valida y aplica las reglas y arma la marcha atrás automática
#   confirm <fichero.nft>      cancela la marcha atrás, guarda las reglas y las deja persistentes
#   rollback                   quita la tabla bmt_filter (deja el nodo abierto) y desactiva el servicio
#   status                     estado de la tabla, el servicio, la marcha atrás y los contadores
set -euo pipefail

TABLA="inet bmt_filter"
DEST=/etc/bmt-firewall.nft
UNIT=/etc/systemd/system/bmt-firewall.service
NFT=/usr/sbin/nft
RB=bmt-fw-rollback

[[ $EUID -eq 0 ]] || { echo "ERROR: hace falta sudo"; exit 1; }
[[ -x $NFT ]] || { echo "ERROR: no existe $NFT (paquete nftables)"; exit 1; }

tabla_cargada() { $NFT list table $TABLA >/dev/null 2>&1; }

parar_rollback() {
  systemctl stop "$RB.timer" "$RB.service" >/dev/null 2>&1 || true
  systemctl reset-failed "$RB.timer" "$RB.service" >/dev/null 2>&1 || true
}

instalar_unit() {
  cat > /tmp/bmt-firewall.service.new <<EOF
[Unit]
Description=Firewall nftables de Elasticsearch (Blue Mustache Team)
DefaultDependencies=no
Wants=network-pre.target
Before=network-pre.target elasticsearch.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$NFT -f $DEST
ExecStop=$NFT delete table $TABLA

[Install]
WantedBy=multi-user.target
EOF
  if ! cmp -s /tmp/bmt-firewall.service.new "$UNIT"; then
    install -m 644 /tmp/bmt-firewall.service.new "$UNIT"
    systemctl daemon-reload
  fi
  rm -f /tmp/bmt-firewall.service.new
}

case "${1:-}" in
  apply)
    nuevo="$2"; seg="$3"
    $NFT -c -f "$nuevo" || { echo "ERROR: reglas no válidas"; exit 1; }
    if tabla_cargada && cmp -s "$nuevo" "$DEST" && systemctl is-enabled --quiet bmt-firewall.service; then
      echo "SIN_CAMBIOS"; exit 0
    fi
    parar_rollback
    # Marcha atrás: si nadie confirma en $seg s, se quita la tabla (el nodo queda abierto, nunca cerrado)
    systemd-run --quiet --unit="$RB" --on-active="$seg" --timer-property=AccuracySec=1s \
      /bin/sh -c "$NFT delete table $TABLA; systemctl disable bmt-firewall.service" >/dev/null
    $NFT -f "$nuevo"
    echo "APLICADO (marcha atrás en ${seg}s si no se confirma)"
    ;;
  confirm)
    nuevo="$2"
    # La marcha atrás se cancela lo ÚLTIMO: si falla cualquier paso de persistencia (set -e corta
    # aquí), el temporizador sigue armado y el nodo se abre solo. Así nunca quedan reglas aplicadas
    # sin persistencia ni rollback.
    install -m 644 -o root -g root "$nuevo" "$DEST"
    instalar_unit
    systemctl enable --quiet bmt-firewall.service
    systemctl is-active --quiet bmt-firewall.service || systemctl start bmt-firewall.service
    # Comprobación final antes de cancelar: servicio activo, arranca con el sistema y tabla cargada.
    systemctl is-active --quiet bmt-firewall.service
    systemctl is-enabled --quiet bmt-firewall.service
    tabla_cargada
    parar_rollback
    echo "CONFIRMADO"
    ;;
  rollback)
    parar_rollback
    $NFT delete table $TABLA 2>/dev/null || true
    systemctl disable --quiet bmt-firewall.service 2>/dev/null || true
    echo "TABLA_QUITADA"
    ;;
  status)
    tabla_cargada && echo "tabla=cargada" || echo "tabla=ausente"
    echo "servicio=$(systemctl is-enabled bmt-firewall.service 2>/dev/null || echo no-instalado)"
    systemctl is-active --quiet "$RB.timer" && echo "marcha_atras=PENDIENTE" || echo "marcha_atras=ninguna"
    $NFT list counters table $TABLA 2>/dev/null | awk '/counter /{n=$2} /packets/{print "contador_" n "=" $2 " paquetes"}'
    ;;
  *)
    echo "uso: $0 apply <fichero> <seg> | confirm <fichero> | rollback | status"; exit 2 ;;
esac
