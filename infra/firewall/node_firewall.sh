#!/usr/bin/env bash
# node_firewall.sh · se ejecuta EN cada nodo de Elasticsearch, con sudo, lanzado por deploy_firewall.sh.
#   apply <fichero.nft> <seg>  valida y aplica las reglas y arma la marcha atrás automática
#   confirm <fichero.nft>      cancela la marcha atrás, guarda las reglas y las deja persistentes
#   rollback                   quita la tabla, desactiva el servicio y retira /etc/bmt-firewall.nft (.retirado-<fecha>)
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

contenido_unit() {
  # ExecStop con prefijo "-": systemd ignora el fallo si la tabla ya no existe.
  cat <<EOF
[Unit]
Description=Firewall nftables de Elasticsearch (Blue Mustache Team)
DefaultDependencies=no
Wants=network-pre.target
Before=network-pre.target elasticsearch.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$NFT -f $DEST
ExecStop=-$NFT delete table $TABLA

[Install]
WantedBy=multi-user.target
EOF
}

unit_al_dia() { cmp -s <(contenido_unit) "$UNIT"; }

instalar_unit() {
  if ! unit_al_dia; then
    contenido_unit > /tmp/bmt-firewall.service.new
    install -m 644 /tmp/bmt-firewall.service.new "$UNIT"
    rm -f /tmp/bmt-firewall.service.new
    systemctl daemon-reload
  fi
}

# Retira la configuración persistente sin borrarla: queda como prueba de lo que había.
retirar_fichero() {
  if [[ -f "$DEST" ]]; then mv -f "$DEST" "$DEST.retirado-$(date +%Y%m%d-%H%M%S)"; fi
}

case "${1:-}" in
  apply)
    nuevo="$2"; seg="$3"
    $NFT -c -f "$nuevo" || { echo "ERROR: reglas no válidas"; exit 1; }
    if tabla_cargada && cmp -s "$nuevo" "$DEST" && unit_al_dia \
       && systemctl is-enabled --quiet bmt-firewall.service; then
      echo "SIN_CAMBIOS"; exit 0
    fi
    parar_rollback
    # Marcha atrás: si nadie confirma en $seg s, se quita la tabla, se desactiva el servicio y se retira
    # el fichero persistente (el nodo queda abierto, nunca cerrado).
    systemd-run --quiet --unit="$RB" --on-active="$seg" --timer-property=AccuracySec=1s \
      /bin/sh -c "$NFT delete table $TABLA; systemctl disable bmt-firewall.service; \
                  [ -f $DEST ] && mv -f $DEST $DEST.retirado-\$(date +%Y%m%d-%H%M%S); true" >/dev/null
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
    retirar_fichero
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
