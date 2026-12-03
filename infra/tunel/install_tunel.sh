#!/usr/bin/env bash
# =============================================================================
# install_tunel.sh · Blue Mustache Team · túnel SSH inverso g4-gpu -> g4-lk
#
# A la GPU no se puede entrar desde fuera (solo SSH 2204), pero ella sí sale.
# Por eso es la GPU la que abre un túnel hacia g4-lk: lo que llegue a
# 127.0.0.1:8080 de g4-lk acaba en 127.0.0.1:8080 de la GPU (la API). Nginx
# (/api) será la única puerta hacia ese 8080.
#
# Un usuario de sistema bmt-tunel en cada máquina (sin shell, sin contraseña).
# La clave de la GPU solo sirve para abrir 127.0.0.1:8080 en g4-lk y solo
# desde la IP de salida de la GPU (opciones de authorized_keys).
#
# Uso (como g4, SIN sudo; pide la contraseña de sudo). Orden: 1.º gpu, 2.º lk.
#   en g4-gpu:  bash install_tunel.sh gpu [--verify]
#   en g4-lk:   bash install_tunel.sh lk  [--verify]
# Idempotente: se puede lanzar varias veces.
# =============================================================================
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LK_IP="192.168.136.231"                  # g4-lk (si cambia, cambiar también systemd/bmt-tunel.service)
GPU_SSH_IP="192.168.136.211"; GPU_SSH_PUERTO=2204
GPU_SALIDA_IP="192.168.136.212"          # IP con la que la GPU sale hacia g4-lk (NAT del host)
PUERTO=8080
HUELLA_LK="SHA256:MZt+OSa1Tm6VhpksvBB8uJnLJorV3Lc72IY+Mj6ADCc"   # clave ED25519 de g4-lk, comprobada a mano el 3/12
U=bmt-tunel; HOME_U=/var/lib/bmt-tunel
PUB_COPIA="$HOME/bmt-infra/tunel/bmt-tunel.pub"   # copia de la clave pública en la GPU (pública, no es secreto)
OPCIONES="restrict,port-forwarding,permitlisten=\"127.0.0.1:$PUERTO\",from=\"$GPU_SALIDA_IP\""

LADO="${1:-}"; MODO="instalar"
[[ "${2:-}" == "--verify" ]] && MODO="verificar"
[[ "$LADO" == "gpu" || "$LADO" == "lk" ]] || { echo "Uso: bash $0 gpu|lk [--verify]"; exit 1; }
[[ $EUID -ne 0 ]] || { echo "Lánzalo como g4, sin sudo: bash $0 $*"; exit 1; }

LOG="$HOME/bmt-infra/evidencias/$(date +%F)-tunel-$LADO-$MODO.log"
mkdir -p "$(dirname "$LOG")"
exec > >(tee -a "$LOG") 2>&1
info()  { echo "$(date +%T) [INFO]  $*"; }
error() { echo "$(date +%T) [ERROR] $*"; exit 1; }

usuario_tunel() {  # mismo usuario en las dos máquinas: sin shell y con la contraseña bloqueada
  if ! id "$U" >/dev/null 2>&1; then
    sudo adduser --system --group --home "$HOME_U" --shell /usr/sbin/nologin "$U"
  else
    # La cuenta ya existía: si alguien la cambió, se corrige (solo si hace falta: usermod
    # se niega a cambiar el home mientras el túnel está conectado). Mejora de la revisión de Diego.
    local actual; actual="$(getent passwd "$U" | cut -d: -f6,7)"
    if [[ "$actual" != "$HOME_U:/usr/sbin/nologin" ]]; then
      sudo usermod --home "$HOME_U" --shell /usr/sbin/nologin "$U"; info "corregidos home y shell de $U (eran $actual)"
    fi
  fi
  [[ "$(sudo passwd -S "$U" | awk '{print $2}')" == L ]] || { sudo passwd -q -l "$U"; info "contraseña de $U bloqueada"; }
  sudo install -d -m 750 -o "$U" -g "$U" "$HOME_U"
  sudo install -d -m 700 -o "$U" -g "$U" "$HOME_U/.ssh"
}

# ---------------------------------------------------------------- lado GPU ---
instalar_gpu() {
  info "== 1. Usuario $U =="
  usuario_tunel

  info "== 2. Clave ed25519 propia del túnel (sin passphrase: la arranca systemd) =="
  if sudo test -f "$HOME_U/.ssh/id_ed25519"; then info "la clave ya existe: no se cambia"
  else sudo -u "$U" ssh-keygen -q -t ed25519 -N '' -C "$U@g4-gpu" -f "$HOME_U/.ssh/id_ed25519"; fi
  mkdir -p "$(dirname "$PUB_COPIA")"
  # shellcheck disable=SC2024  # a propósito: sudo solo para leer, la copia es de g4
  sudo cat "$HOME_U/.ssh/id_ed25519.pub" > "$PUB_COPIA"; chmod 644 "$PUB_COPIA"

  info "== 3. Clave de servidor de g4-lk, solo si su huella es la esperada =="
  local tmp; tmp="$(mktemp)"
  ssh-keyscan -t ed25519 "$LK_IP" 2>/dev/null > "$tmp"
  local huella; huella="$(ssh-keygen -lf "$tmp" | awk '{print $2}')"
  [[ "$huella" == "$HUELLA_LK" ]] || { rm -f "$tmp"; error "huella de g4-lk $huella != $HUELLA_LK: posible suplantación, NO se guarda"; }
  sudo install -m 644 -o "$U" -g "$U" "$tmp" "$HOME_U/.ssh/known_hosts"; rm -f "$tmp"

  info "== 4. Servicio bmt-tunel =="
  local reiniciar=0
  if ! sudo cmp -s "$DIR/systemd/bmt-tunel.service" /etc/systemd/system/bmt-tunel.service; then
    sudo install -m 644 "$DIR/systemd/bmt-tunel.service" /etc/systemd/system/bmt-tunel.service
    sudo systemctl daemon-reload; info "actualizado bmt-tunel.service"; reiniciar=1
  fi
  sudo systemctl enable --quiet bmt-tunel
  if ! systemctl is-active --quiet bmt-tunel; then sudo systemctl start bmt-tunel; info "bmt-tunel arrancado"
  elif (( reiniciar )); then sudo systemctl restart bmt-tunel; info "bmt-tunel reiniciado (hay cambios)"
  else info "sin cambios: bmt-tunel intacto"; fi
  info "Siguiente: en g4-lk, bash install_tunel.sh lk (autoriza esta clave). Hasta entonces el servicio reintenta cada 10 s."
  sleep 3
}

# ----------------------------------------------------------------- lado g4-lk ---
instalar_lk() {
  info "== 1. Usuario $U =="
  usuario_tunel

  info "== 2. Clave pública de la GPU (se trae por SSH con la clave de g4-lk) =="
  local clave
  clave="$(ssh -p "$GPU_SSH_PUERTO" -o BatchMode=yes "g4@$GPU_SSH_IP" "cat ~/bmt-infra/tunel/bmt-tunel.pub")" \
    || error "no puedo leer la clave pública en la GPU: lanza antes allí bash install_tunel.sh gpu"
  [[ "$clave" =~ ^ssh-ed25519\ [A-Za-z0-9+/=]+\ $U@g4-gpu$ ]] || error "la clave recibida no tiene el formato esperado: $clave"

  info "== 3. authorized_keys con restricciones =="
  local tmp; tmp="$(mktemp)"
  printf '%s %s\n' "$OPCIONES" "$clave" > "$tmp"
  if sudo cmp -s "$tmp" "$HOME_U/.ssh/authorized_keys"; then info "sin cambios en authorized_keys"
  else sudo install -m 600 -o "$U" -g "$U" "$tmp" "$HOME_U/.ssh/authorized_keys"; info "authorized_keys actualizado"; fi
  rm -f "$tmp"
  info "esperando a que el servicio de la GPU reconecte (hasta 30 s)"
  local _
  for _ in $(seq 1 15); do sudo ss -ltnH "sport = :$PUERTO" | grep -q sshd 2>/dev/null && break; sleep 2; done
}

# ------------------------------------------------------------ comprobaciones ---
OK=0; FALLOS=0
comprobar() {  # "descripción" comando...
  local d="$1"; shift
  if "$@" >/dev/null 2>&1; then echo "  [OK]    $d"; OK=$((OK+1))
  else echo "  [FALLO] $d"; FALLOS=$((FALLOS+1)); fi
}
comunes() {
  comprobar "usuario $U sin shell (nologin)" test "$(getent passwd "$U" | cut -d: -f7)" = /usr/sbin/nologin
  comprobar "contraseña de $U bloqueada (no entra con contraseña)" test "$(sudo passwd -S "$U" | awk '{print $2}')" = L
  comprobar "$HOME_U/.ssh: $U 700" test "$(sudo stat -c '%U %a' "$HOME_U/.ssh")" = "$U 700"
}

verificar_gpu() {
  info "== Comprobaciones (g4-gpu) =="
  comunes
  comprobar "clave privada: $U 600" test "$(sudo stat -c '%U %a' "$HOME_U/.ssh/id_ed25519")" = "$U 600"
  comprobar "known_hosts con la huella esperada de g4-lk" bash -c "sudo ssh-keygen -lf $HOME_U/.ssh/known_hosts | grep -q '$HUELLA_LK'"
  comprobar "unit instalada = la del repo" sudo cmp -s "$DIR/systemd/bmt-tunel.service" /etc/systemd/system/bmt-tunel.service
  comprobar "bmt-tunel activo y arranca con la máquina" bash -c "systemctl is-active --quiet bmt-tunel && systemctl is-enabled --quiet bmt-tunel"
  comprobar "systemd lo reinicia siempre (Restart=always)" test "$(systemctl show -p Restart --value bmt-tunel)" = always
  comprobar "corre como $U (no como g4 ni root)" test "$(ps -o user= -p "$(systemctl show -p MainPID --value bmt-tunel)" | tr -d ' ')" = "$U"
  comprobar "el ssh del servicio tiene la conexión abierta con g4-lk:22" bash -c \
    "sudo ss -tnpH state established '( dport = :22 )' | grep '$LK_IP:22' | grep -q 'pid=$(systemctl show -p MainPID --value bmt-tunel),'"
  echo "  [INFO]  reinicios desde que arrancó: $(systemctl show -p NRestarts --value bmt-tunel)"
  echo; info "Resultado: $OK OK, $FALLOS FALLO · log en $LOG"
  (( FALLOS == 0 ))
}

verificar_lk() {
  info "== Comprobaciones (g4-lk) =="
  comunes
  comprobar "authorized_keys: $U 600" test "$(sudo stat -c '%U %a' "$HOME_U/.ssh/authorized_keys")" = "$U 600"
  # Tres comprobaciones separadas para saber qué falla (mejora de la revisión de Diego)
  local linea; linea="$(sudo cat "$HOME_U/.ssh/authorized_keys" 2>/dev/null || true)"
  comprobar "authorized_keys: una sola entrada" test "$(sudo grep -c . "$HOME_U/.ssh/authorized_keys")" = 1
  comprobar "authorized_keys: opciones exactas (restrict, port-forwarding, permitlisten 127.0.0.1:$PUERTO, from=$GPU_SALIDA_IP)" \
    test "${linea%% *}" = "$OPCIONES"
  comprobar "authorized_keys: clave de tipo ssh-ed25519 de $U@g4-gpu" \
    bash -c '[[ "$1" =~ ^[^\ ]+\ ssh-ed25519\ [A-Za-z0-9+/=]+\ bmt-tunel@g4-gpu$ ]]' _ "$linea"
  comprobar "sshd: gatewayports no (el túnel no se publica en la red)" bash -c "sudo sshd -T | grep -qx 'gatewayports no'"
  comprobar "$PUERTO escucha solo en 127.0.0.1 y lo abre sshd (el túnel)" bash -c \
    "sudo ss -ltnpH 'sport = :$PUERTO' | grep -q '127.0.0.1:$PUERTO .*sshd' && ! sudo ss -ltnH 'sport = :$PUERTO' | awk '{print \$4}' | grep -vqx '127.0.0.1:$PUERTO'"
  comprobar "la última entrada de $U vino de la IP de la GPU ($GPU_SALIDA_IP)" bash -c \
    "sudo journalctl -u ssh --no-pager -q | grep 'Accepted publickey for $U ' | tail -1 | grep -q 'from $GPU_SALIDA_IP '"
  local codigo; codigo="$(curl -s -m 5 -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PUERTO/" || true)"
  if [[ "$codigo" != "000" ]]; then echo "  [INFO]  detrás del túnel responde algo (HTTP $codigo)"
  else echo "  [INFO]  túnel arriba pero en la GPU no hay nada escuchando en $PUERTO todavía (normal sin API)"; fi
  echo; info "Resultado: $OK OK, $FALLOS FALLO · log en $LOG"
  (( FALLOS == 0 ))
}

info "install_tunel.sh lado=$LADO modo=$MODO"
[[ "$MODO" == "instalar" ]] && "instalar_$LADO"
"verificar_$LADO"
