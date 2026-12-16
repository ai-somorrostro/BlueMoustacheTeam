#!/usr/bin/env bash
# =============================================================================
# install_postgres.sh · Blue Mustache Team · PostgreSQL 16 en g4-gpu
#
# "Armario" con dos bases y cuatro llaves, solo dentro de la GPU (127.0.0.1:5432):
#   vigilante  -> bmt_ingesta (dueño), bmt_api (solo lee), bmt_explotabilidad (INSERT en su tabla)
#   prefect    -> bmt_prefect (estado del Prefect server)
# Idempotente: se puede lanzar varias veces.
#
# Uso (en g4-gpu, como g4, SIN sudo; pide la contraseña de sudo):
#   bash install_postgres.sh            instala / actualiza y comprueba
#   bash install_postgres.sh --verify   solo comprueba
# =============================================================================
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SECRETS="$HOME/bmt-secrets"
PASS="$SECRETS/postgres"
USUARIOS="bmt_ingesta bmt_api bmt_explotabilidad bmt_prefect"

MODO="instalar"
[[ "${1:-}" == "--verify" ]] && MODO="verificar"
[[ $EUID -ne 0 ]] || { echo "Lánzalo como g4, sin sudo: bash $0"; exit 1; }

LOG="$HOME/bmt-infra/evidencias/$(date +%F)-postgres-$MODO.log"
mkdir -p "$(dirname "$LOG")"
exec > >(tee -a "$LOG") 2>&1
info() { echo "$(date +%T) [INFO]  $*"; }

# Administración: solo como el usuario del sistema postgres (sin contraseña, sin red)
admin() { sudo -u postgres psql -X -q -v ON_ERROR_STOP=1 "$@"; }

instalar() {
  info "== 1. Paquete =="
  if ! dpkg -s postgresql >/dev/null 2>&1; then
    sudo apt-get -o DPkg::Lock::Timeout=600 update -qq
    sudo apt-get -o DPkg::Lock::Timeout=600 install -y -qq postgresql
  fi
  info "$(psql --version)"

  info "== 2. Reinicio automático (systemd) =="
  sudo install -d -m 755 /etc/systemd/system/postgresql@.service.d
  if ! sudo cmp -s "$DIR/systemd/10-reinicio.conf" /etc/systemd/system/postgresql@.service.d/10-reinicio.conf; then
    sudo install -m 644 "$DIR/systemd/10-reinicio.conf" /etc/systemd/system/postgresql@.service.d/10-reinicio.conf
    sudo systemctl daemon-reload
    info "actualizado el reinicio automático"
  fi
  sudo systemctl enable --quiet --now postgresql

  info "== 3. Contraseñas (aleatorias, ficheros 600, nunca en Git) =="
  ( umask 077; mkdir -p "$PASS"
    for u in $USUARIOS; do [[ -s "$PASS/$u.pass" ]] || openssl rand -hex 24 > "$PASS/$u.pass"; done )

  info "== 4. Bases, usuarios y permisos =="
  admin -f - < "$DIR/sql/estructura.sql"
  local u
  for u in $USUARIOS; do
    # La contraseña va por la tubería: no sale en pantalla ni en ps
    printf "ALTER ROLE %s PASSWORD '%s';\n" "$u" "$(cat "$PASS/$u.pass")" | admin
  done
  info "bases vigilante y prefect, 4 usuarios y permisos aplicados"

  info "== 5. Credenciales para cada programa =="
  ( umask 077
    for u in bmt_ingesta bmt_api bmt_explotabilidad; do
      printf '%s\n' "PGHOST=127.0.0.1" "PGPORT=5432" "PGDATABASE=vigilante" "PGUSER=$u" \
        "PGPASSWORD=$(cat "$PASS/$u.pass")" > "$SECRETS/postgres-${u#bmt_}.env"
    done
    printf '%s\n' "PREFECT_API_DATABASE_CONNECTION_URL=postgresql+asyncpg://bmt_prefect:$(cat "$PASS/bmt_prefect.pass")@127.0.0.1:5432/prefect" \
      > "$SECRETS/postgres-prefect.env" )
  # La migración se ejecuta como dueño de vigilante para aplicar los privilegios por defecto.
  PGPASSWORD="$(cat "$PASS/bmt_ingesta.pass")" psql -X -q -v ON_ERROR_STOP=1 \
    -h 127.0.0.1 -U bmt_ingesta -d vigilante -f "$DIR/../../postgres/sql/001_verificacion_explotabilidad.sql"
  info "migración verificacion_explotabilidad aplicada"
  info "g4: secretos postgres-ingesta.env, postgres-api.env, postgres-explotabilidad.env y postgres-prefect.env"
  # Sendoa trabaja con su propio usuario en la GPU: copia de lo suyo (ingesta) en su carpeta 700
  if id sendoa >/dev/null 2>&1; then
    local d=/home/sendoa/bmt-secrets
    sudo install -d -o sendoa -g sendoa -m 700 "$d" "$d/es-certs"
    sudo install -o sendoa -g sendoa -m 644 "$SECRETS/es-certs/ca.crt" "$d/es-certs/ca.crt"
    sudo install -o sendoa -g sendoa -m 600 "$SECRETS/postgres-ingesta.env" "$d/postgres-ingesta.env"
    sudo install -o sendoa -g sendoa -m 600 "$SECRETS/postgres-explotabilidad.env" "$d/postgres-explotabilidad.env"
    if [[ -f "$SECRETS/kafka-ingesta.env" ]]; then
      sed 's#/home/g4/#/home/sendoa/#' "$SECRETS/kafka-ingesta.env" | sudo tee "$d/kafka-ingesta.env" >/dev/null
      sudo chown sendoa:sendoa "$d/kafka-ingesta.env"; sudo chmod 600 "$d/kafka-ingesta.env"
    fi
    info "sendoa: /home/sendoa/bmt-secrets/ (postgres-ingesta.env, postgres-explotabilidad.env, kafka-ingesta.env, es-certs/ca.crt)"
  fi
}

OK=0; FALLOS=0
comprobar() {  # "descripción" comando...
  local d="$1"; shift
  if "$@" >/dev/null 2>&1; then echo "  [OK]    $d"; OK=$((OK+1))
  else echo "  [FALLO] $d"; FALLOS=$((FALLOS+1)); fi
}
permiso() {  # "descripción" permitido|denegado comando...
  local d="$1" e="$2" r; shift 2
  if "$@" >/dev/null 2>&1; then r=permitido; else r=denegado; fi
  if [[ "$r" == "$e" ]]; then echo "  [OK]    $d -> $r"; OK=$((OK+1))
  else echo "  [FALLO] $d -> $r (esperado $e)"; FALLOS=$((FALLOS+1)); fi
}
# shellcheck disable=SC1090
pg() { local quien="$1"; shift; ( set -a; . "$SECRETS/postgres-$quien.env"; set +a; psql -X -q -v ON_ERROR_STOP=1 -tA "$@" ); }
pg_prefect() { PGPASSWORD="$(cat "$PASS/bmt_prefect.pass")" psql -X -q -v ON_ERROR_STOP=1 -tA -h 127.0.0.1 -U bmt_prefect "$@"; }

verificar() {
  info "== Comprobaciones =="
  local cluster; cluster="postgresql@$(pg_lsclusters -h | awk 'NR==1{print $1"-"$2}')"
  comprobar "PostgreSQL activo y arranca con la máquina" bash -c "systemctl is-active --quiet $cluster && systemctl is-enabled --quiet postgresql"
  comprobar "systemd lo reinicia si se cae (Restart=on-failure)" test "$(systemctl show -p Restart --value "$cluster")" = on-failure
  comprobar "5432 solo dentro de la GPU (127.0.0.1)" bash -c "ss -ltnH 'sport = :5432' | awk '{print \$4}' | grep -q . && ! ss -ltnH 'sport = :5432' | awk '{print \$4}' | grep -vqE '^(127\.0\.0\.1|\[::1\]):5432$'"
  comprobar "bases vigilante y prefect" test "$(admin -tA -c "SELECT count(*) FROM pg_database WHERE datname IN ('vigilante','prefect')")" = 2
  comprobar "migración de verificación aplicada" test "$(admin -d vigilante -tA -c "SELECT count(*) FROM information_schema.tables WHERE table_schema='public' AND table_name='verificacion_explotabilidad'")" = 1
  comprobar "contraseñas guardadas cifradas (SCRAM)" test "$(admin -tA -c "SELECT count(*) FROM pg_authid WHERE rolname IN ('bmt_ingesta','bmt_api','bmt_explotabilidad','bmt_prefect') AND rolpassword LIKE 'SCRAM-SHA-256%'")" = 4
  comprobar "secretos en 600" test "$(stat -c %a "$PASS"/*.pass "$SECRETS"/postgres-*.env | sort -u)" = 600
  permiso "ingesta crea una tabla y escribe"   permitido pg ingesta -c "CREATE TABLE prueba_permisos(id int); INSERT INTO prueba_permisos VALUES (1);"
  permiso "api lee esa tabla"                  permitido pg api -c "SELECT count(*) FROM prueba_permisos"
  permiso "api NO puede escribir"              denegado  pg api -c "INSERT INTO prueba_permisos VALUES (2)"
  permiso "api NO puede crear tablas"          denegado  pg api -c "CREATE TABLE intruso(id int)"
  permiso "api NO entra en la base de Prefect" denegado  pg api -d prefect -c "SELECT 1"
  permiso "prefect entra en su base"           permitido pg_prefect -d prefect -c "SELECT 1"
  permiso "prefect NO entra en vigilante"      denegado  pg_prefect -d vigilante -c "SELECT 1"
  permiso "explotabilidad inserta solo en su tabla" permitido pg explotabilidad -c "BEGIN; INSERT INTO verificacion_explotabilidad (run_id,suite_id,cve,perfil_objetivo,veredicto,estado_ejecucion,solicitado_por,rol,ts_inicio,ts_fin,version_escenario,hash_traza) VALUES ('00000000-0000-4000-8000-000000000001','00000000-0000-4000-8000-000000000002','CVE-2021-44228','vulnerable','inconcluso','inconcluso','u-00000000','admin',now(),now(),'verificacion-permisos','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'); ROLLBACK;"
  permiso "explotabilidad NO puede leer resultados" denegado pg explotabilidad -c "SELECT run_id FROM verificacion_explotabilidad LIMIT 1"
  permiso "explotabilidad NO puede escribir en inventario" denegado pg explotabilidad -c "INSERT INTO inventario (escaneo_id,fecha_escaneo,ip,puerto,protocolo,estado_version) VALUES ('verificacion',now(),'127.0.0.1',1,'tcp','sin_version')"
  permiso "contraseña incorrecta: no entra"    denegado  env PGPASSWORD=incorrecta psql -X -h 127.0.0.1 -U bmt_api -d vigilante -c "SELECT 1"
  pg ingesta -c "DROP TABLE IF EXISTS prueba_permisos" >/dev/null 2>&1 || true
  echo
  info "Resultado: $OK OK, $FALLOS FALLO · log en $LOG"
  (( FALLOS == 0 ))
}

info "install_postgres.sh modo=$MODO"
[[ "$MODO" == "instalar" ]] && instalar
verificar
