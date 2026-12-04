# infra/postgres · base de datos en g4-gpu

PostgreSQL 16 (paquete de Ubuntu) **solo dentro de la GPU** (`127.0.0.1:5432`): todo lo que lo usa (ingesta,
Prefect y la API del asistente) corre en la misma máquina, así que no se abre a la red.

## Un armario con dos bases y tres llaves

| Base | Para qué | Usuario | Puede |
|---|---|---|---|
| `vigilante` | inventario de la empresa ficticia, activos, historial | `bmt_ingesta` (Sendoa) | es el dueño: crea tablas y escribe |
| | | `bmt_api` (agente y API) | **solo leer** (también las tablas que se creen en el futuro) |
| `prefect` | estado del Prefect server | `bmt_prefect` | es el dueño de su base; no entra en `vigilante` |

- `REVOKE CONNECT ... FROM PUBLIC`: a cada base solo entra quien tiene permiso expreso.
- `ALTER DEFAULT PRIVILEGES`: cada tabla nueva de `bmt_ingesta` es legible (solo legible) por `bmt_api`, sin dar permisos tabla a tabla.
- El administrador (`postgres`) solo se usa desde la GPU con `sudo -u postgres`: no tiene contraseña ni entra por red.
- Por TCP, PostgreSQL pide contraseña cifrada con SCRAM-SHA-256 (configuración de serie de Ubuntu).
- `Restart=on-failure` con un drop-in de systemd.

El esquema inicial en `sql/estructura.sql` se ejecuta como `bmt_ingesta` (`SET ROLE bmt_ingesta`) para que `bmt_api` reciba `SELECT` automático sobre todas las tablas:

- `activos`: máquinas del laboratorio (`ip` PK, `nombre`, `criticidad`, `entorno`, `notas`, marcas temporales).
- `inventario`: servicios detectados en escaneos (`escaneo_id`, `fecha_escaneo`, `ip` sin FK estricta, `hostname`, `puerto`, `protocolo`, `servicio`, `producto`, `version_raw`, `version`, `estado_version`, `confianza`, `cpe23` con índice `GIN`).
- `cves_publicados`: control incremental en PostgreSQL (`cve_id` PK, `hash_contenido`, `publicado_at`) para publicar en Kafka solo CVEs nuevos o modificados.
- `coincidencias`: resultados del comprobador de versiones (`id` PK, `ip`, `puerto`, `producto`, `version`, `cve_id`, `metodo`, `en_kev`, `calculado_at`, `UNIQUE (ip, puerto, cve_id)`).
- `alertas_kev`: alertas por CVEs en KEV que afectan al inventario (`cve_id`, `ip`, `detectada_at`, PK compuesta).

## Secretos (nunca en Git)

En g4-gpu, `~/bmt-secrets/postgres/<usuario>.pass` (600) y las credenciales listas para usar, con los nombres
estándar de PostgreSQL (`psql` y Python los leen solos):

| Fichero | Para |
|---|---|
| `postgres-ingesta.env` | ingesta de Sendoa (`PGHOST`, `PGPORT`, `PGDATABASE`, `PGUSER`, `PGPASSWORD`) |
| `postgres-api.env` | API del asistente (solo lectura) |
| `postgres-prefect.env` | Prefect server (`PREFECT_API_DATABASE_CONNECTION_URL`) |

Si existe el usuario `sendoa` en la GPU, se le copian `postgres-ingesta.env`, `kafka-ingesta.env` y la CA en
`/home/sendoa/bmt-secrets/` (carpeta 700).

## Uso

Desde **PowerShell en el portátil**: `scp -r infra/postgres infra/prefect g4-gpu:~/bmt-infra/`

En **g4-gpu**, la vía **oficial** (ejecutada como `g4`, porque usa `sudo` y configura también bases, contraseñas y permisos) es `install_postgres.sh`:

```bash
cd ~/bmt-infra/postgres && sed -i 's/\r$//' install_postgres.sh sql/* systemd/* && bash -n install_postgres.sh
bash install_postgres.sh             # instala / actualiza y comprueba
bash install_postgres.sh --verify    # solo las 14 comprobaciones
```

Alternativa sin `sudo` (cuando las bases, usuarios y permisos ya existen en la máquina): `.venv/bin/python -m postgres.db --crear-tablas-base` ejecuta exactamente el mismo bloque SQL (`SET ROLE bmt_ingesta ...`) usando `~/bmt-secrets/postgres-ingesta.env`.

Incluye 8 pruebas reales de permisos (crear y escribir, leer, no escribir, no crear, no entrar en otra base,
contraseña incorrecta). Usar a mano: `set -a; . ~/bmt-secrets/postgres-api.env; set +a; psql -c 'SELECT 1'`.

Autores: Íñigo Guzmán (infraestructura y permisos) y Sendoa (esquema en `vigilante`: `activos`, `inventario`, `cves_publicados`, `coincidencias`, `alertas_kev`).
