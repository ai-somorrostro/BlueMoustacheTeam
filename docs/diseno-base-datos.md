# Diseño de la base de datos PostgreSQL

Documentación técnica de la base de datos operativa **`vigilante`** en PostgreSQL 16 (`127.0.0.1:5432`, máquina `g4-gpu`), alineada con [estructura.sql](../infra/postgres/sql/estructura.sql), [db.py](../postgres/db.py), [consultas.py](../postgres/consultas.py) e [explain_analyze_postgres.md](../docs/evidencias/explain_analyze_postgres.md).

---

## 1. Arquitectura de instancias, bases y mínimo privilegio

El servidor PostgreSQL 16 escucha únicamente en loopback (`127.0.0.1:5432`) porque ingesta, orquestador Prefect y API corren en la misma máquina. Se revoca `CONNECT` a `PUBLIC` en todas las bases:

| Base de datos | Rol | Privilegios | Responsabilidad |
|---|---|---|---|
| `vigilante` | `bmt_ingesta` | Propietario (DDL y escritura) | Inventario, activos, control incremental de CVEs, coincidencias y alertas KEV |
| `vigilante` | `bmt_api` | Solo `SELECT` (también sobre tablas futuras vía `ALTER DEFAULT PRIVILEGES`) | Lectura segura desde el asistente y la API REST |
| `vigilante` | `bmt_explotabilidad` | `INSERT` solo en `verificacion_explotabilidad` (cuenta por provisionar) | Persistir los dos resultados de cada suite sin permisos sobre otras tablas |
| `prefect` | `bmt_prefect` | Propietario (sin acceso a `vigilante`) | Estado de flows y tareas del servidor Prefect |

Las credenciales nunca se almacenan en el repositorio: se leen desde `.env` o `~/bmt-secrets/postgres-ingesta.env` mediante [config.py](../postgres/config.py).

---

## 2. Modelo entidad-relación

```mermaid
erDiagram
    activos {
        inet ip PK
        text nombre
        text criticidad
        text entorno
        text notas
        timestamptz creado_at
        timestamptz actualizado_at
    }
    inventario {
        bigserial id PK
        text escaneo_id
        timestamptz fecha_escaneo
        inet ip
        text hostname
        integer puerto
        text protocolo
        text servicio
        text producto
        text version_raw
        text version
        text estado_version
        smallint confianza
        text[] cpe23
        timestamptz cargado_at
    }
    cves_publicados {
        text cve_id PK
        text hash_contenido
        timestamptz publicado_at
    }
    cves_validados {
        text cve_id PK
        text topic
        jsonb contenido
        text hash_contenido
        numeric gravedad_num
        numeric epss
        timestamptz modificado
        timestamptz validado_at
    }
    coincidencias {
        bigserial id PK
        inet ip
        integer puerto
        text producto
        text version
        text cve_id
        text metodo
        boolean en_kev
        timestamptz calculado_at
    }
    alertas_kev {
        text cve_id PK
        inet ip PK
        timestamptz detectada_at
    }
    verificacion_explotabilidad {
        uuid run_id PK
        uuid suite_id
        text cve
        text perfil_objetivo
        text veredicto
        timestamptz ts_fin
        jsonb digests
        text hash_traza
    }

    activos ||--o{ inventario : "enriquece por ip (JOIN lógico)"
    activos ||--o{ coincidencias : "prioriza por ip (JOIN lógico)"
    coincidencias ||--o{ alertas_kev : "dispara si en_kev=true"
```

> [!NOTE]
> `inventario.ip` y `coincidencias.ip` no imponen una clave foránea estricta hacia `activos(ip)` de forma intencionada: si un escaneo `nmap` descubre una máquina nueva que aún no está dada de alta en `activos.csv`, la carga del servicio no falla y puede localizarse con `listar_activos_no_registrados`.

---

## 3. Definición de tablas, tipos y restricciones

### 3.1 `activos` (`3` filas actuales)
Contexto de negocio de cada máquina del laboratorio.

| Columna | Tipo | Restricciones | Descripción |
|---|---|---|---|
| `ip` | `INET` | `PRIMARY KEY` | Dirección IP del activo |
| `nombre` | `TEXT` | `NOT NULL` | Nombre lógico (ej. `intranet-rrhh`, `tienda-online`, `srv-legacy-01`) |
| `criticidad` | `TEXT` | `NOT NULL CHECK (criticidad IN ('baja', 'media', 'alta', 'critica'))` | Nivel de prioridad de negocio |
| `entorno` | `TEXT` | `NOT NULL` | Entorno (`produccion`, `preproduccion`, etc.) |
| `notas` | `TEXT` | — | Observaciones opcionales |
| `creado_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT now()` | Fecha de alta |
| `actualizado_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT now()` | Última actualización vía upsert |

### 3.2 `inventario` (`23` filas actuales)
Servicios detectados por `nmap` en cada escaneo.

| Columna | Tipo | Restricciones | Descripción |
|---|---|---|---|
| `id` | `BIGSERIAL` | `PRIMARY KEY` | Identificador interno |
| `escaneo_id` | `TEXT` | `NOT NULL` | Identificador único del escaneo |
| `fecha_escaneo` | `TIMESTAMPTZ` | `NOT NULL` | Marca temporal ISO del escaneo |
| `ip` | `INET` | `NOT NULL` | IP detectada |
| `hostname` | `TEXT` | — | Hostname observado |
| `puerto` | `INTEGER` | `NOT NULL CHECK (puerto BETWEEN 1 AND 65535)` | Puerto de red |
| `protocolo` | `TEXT` | `NOT NULL CHECK (protocolo IN ('tcp', 'udp'))` | Protocolo de transporte |
| `servicio` | `TEXT` | — | Nombre del servicio |
| `producto` | `TEXT` | — | Software detectado |
| `version_raw` | `TEXT` | — | Cadena de versión bruta |
| `version` | `TEXT` | — | Versión normalizada |
| `estado_version` | `TEXT` | `NOT NULL` | Estado observado en laboratorio: `confirmada`, `sin_version`, `no_reconocido`, `rango` |
| `confianza` | `SMALLINT` | `CHECK (confianza BETWEEN 0 AND 10)` | Nivel de confianza de detección |
| `cpe23` | `TEXT[]` | `NOT NULL DEFAULT '{}'` | Lista de CPE 2.3 asociados al servicio |
| `cargado_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT now()` | Fecha de inserción |

- **Clave única de idempotencia**: `uq_inventario_escaneo_servicio UNIQUE (escaneo_id, ip, puerto, protocolo)`.

### 3.3 `cves_publicados` (`416.625` filas actuales)
Estado persistente para publicación incremental hacia Kafka.

| Columna | Tipo | Restricciones | Descripción |
|---|---|---|---|
| `cve_id` | `TEXT` | `PRIMARY KEY` | Identificador CVE publicado |
| `hash_contenido` | `TEXT` | `NOT NULL` | Hash estructural (calculado en Polars excluyendo columnas `epss*`) |
| `publicado_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT now()` | Último envío confirmado en Kafka (`err is None`) |

### 3.4 `coincidencias` (`481` filas actuales, `4` con `en_kev = true`)
Resultados deterministas del comprobador de versiones frente al catálogo CVE/CPE.

| Columna | Tipo | Restricciones | Descripción |
|---|---|---|---|
| `id` | `BIGSERIAL` | `PRIMARY KEY` | Identificador interno |
| `ip` | `INET` | `NOT NULL` | IP afectada |
| `puerto` | `INTEGER` | `NOT NULL CHECK (puerto BETWEEN 1 AND 65535)` | Puerto afectado |
| `producto` | `TEXT` | — | Producto afectado |
| `version` | `TEXT` | — | Versión evaluada |
| `cve_id` | `TEXT` | `NOT NULL`, `chk_coincidencias_cve_id CHECK (cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,}$')` | CVE coincidente |
| `metodo` | `TEXT` | `NOT NULL CHECK (metodo IN ('cpe_exacto', 'rango_version'))` | Método determinista aplicado |
| `en_kev` | `BOOLEAN` | `NOT NULL DEFAULT false` | Indica si el CVE figura en CISA KEV |
| `calculado_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT now()` | Marca de cálculo |

- **Clave única de idempotencia**: `uq_coincidencias_activo_cve UNIQUE (ip, puerto, cve_id)`.

### 3.5 `alertas_kev` (`4` filas actuales)
Registro persistente de alertas por vulnerabilidades KEV activas en el inventario.

| Columna | Tipo | Restricciones | Descripción |
|---|---|---|---|
| `cve_id` | `TEXT` | `PRIMARY KEY (cve_id, ip)`, `chk_alertas_kev_cve_id CHECK (cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,}$')` | CVE en catálogo KEV |
| `ip` | `INET` | `PRIMARY KEY (cve_id, ip)` | IP afectada |
| `detectada_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT now()` | Momento de la primera detección |

### 3.6 `cves_validados` (tabla nueva; carga opcional)
Almacena filas CVE que el consumidor Kafka ya validó con Polars. Solo se escribe al activar `--postgres` en
`mensajeria.consumidor`; el modo por defecto no conecta con PostgreSQL. El DDL está en el bloque de ingesta de
`infra/postgres/sql/estructura.sql`, que aplican tanto `bash infra/postgres/install_postgres.sh` como
`python -m postgres.db --crear-tablas-base`.

| Columna | Tipo | Restricciones | Descripción |
|---|---|---|---|
| `cve_id` | `TEXT` | `PRIMARY KEY`, formato CVE validado | Identificador único para el upsert idempotente |
| `topic` | `TEXT` | `NOT NULL` | Topic Kafka de origen |
| `contenido` | `JSONB` | `NOT NULL` | Fila completa validada por Polars |
| `hash_contenido` | `TEXT` | `NOT NULL`, 64 caracteres hexadecimales | SHA-256 del JSON canónico, ordenado por clave |
| `gravedad_num` | `NUMERIC(4,1)` | `CHECK` entre 0 y 5 | Gravedad numérica para consultas |
| `epss` | `NUMERIC(6,5)` | `CHECK` entre 0 y 1 | Probabilidad EPSS para consultas |
| `modificado` | `TIMESTAMPTZ` | — | Fecha de modificación publicada |
| `validado_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT now()` | Última validación de un contenido nuevo |

Índices: `idx_cves_validados_epss (epss DESC)` e `idx_cves_validados_modificado (modificado)`. El `ON CONFLICT`
por `cve_id` actualiza solo si cambia el hash; la transacción PostgreSQL se confirma antes que el offset Kafka.

### 3.7 `verificacion_explotabilidad` (una fila por perfil)
Guarda los resultados de la suite fija de Log4Shell. Cada suite contiene dos filas, `vulnerable` y `mitigado`,
relacionadas mediante `suite_id`; cada fila tiene su propio `run_id`. La migración está en
[`001_verificacion_explotabilidad.sql`](../postgres/sql/001_verificacion_explotabilidad.sql). El agente conserva
sus credenciales `bmt_api` de solo lectura y usa una conexión de escritura separada para insertar la suite.

| Columna | Tipo | Restricciones | Descripción |
|---|---|---|---|
| `run_id` | `UUID` | `PRIMARY KEY` | Identifica el resultado de un perfil y evita duplicarlo |
| `suite_id` | `UUID` | `NOT NULL` | Agrupa los perfiles vulnerable y mitigado |
| `cve` | `TEXT` | `NOT NULL` | CVE probado; en el escenario actual, Log4Shell |
| `perfil_objetivo` | `TEXT` | `CHECK` en `vulnerable`, `mitigado` | Control positivo o negativo |
| `veredicto` | `TEXT` | `CHECK` en los tres veredictos acordados | Resultado y alcance de la prueba |
| `estado_ejecucion` | `TEXT` | `NOT NULL DEFAULT 'completado'` | Estado registrado por la persistencia |
| `solicitado_por`, `rol` | `TEXT` | `NOT NULL` | Seudónimo del solicitante y rol autorizado |
| `ts_inicio`, `ts_fin` | `TIMESTAMPTZ` | `NOT NULL` | Inicio y fin del perfil |
| `duracion_ms` | `BIGINT` | — | Duración medida por el orquestador |
| `version_escenario` | `TEXT` | `NOT NULL` | Versión del escenario reproducible |
| `digests` | `JSONB` | — | Digests de las imágenes utilizadas |
| `ref_evidencia`, `estado_limpieza` | `TEXT` | — | Referencia a evidencia y resultado de la limpieza |
| `hash_traza` | `TEXT` | `NOT NULL` | Huella de la traza de esa ejecución |

Índices: `idx_verif_cve_fecha (cve, ts_fin DESC)` para recuperar la suite más reciente e
`idx_verif_suite (suite_id)` para consultar sus dos perfiles. La inserción de ambos resultados ocurre en una
transacción y usa `ON CONFLICT (run_id) DO NOTHING`; si falla una fila, no se confirma una suite parcial.
El instalador `infra/postgres/install_postgres.sh` provisiona la cuenta escritora `bmt_explotabilidad`,
genera `postgres-explotabilidad.env` con permisos 600 y aplica esta migración como `bmt_ingesta`.
La cuenta de explotabilidad solo recibe `INSERT` en esta tabla;
la migración concede `INSERT` a esa cuenta si ya existe y concede `SELECT` a `bmt_api`. El fichero de escritura
se configura con `POSTGRES_EXPLOTABILIDAD_ENV_FILE` y variables `PGHOST`, `PGPORT`, `PGDATABASE`, `PGUSER` y
`PGPASSWORD`, que se leen de forma aislada para no reemplazar las credenciales de solo lectura del proceso.

---

## 4. Índices definidos e idempotencia

Además de las claves primarias y restricciones `UNIQUE`, el esquema define índices secundarios:

| Tabla | Índice | Tipo / Definición | Propósito |
|---|---|---|---|
| `inventario` | `idx_inventario_ip` | `BTREE (ip)` | Cruces rápidos por máquina con `activos` y `coincidencias` |
| `inventario` | `idx_inventario_escaneo` | `BTREE (escaneo_id)` | Filtrado por ejecución concreta de `nmap` |
| `inventario` | `idx_inventario_cpe23_gin` | `GIN (cpe23)` | Búsqueda de contención (`@>`) sobre el array de CPEs |
| `cves_validados` | `idx_cves_validados_epss` | `BTREE (epss DESC)` | Ordenar CVE validados por probabilidad EPSS |
| `cves_validados` | `idx_cves_validados_modificado` | `BTREE (modificado)` | Filtrar u ordenar CVE validados por modificación |
| `coincidencias` | `idx_coincidencias_ip` | `BTREE (ip)` | Resumen de exposición por activo |
| `coincidencias` | `idx_coincidencias_cve_id` | `BTREE (cve_id)` | Búsqueda de activos afectados por un CVE |
| `coincidencias` | `idx_coincidencias_en_kev` | `BTREE (en_kev) WHERE en_kev` | **Índice parcial**: indexa solo las filas KEV (~1% o menos), acelerando la generación de alertas |
| `alertas_kev` | `idx_alertas_kev_detectada` | `BTREE (detectada_at DESC)` | Listado cronológico descendente de alertas |
| `verificacion_explotabilidad` | `idx_verif_cve_fecha` | `BTREE (cve, ts_fin DESC)` | Recuperar la suite más reciente de un CVE |
| `verificacion_explotabilidad` | `idx_verif_suite` | `BTREE (suite_id)` | Recuperar juntos ambos perfiles de una suite |

Todas las cargas son **idempotentes** mediante `ON CONFLICT`:
- `activos`: `ON CONFLICT (ip) DO UPDATE` actualiza metadatos y `actualizado_at`.
- `inventario`: `ON CONFLICT (escaneo_id, ip, puerto, protocolo) DO NOTHING`.
- `cves_publicados`: `ON CONFLICT (cve_id) DO UPDATE ... WHERE cves_publicados.hash_contenido IS DISTINCT FROM EXCLUDED.hash_contenido`.
- `cves_validados`: `ON CONFLICT (cve_id) DO UPDATE ... WHERE cves_validados.hash_contenido <> EXCLUDED.hash_contenido`; el consumidor confirma esta transacción antes del offset Kafka.
- `verificacion_explotabilidad`: `ON CONFLICT (run_id) DO NOTHING`; los dos perfiles se escriben en una única transacción y se agrupan por `suite_id`.
- `alertas_kev`: `ON CONFLICT (cve_id, ip) DO NOTHING RETURNING cve_id, host(ip), detectada_at`.

---

## 5. Consultas operativas (`postgres/consultas.py`)

- `generar_alertas_kev(conn)`: inserta desde `coincidencias WHERE en_kev = true` sin duplicar alertas previas y devuelve únicamente las nuevas (`4` detectadas en la primera pasada, `0` en la segunda).
- `listar_alertas_kev(conn)`: enriquece cada alerta con `activos` (`LEFT JOIN` para no ocultar IPs sin registrar), ordenando por estado (`activa` primero), criticidad (`critica` → `alta` → `media` → `baja`) y fecha descendente. Dado que `coincidencias` refleja la foto del último cálculo y `alertas_kev` conserva el histórico, las alertas cuya coincidencia ya desapareció se devuelven con `estado = 'resuelta'` y `puertos = []`.
- `resumir_exposicion_por_activo(conn)`: toma únicamente el último escaneo por IP (`MAX(fecha_escaneo)`) y agrega en CTEs independientes `inventario` y `coincidencias` por IP para evitar producto cartesiano (`172.30.0.10`: `115` CVEs / `3` KEV; `172.30.0.12`: `366` CVEs / `1` KEV / `16` servicios indeterminados; `172.30.0.11`: `0` CVEs / `1` servicio indeterminado).
- `listar_activos_no_registrados(conn)`: detecta IPs presentes en el último escaneo por IP de `inventario` sin ficha en `activos` (`0` actualmente).
- `listar_servicios_indeterminados(conn)`: devuelve los servicios del último escaneo por IP (o de un `escaneo_id` concreto) con `estado_version <> 'confirmada'` (`17` de `23` actualmente entre `sin_version`, `no_reconocido` y `rango`), evitando dar falsos negativos.

---

## 6. Comparativa real `EXPLAIN (ANALYZE, BUFFERS)` antes y después de índices

Medido directamente en PostgreSQL (`vigilante`) mediante [benchmark_indices.py](../postgres/benchmark_indices.py) —planes completos en [explain_analyze_postgres.md](../docs/evidencias/explain_analyze_postgres.md)— sin bloquear tablas compartidas (`SET LOCAL` con `ROLLBACK` sobre `cves_publicados` real y `TEMP TABLE` replicadas a escala para medir índices parcial, B-tree y `GIN`):

| Consulta medida | Plan antes (sin índice) | Sin índice (ms) | Plan después (con índice) | Con índice (ms) | Aceleración |
|---|---|---:|---|---:|---:|
| `cves_publicados` por `cve_id` (`416.625` filas reales) | `Parallel Seq Scan` (`shared hit=3894`) | `14.679` | `Index Scan` (`cves_publicados_pkey`, `shared hit=3 read=1`) | `0.035` | **`419.4x`** |
| `coincidencias WHERE en_kev = true` (`100.000` filas, ~1% KEV) | `Seq Scan` (`local read=1235`) | `15.212` | `Index Scan` (parcial `WHERE en_kev`, `local read=1001`) | `2.512` | **`6.1x`** |
| `coincidencias WHERE ip = ...` (`100.000` filas, 100 IPs) | `Seq Scan` (`local read=1235`) | `13.179` | `Bitmap Index Scan` + `Bitmap Heap Scan` (`ip`) | `0.871` | **`15.1x`** |
| `inventario cpe23 @> ARRAY[...]` (`20.000` filas) | `Seq Scan` (`local read=308`) | `2.801` | `Bitmap Index Scan` + `Bitmap Heap Scan` (`GIN`) | `0.607` | **`4.6x`** |

**Nota sobre el volumen actual del laboratorio**: con `23` servicios y `481` coincidencias, las tablas completas caben en `1` a `7` páginas de 8 KB (`shared hit=7` en `coincidencias`), por lo que el planificador elige `Seq Scan` de forma óptima en `0.083 ms` (`coincidencias_en_kev_real`) y `0.526 ms` (`exposicion_por_activo_real`). Cuando el historial de escaneos y coincidencias crece, los índices garantizan tiempos sub-milisegundo o de pocos milisegundos sin degradar el servicio.
